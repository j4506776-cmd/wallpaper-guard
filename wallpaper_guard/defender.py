"""调用 Windows Defender 命令行做一次真正的病毒库扫描（只报告，不自动清除）。

关键点：始终带 `-DisableRemediation`，否则 Defender 可能直接把用户订阅的壁纸删掉/隔离。
"""

from __future__ import annotations

import re
import subprocess
import sys
import time
from pathlib import Path

from .model import DefenderResult, SignatureUpdate


def find_mpcmdrun() -> Path | None:
    candidates: list[Path] = []
    platform_root = Path(r"C:\ProgramData\Microsoft\Windows Defender\Platform")
    if platform_root.is_dir():
        for entry in platform_root.iterdir():
            if entry.is_dir():
                exe = entry / "MpCmdRun.exe"
                if exe.is_file():
                    candidates.append(exe)

    def version_key(path: Path) -> tuple[int, ...]:
        parts = re.findall(r"\d+", path.parent.name)
        return tuple(int(p) for p in parts) if parts else (0,)

    if candidates:
        return sorted(candidates, key=version_key)[-1]
    for fallback in (
        Path(r"C:\Program Files\Windows Defender\MpCmdRun.exe"),
        Path(r"C:\Program Files (x86)\Windows Defender\MpCmdRun.exe"),
    ):
        if fallback.is_file():
            return fallback
    return None


def _registry_value(root: int, path: str, name: str) -> str:
    try:
        import winreg

        with winreg.OpenKey(root, path) as key:
            value, _ = winreg.QueryValueEx(key, name)
            return str(value)
    except (ImportError, OSError):
        return ""


def defender_info() -> dict[str, str]:
    try:
        import winreg
    except ImportError:
        return {"engine": "", "signature": "", "path": str(find_mpcmdrun() or "")}

    base = r"SOFTWARE\Microsoft\Windows Defender"
    info = {
        "engine": "",
        "signature": "",
        "path": "",
    }
    exe = find_mpcmdrun()
    if exe:
        info["path"] = str(exe)
    info["signature"] = _registry_value(
        winreg.HKEY_LOCAL_MACHINE, base + r"\Signature Updates", "AVSignatureVersion"
    )
    info["engine"] = _registry_value(winreg.HKEY_LOCAL_MACHINE, base, "AMEngineVersion") or _registry_value(
        winreg.HKEY_LOCAL_MACHINE, base + r"\Signature Updates", "AMEngineVersion"
    )
    if not info["signature"]:
        info["signature"] = _registry_value(
            winreg.HKEY_LOCAL_MACHINE, base + r"\Signature Updates", "ASSignatureVersion"
        )
    if not info["engine"] and exe is not None:
        info["engine"] = exe.parent.name
    return info


def available() -> bool:
    return find_mpcmdrun() is not None


def signature_version() -> str:
    """当前病毒库版本（读注册表，比跑一次 PowerShell 快）。"""
    try:
        import winreg
    except ImportError:
        return ""
    return _registry_value(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows Defender\Signature Updates",
        "AVSignatureVersion",
    )


_SIG_VERSION_LINE = re.compile(r"(?i)AntiVirus Signature Version:\s*([0-9.]+)")


def parse_update_output(text: str, exit_code: int, before: str = "") -> tuple[str, str, str]:
    """解析 MpCmdRun -SignatureUpdate 的输出，返回 (status, after, message)。"""
    matches = _SIG_VERSION_LINE.findall(text)
    after = matches[-1] if matches else before
    finished = "Signature update finished" in text
    no_update = "No updates needed" in text
    if exit_code != 0 or not (finished or no_update):
        error_line = ""
        for line in text.splitlines():
            low = line.lower()
            if any(word in low for word in ("error", "failed", "0x800", "unable", "cannot")):
                error_line = line.strip()
        message = error_line or f"返回码 {exit_code}"
        return "failed", after, message
    if no_update:
        return "current", after, "没有可用更新"
    if before and after and after != before:
        return "updated", after, f"{before} → {after}"
    return "current", after, "病毒库已是最新"


def update_signatures(timeout: int = 180) -> SignatureUpdate:
    """联网更新 Windows Defender 病毒库（MpCmdRun -SignatureUpdate）。"""
    result = SignatureUpdate(status="failed")
    exe = find_mpcmdrun()
    if exe is None:
        result.message = "找不到 MpCmdRun.exe，无法更新病毒库"
        return result
    result.before = signature_version()
    started = time.time()
    try:
        completed = subprocess.run(
            [str(exe), "-SignatureUpdate"],
            capture_output=True,
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired:
        result.status = "timeout"
        result.message = str(timeout)
        result.duration_sec = time.time() - started
        return result
    except OSError as exc:
        result.message = f"无法启动更新：{exc}"
        result.duration_sec = time.time() - started
        return result

    result.duration_sec = time.time() - started
    result.exit_code = completed.returncode
    text = _decode(completed.stdout + b"\n" + completed.stderr)
    result.status, result.after, result.message = parse_update_output(text, completed.returncode, result.before)
    if not result.after:
        result.after = result.before
    return result


_THREAT_LINE = re.compile(r"(?i)^\s*found\s+(?P<name>.+?)\s+(?:in|at)\s+(?P<file>[A-Za-z]:\\.+?)\s*$")
_THREAT_ALT = re.compile(r"(?i)^\s*threat\s*(?:name)?\s*[:=]\s*(?P<name>\S+)(?:\s+(?:file|path)\s*[:=]\s*(?P<file>.+))?\s*$")


def parse_output(output: str) -> list[dict[str, str]]:
    threats: list[dict[str, str]] = []
    for line in output.splitlines():
        match = _THREAT_LINE.match(line) or _THREAT_ALT.match(line)
        if match:
            threats.append(
                {
                    "name": (match.group("name") or "").strip().rstrip(","),
                    "file": (match.groupdict().get("file") or "").strip(),
                }
            )
    return threats


def scan_path(path: Path, timeout: int = 180) -> DefenderResult:
    exe = find_mpcmdrun()
    result = DefenderResult(scanned_path=str(path))
    if exe is None:
        result.error = "找不到 MpCmdRun.exe，Defender 可能未安装"
        return result
    command = [
        str(exe),
        "-Scan",
        "-ScanType",
        "3",
        "-File",
        str(path),
        "-DisableRemediation",
    ]
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired:
        result.error = f"Defender 扫描超时（>{timeout}s）"
        return result
    except OSError as exc:
        result.error = f"无法启动 Defender：{exc}"
        return result

    raw = completed.stdout + b"\n" + completed.stderr
    text = _decode(raw)
    result.exit_code = completed.returncode
    result.threats = parse_output(text)
    result.found = bool(result.threats) or completed.returncode == 2
    tail_lines = [line for line in text.splitlines() if line.strip()][-12:]
    result.raw_tail = "\n".join(tail_lines)
    if completed.returncode not in (0, 2) and not result.found:
        result.error = f"Defender 返回码 {completed.returncode}：{result.raw_tail[-300:]}"
    return result


def _decode(raw: bytes) -> str:
    for encoding in ("utf-8", "gbk", "cp1252"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "replace")


def platform_hint() -> str:
    if sys.platform != "win32":
        return "当前系统不是 Windows，Defender 不可用"
    return ""
