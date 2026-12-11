"""单文件静态分析：哈希、熵、类型识别、文本规则、二进制特征、PE 检查。"""

from __future__ import annotations

import base64
import binascii
import hashlib
import math
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import pe as pe_parser
from .model import FileInfo, Finding, Severity
from .rules import (
    B64_BLOB_RE,
    BAD_HOSTS,
    FONT_EXT,
    HIGH_RISK_EXT,
    IMAGE_EXT,
    IP_URL_RE,
    MEDIA_EXT,
    SCRIPT_EXT,
    SHORTENER_HOSTS,
    STRING_RULE_SPECS,
    TEXT_EXT,
    TEXT_RULE_SPECS,
    URL_RE,
    WE_PACKAGE_EXT,
    WEB_EXT,
)

CHUNK = 1024 * 1024
TEXT_LIMIT = 2 * 1024 * 1024          # 每个文本文件最多读 2MB 做正则

TEXT_RULES = [(rule, rule.compile()) for rule in TEXT_RULE_SPECS]
STRING_RULES = [(rule, re.compile(rule.pattern, re.IGNORECASE)) for rule in STRING_RULE_SPECS]

MAGIC_CHECKS: list[tuple[str, str, bytes, int]] = [
    # 扩展名, 说明, 魔数, 偏移
    ("jpg", "JPEG 图片", b"\xff\xd8\xff", 0),
    ("jpeg", "JPEG 图片", b"\xff\xd8\xff", 0),
    ("png", "PNG 图片", b"\x89PNG\r\n\x1a\n", 0),
    ("gif", "GIF 图片", b"GIF8", 0),
    ("webp", "WebP 图片", b"WEBP", 8),
    ("bmp", "BMP 图片", b"BM", 0),
    ("mp4", "MP4 视频", b"ftyp", 4),
    ("m4v", "MP4 视频", b"ftyp", 4),
    ("mov", "QuickTime 视频", b"ftyp", 4),
    ("webm", "WebM 视频", b"\x1a\x45\xdf\xa3", 0),
    ("mkv", "Matroska 视频", b"\x1a\x45\xdf\xa3", 0),
    ("avi", "AVI 视频", b"RIFF", 0),
    ("mp3", "MP3 音频", b"ID3", 0),
    ("mp3", "MP3 音频", b"\xff\xfb", 0),
    ("wav", "WAV 音频", b"RIFF", 0),
    ("ogg", "OGG 音频", b"OggS", 0),
    ("flac", "FLAC 音频", b"fLaC", 0),
    ("ttf", "TrueType 字体", b"\x00\x01\x00\x00", 0),
    ("otf", "OpenType 字体", b"OTTO", 0),
    ("woff", "WOFF 字体", b"wOFF", 0),
    ("woff2", "WOFF2 字体", b"wOF2", 0),
    ("pdf", "PDF 文档", b"%PDF", 0),
    ("zip", "ZIP 压缩包", b"PK\x03\x04", 0),
]

# 常见宿主前缀，避免把本地/合法资源当成外联
LOCAL_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1", "schemas.android.com", "www.w3.org"}

PE_DANGEROUS_IMPORTS: dict[str, tuple[Severity, str, str]] = {
    "urldownloadtofilea": (Severity.HIGH, "从网络下载文件（URLDownloadToFile）", "download"),
    "urldownloadtofilew": (Severity.HIGH, "从网络下载文件（URLDownloadToFile）", "download"),
    "internetopenurla": (Severity.HIGH, "打开远程 URL（InternetOpenUrl）", "download"),
    "internetopenurlw": (Severity.HIGH, "打开远程 URL（InternetOpenUrl）", "download"),
    "winhttpopen": (Severity.HIGH, "使用 WinHTTP 联网", "download"),
    "winexec": (Severity.HIGH, "执行外部程序（WinExec）", "execution"),
    "createremotethread": (Severity.CRITICAL, "远程线程注入（CreateRemoteThread）", "injection"),
    "virtualallocex": (Severity.CRITICAL, "在远程进程分配内存（VirtualAllocEx）", "injection"),
    "writeprocessmemory": (Severity.CRITICAL, "写入其他进程内存（WriteProcessMemory）", "injection"),
    "setwindowshookexa": (Severity.CRITICAL, "安装全局钩子（SetWindowsHookEx）", "keylogger"),
    "setwindowshookexw": (Severity.CRITICAL, "安装全局钩子（SetWindowsHookEx）", "keylogger"),
    "getasynckeystate": (Severity.CRITICAL, "读取键盘状态（GetAsyncKeyState）", "keylogger"),
    "cryptencrypt": (Severity.MEDIUM, "加密数据（CryptEncrypt）", "crypto"),
    "getdc": (Severity.LOW, "抓取屏幕/窗口画面（GetDC）", "stealer"),
    "isdebuggerpresent": (Severity.LOW, "反调试检查（IsDebuggerPresent）", "evasion"),
    "checkremotedebuggerpresent": (Severity.LOW, "反调试检查（CheckRemoteDebuggerPresent）", "evasion"),
    "ntqueryinformationprocess": (Severity.LOW, "查询进程信息（NtQueryInformationProcess）", "evasion"),
    "virtualprotect": (Severity.LOW, "修改内存保护（VirtualProtect）", "evasion"),
}

PACKER_SECTIONS = ("upx0", "upx1", "upx2", ".aspack", ".adata", ".themida", ".vmp0", ".vmp1", "mpress1", ".enigma1", ".nsp0")


@dataclass
class FileAnalysis:
    info: FileInfo
    findings: list[Finding] = field(default_factory=list)
    urls: set[str] = field(default_factory=set)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            block = handle.read(CHUNK * 4)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total = len(data)
    entropy = 0.0
    # 用 bytes.count 在 C 层统计，比逐字节 Python 循环快两个数量级
    for value in range(256):
        count = data.count(bytes((value,)))
        if count:
            p = count / total
            entropy -= p * math.log2(p)
    return entropy


def _clean(text: str, limit: int = 220) -> str:
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


def _decode_text(data: bytes) -> str | None:
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError:
            pass
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", "replace")
    # 无 BOM 的 UTF-16LE：大量 0x00
    if len(data) > 16 and data.count(b"\x00") / len(data) > 0.3:
        try:
            return data.decode("utf-16-le")
        except UnicodeDecodeError:
            pass
    for encoding in ("utf-8", "gbk", "big5"):
        try:
            return data.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("latin-1")


def _ext_of(path: Path) -> str:
    return path.suffix.lower().lstrip(".")


def _kind_of(ext: str, head: bytes, is_pe: bool) -> str:
    if is_pe:
        return "pe"
    if ext in TEXT_EXT:
        return "text"
    if ext in MEDIA_EXT:
        return "media"
    if ext in IMAGE_EXT:
        return "image"
    if ext in WE_PACKAGE_EXT:
        return "package"
    return "binary"


def _magic_label(head: bytes) -> str:
    if head.startswith(b"MZ"):
        return "MZ/PE"
    for _ext, label, magic, offset in MAGIC_CHECKS:
        if head[offset:offset + len(magic)] == magic:
            return label
    if head.startswith(b"Rar!"):
        return "RAR 压缩包"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z 压缩包"
    if head.startswith(b"\xd0\xcf\x11\xe0"):
        return "OLE/微软复合文档"
    return ""


def _looks_pe(data: bytes, offset: int) -> bool:
    """判断 offset 处是否是一个完整 PE 头。"""
    if offset + 0x40 > len(data) or data[offset:offset + 2] != b"MZ":
        return False
    try:
        e_lfanew = int.from_bytes(data[offset + 0x3C:offset + 0x40], "little")
    except ValueError:
        return False
    if e_lfanew <= 0 or e_lfanew > 0x10000 or offset + e_lfanew + 4 > len(data):
        return False
    return data[offset + e_lfanew:offset + e_lfanew + 4] == b"PE\x00\x00"


def _scan_urls(text: str, rel: str, findings: list[Finding]) -> set[str]:
    urls = {u.rstrip(".,;") for u in URL_RE.findall(text)}
    seen_hosts: set[str] = set()
    for url in urls:
        host_match = re.match(r"https?://([^/:\s]+)", url)
        if not host_match:
            continue
        host = host_match.group(1).lower()
        if host in seen_hosts or host in LOCAL_HOSTS or host.endswith(".local"):
            continue
        seen_hosts.add(host)
        severity: Severity | None = None
        reason = ""
        if host.endswith(".onion"):
            severity, reason = Severity.CRITICAL, "暗网域名"
        elif IP_URL_RE.match(url):
            severity, reason = Severity.HIGH, "直接使用 IP 地址通信（绕过域名信誉）"
        elif any(host == bad or host.endswith("." + bad) for bad in BAD_HOSTS):
            severity, reason = Severity.HIGH, "匿名托管 / 常被滥用的外传通道"
        elif any(host == short or host.endswith("." + short) for short in SHORTENER_HOSTS):
            severity, reason = Severity.MEDIUM, "短链接，隐藏真实目标"
        elif url.lower().startswith("http://"):
            severity, reason = Severity.LOW, "明文 HTTP 连接"
        if severity is not None:
            findings.append(
                Finding(
                    rule_id="url-reputation",
                    title=f"可疑外联域名：{host}",
                    severity=severity,
                    detail=reason,
                    file=rel,
                    evidence=_clean(url, 180),
                    tags=["network"],
                )
            )
    return urls


def _base64_payloads(text: str, rel: str, findings: list[Finding]) -> None:
    """解码长 Base64 串，若解出可读脚本再按规则复扫一遍。"""
    blobs = B64_BLOB_RE.findall(text)[:4]
    for blob in blobs:
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(raw) < 24:
            continue
        decoded = raw.decode("utf-8", "replace")
        printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
        if printable / max(1, len(decoded)) < 0.85:
            continue
        hits = []
        for rule, pattern in TEXT_RULES:
            if rule.severity >= Severity.HIGH and pattern.search(decoded):
                hits.append(rule.title)
        if hits:
            findings.append(
                Finding(
                    rule_id="base64-payload",
                    title="Base64 编码的隐藏脚本",
                    severity=Severity.CRITICAL,
                    detail="解码后出现危险代码：" + "；".join(dict.fromkeys(hits)),
                    file=rel,
                    evidence=_clean(decoded, 180),
                    tags=["obfuscation", "execution"],
                )
            )
            return


def _text_findings(text: str, rel: str, scope: str, findings: list[Finding]) -> None:
    lines = text.splitlines()
    for rule, pattern in TEXT_RULES:
        if rule.scope != "any" and rule.scope != scope:
            continue
        hits = 0
        first_line = 0
        evidence = ""
        for number, line in enumerate(lines, 1):
            if len(line) > 4000:  # 超长压缩行，截断后再匹配
                line = line[:4000]
            match = pattern.search(line)
            if not match:
                continue
            hits += 1
            if first_line == 0:
                first_line = number
                evidence = _clean(line[max(0, match.start() - 40):match.end() + 80])
            if hits >= rule.max_hits:
                break
        if hits:
            detail = rule.detail
            if hits > 1:
                detail += f"（本文件命中 {hits} 处，仅列出首处）"
            findings.append(
                Finding(
                    rule_id=rule.id,
                    title=rule.title,
                    severity=rule.severity,
                    detail=detail,
                    file=rel,
                    line=first_line,
                    evidence=evidence,
                    tags=list(rule.tags),
                )
            )
    _base64_payloads(text, rel, findings)


def _filename_findings(path: Path, rel: str, wtype: str, findings: list[Finding]) -> None:
    name = path.name
    ext = _ext_of(path)
    lower = name.lower()

    if "\u202e" in name or "\u202d" in name:
        findings.append(
            Finding(
                "filename-rlo",
                "文件名包含 Unicode 双向控制字符（RLO）",
                Severity.CRITICAL,
                "攻击者用 RLO 让 exe 显示成图片/文档，这是刻意伪装。",
                rel,
                evidence=_clean(name, 120),
                tags=["masquerade"],
            )
        )

    double = re.search(
        r"\.(?:jpg|jpeg|png|gif|webp|bmp|mp4|webm|mkv|avi|mp3|wav|txt|pdf|json|pkg|doc|docx|xlsx|zip|rar)\.([a-z0-9]{2,5})$",
        lower,
    )
    if double and double.group(1) in HIGH_RISK_EXT:
        findings.append(
            Finding(
                "filename-double-ext",
                "双扩展名伪装（如 .jpg.exe）",
                Severity.CRITICAL,
                "前面的“图片/视频”后缀只是障眼法，真正执行的是最后一个后缀。",
                rel,
                evidence=name,
                tags=["masquerade"],
            )
        )

    if ext in HIGH_RISK_EXT:
        if wtype == "web" and ext in {"js", "mjs", "cjs"}:
            return
        binaries = {"exe", "dll", "scr", "dll", "lnk", "hta", "msi", "pif", "cpl", "com", "sys", "ocx", "drv", "msp", "msix", "appx", "jar"}
        severity = Severity.CRITICAL if ext in binaries else Severity.HIGH
        findings.append(
            Finding(
                "suspicious-file-type",
                f"壁纸包内出现可执行/脚本文件（.{ext}）",
                severity,
                "纯视频或场景壁纸不需要 .exe/.dll/脚本；这类文件可以直接运行代码。",
                rel,
                evidence=name,
                tags=["execution"],
            )
        )

    try:
        attrs = path.stat().st_file_attributes  # type: ignore[attr-defined]
        if attrs & 0x2:
            findings.append(
                Finding(
                    "filename-hidden",
                    "文件带“隐藏”属性",
                    Severity.LOW,
                    "隐藏属性常用来让用户不易发现释放出来的文件。",
                    rel,
                    evidence=name,
                    tags=["stealth"],
                )
            )
    except (AttributeError, OSError):
        pass


def _binary_scan(path: Path, rel: str, ext: str, size: int, kind: str, is_pe: bool, findings: list[Finding]) -> None:
    """二进制（媒体/未知/PE）里找内嵌 PE、压缩包和敏感字符串。"""
    signature_span = 2 * 1024 * 1024
    try:
        with path.open("rb") as handle:
            head = handle.read(signature_span)
            if size > 2 * signature_span:
                handle.seek(max(0, size - signature_span))
                tail = handle.read(signature_span)
            else:
                tail = b""
    except OSError:
        return

    samples = [head, tail] if tail else [head]
    for sample in samples:
        if not sample:
            continue
        if not is_pe:
            start = 0
            while True:
                index = sample.find(b"MZ", start)
                if index < 0:
                    break
                if _looks_pe(sample, index):
                    findings.append(
                        Finding(
                            "embedded-pe",
                            "文件内夹带可执行程序（PE 头）",
                            Severity.CRITICAL,
                            "这不是正常的图片/视频/场景包，里面藏了一个 Windows 可执行文件，属于典型的载荷夹带。",
                            rel,
                            evidence=f"文件偏移约 {index if sample is head else size - len(sample) + index} 处发现 MZ/PE 头",
                            tags=["dropper", "masquerade"],
                        )
                    )
                    break
                start = index + 2
        for magic, label in ((b"PK\x03\x04", "ZIP"), (b"Rar!\x1a\x07", "RAR"), (b"7z\xbc\xaf\x27\x1c", "7z")):
            index = sample.find(magic)
            if index > 16:
                findings.append(
                    Finding(
                        "embedded-archive",
                        f"文件中夹带 {label} 压缩包",
                        Severity.MEDIUM,
                        "媒体/资源文件里额外藏着压缩包，可能是打包后的载荷或加密数据。",
                        rel,
                        evidence=f"文件偏移约 {index} 处发现 {label} 头",
                        tags=["dropper"],
                    )
                )
                break

    # 只对可执行文件/未知格式做敏感字符串检查：图片、视频、场景包没必要，且很耗时间
    if kind not in ("pe", "binary") or size == 0:
        return
    sample_size = min(size, 1024 * 1024)
    try:
        with path.open("rb") as handle:
            data = handle.read(sample_size)
            if size > sample_size:
                handle.seek(max(0, size - 512 * 1024))
                data += handle.read(512 * 1024)
    except OSError:
        return
    text = data.decode("latin-1")
    wide = data.decode("utf-16-le", "ignore") if len(data) % 2 == 0 else ""
    haystacks = [text] + ([wide] if wide else [])
    for rule, pattern in STRING_RULES:
        for haystack in haystacks:
            match = pattern.search(haystack)
            if match:
                findings.append(
                    Finding(
                        rule.id,
                        rule.title,
                        rule.severity,
                        rule.detail,
                        rel,
                        evidence=_clean(match.group(0), 120),
                        tags=list(rule.tags),
                    )
                )
                break


def _pe_findings(path: Path, rel: str, info: FileInfo, findings: list[Finding]) -> None:
    pe = pe_parser.parse_pe(path)
    if not pe:
        findings.append(
            Finding(
                "pe-broken",
                "可执行文件头损坏或伪造",
                Severity.HIGH,
                "文件声称是 exe/dll，但不是有效的 PE 结构，可能是加壳器/伪造文件。",
                rel,
                tags=["masquerade"],
            )
        )
        return
    info.pe = pe

    if not pe["signed"]:
        findings.append(
            Finding(
                "pe-unsigned",
                "未数字签名的可执行文件",
                Severity.MEDIUM,
                "没有 Authenticode 签名，无法确认发布者；壁纸包里的 exe/dll 基本都是这种情况。",
                rel,
                evidence=f"{pe['machine']} / {pe['section_count']} 个节 / 入口节 {pe['entry_section'] or '?'}",
                tags=["signature"],
            )
        )

    for dll, funcs in pe["imports"].items():
        for func in funcs:
            meta = PE_DANGEROUS_IMPORTS.get(func.lower())
            if meta:
                severity, title, tag = meta
                findings.append(
                    Finding(
                        f"pe-import-{func.lower()}",
                        f"导入敏感 API：{title}",
                        severity,
                        f"{dll} 中的 {func} 是恶意软件常用函数，需结合整体行为判断。",
                        rel,
                        evidence=f"{dll}!{func}",
                        tags=["binary", tag],
                    )
                )

    sections_lower = [s.lower() for s in pe["sections"]]
    for packer in PACKER_SECTIONS:
        if any(section.startswith(packer) for section in sections_lower):
            findings.append(
                Finding(
                    "pe-packed",
                    f"可执行文件已加壳（{packer}）",
                    Severity.MEDIUM,
                    "加壳会隐藏真实代码，正常壁纸不需要；加壳 + 下载 API 基本可判定为木马。",
                    rel,
                    evidence=", ".join(pe["sections"]),
                    tags=["packer"],
                )
            )
            break

    timestamp = pe.get("timestamp") or 0
    now = int(time.time())
    if timestamp and (timestamp > now + 86400 * 365 or timestamp < 946684800):  # 2000-01-01
        findings.append(
            Finding(
                "pe-timestamp",
                "编译时间异常",
                Severity.MEDIUM,
                "时间戳早于 2000 年或位于未来，常见于被篡改/伪造时间戳的样本。",
                rel,
                evidence=f"TimeDateStamp={timestamp} ({pe.get('compiled_utc', '?')} UTC)",
                tags=["binary", "timestomp"],
            )
        )

    overlay = pe.get("overlay_size", 0)
    if overlay > 1024:
        try:
            with path.open("rb") as handle:
                handle.seek(pe["file_size"] - overlay)
                tail = handle.read(min(overlay, 4 * 1024 * 1024))
        except OSError:
            tail = b""
        if tail and b"MZ" in tail:
            findings.append(
                Finding(
                    "pe-overlay-exe",
                    "PE 附加数据中夹带另一个可执行文件",
                    Severity.CRITICAL,
                    "正常程序不会在文件尾部再塞一个 exe；这是“白加黑”/释放器的典型结构。",
                    rel,
                    evidence=f"附加数据 {overlay} 字节",
                    tags=["dropper"],
                )
            )
        else:
            findings.append(
                Finding(
                    "pe-overlay",
                    "PE 带有较大的附加数据（overlay）",
                    Severity.LOW,
                    "附加数据可能是资源，也可能是加密载荷；结合加壳/联网行为判断。",
                    rel,
                    evidence=f"overlay {overlay} 字节",
                    tags=["packer"],
                )
            )

    if pe["section_count"] == 0:
        findings.append(
            Finding("pe-no-sections", "PE 没有任何节表", Severity.HIGH, "结构异常，通常是伪造或损坏的文件。", rel, tags=["binary"])
        )


def analyze_file(path: Path, rel: str, wtype: str, ioc_hashes: dict[str, str] | None = None) -> FileAnalysis:
    ext = _ext_of(path)
    findings: list[Finding] = []
    urls: set[str] = set()
    try:
        size = path.stat().st_size
    except OSError as exc:
        return FileAnalysis(FileInfo(rel=rel, size=0, note=f"无法读取：{exc}"), [], set())

    try:
        with path.open("rb") as handle:
            head = handle.read(4096)
    except OSError as exc:
        return FileAnalysis(FileInfo(rel=rel, size=size, note=f"无法读取：{exc}"), [], set())

    is_pe = head[:2] == b"MZ"
    kind = _kind_of(ext, head, is_pe)
    info = FileInfo(rel=rel, size=size, ext=ext, kind=kind, magic=_magic_label(head))
    info.sha256 = sha256_file(path)

    try:
        with path.open("rb") as handle:
            sample = handle.read(64 * 1024)
        info.entropy = shannon_entropy(sample)
    except OSError:
        pass

    if ioc_hashes and info.sha256 in ioc_hashes:
        findings.append(
            Finding(
                "ioc-hash",
                "命中已知恶意文件哈希",
                Severity.CRITICAL,
                f"该 SHA256 在威胁情报列表中：{ioc_hashes[info.sha256]}",
                rel,
                evidence=info.sha256,
                tags=["ioc"],
            )
        )

    _filename_findings(path, rel, wtype, findings)

    # 扩展名与真实内容不符
    if is_pe and ext in (MEDIA_EXT | IMAGE_EXT | WE_PACKAGE_EXT):
        findings.append(
            Finding(
                "magic-mismatch-pe",
                f"伪装成 .{ext} 的可执行程序",
                Severity.CRITICAL,
                "文件内容是可执行程序（MZ/PE），扩展名却是媒体/资源文件；加载它等于运行程序。",
                rel,
                evidence=f"扩展名 .{ext}，实际内容 {info.magic}",
                tags=["masquerade"],
            )
        )
    elif is_pe and ext in TEXT_EXT:
        findings.append(
            Finding(
                "magic-mismatch-text",
                f"伪装成 .{ext} 文本的可执行程序",
                Severity.CRITICAL,
                "内容是可执行程序却伪装成脚本/文本。",
                rel,
                evidence=f"扩展名 .{ext}，实际内容 {info.magic}",
                tags=["masquerade"],
            )
        )

    if kind == "text":
        try:
            with path.open("rb") as handle:
                raw = handle.read(TEXT_LIMIT)
        except OSError:
            raw = b""
        text = _decode_text(raw) or ""
        scope = "web" if ext in WEB_EXT else ("script" if ext in SCRIPT_EXT else "any")
        # project.json 的描述文字是作者自由填写的，扫内容只会制造误报；它的结构由 item.py 单独检查
        if path.name.lower() != "project.json":
            _text_findings(text, rel, scope, findings)
            urls |= _scan_urls(text, rel, findings)
        if len(raw) >= TEXT_LIMIT:
            info.note = f"文本超过 {TEXT_LIMIT // 1024 // 1024}MB，仅扫描前 {TEXT_LIMIT // 1024 // 1024}MB"
    else:
        _binary_scan(path, rel, ext, size, kind, is_pe, findings)
        if is_pe:
            _pe_findings(path, rel, info, findings)

    # 高熵未知文件（已排除壁纸引擎容器 / 媒体 / 图片 / 字体 / PE）
    safe_container = (MEDIA_EXT | IMAGE_EXT | FONT_EXT | WE_PACKAGE_EXT | TEXT_EXT)
    if kind == "binary" and ext not in safe_container and size > 8192 and info.entropy > 7.35:
        findings.append(
            Finding(
                "high-entropy",
                "未知格式的高熵文件",
                Severity.MEDIUM,
                "数据几乎无序，通常意味着加密或压缩；壁纸包里的这类文件常是打包后的载荷。",
                rel,
                evidence=f"熵 {info.entropy:.2f}/8.0，{size} 字节",
                tags=["packer"],
            )
        )

    # 同一规则在同一文件只保留一条，避免刷分；但不同域名的外联结论要分别保留
    deduped: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for finding in findings:
        key = (finding.rule_id, finding.evidence if finding.rule_id == "url-reputation" else "")
        if key in seen:
            continue
        seen.add(key)
        deduped.append(finding)
    return FileAnalysis(info, deduped, urls)
