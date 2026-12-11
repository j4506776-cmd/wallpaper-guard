"""创意工坊条目（一个壁纸包）级别的分析：project.json 结构 + 目录内所有文件 + 评分。"""

from __future__ import annotations

import json
import os
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .analysis import FileAnalysis, _decode_text, analyze_file
from .defender import DefenderResult, scan_path as defender_scan_path
from .model import FileInfo, Finding, ItemReport, Severity
from .rules import WE_TYPES

MAX_FILES_PER_ITEM = 5000
PROJECT_KEYS_SUSPICIOUS = ("arguments", "command", "exec", "script", "run", "launch")


@dataclass
class ScanOptions:
    defender: str = "off"          # off / item / batch
    jobs: int = 4
    defender_timeout: int = 180
    ioc_hashes: dict[str, str] = field(default_factory=dict)
    follow_links: bool = False


def _severity_rank(value: Severity) -> int:
    return int(value)


def find_project_json(item_dir: Path) -> Path | None:
    direct = item_dir / "project.json"
    if direct.is_file():
        return direct
    for entry in item_dir.iterdir():
        if entry.is_file() and entry.name.lower() == "project.json":
            return entry
    return None


def load_project_json(path: Path) -> tuple[dict | None, str]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return None, f"读取失败：{exc}"
    text = _decode_text(raw) or ""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        # 少量壁纸的 project.json 带尾逗号/注释，做一次宽松修复再试
        relaxed = re.sub(r",\s*([}\]])", r"\1", text)
        relaxed = re.sub(r"^\s*//.*$", "", relaxed, flags=re.MULTILINE)
        try:
            data = json.loads(relaxed)
        except json.JSONDecodeError:
            return None, f"JSON 解析失败（第 {exc.lineno} 行）：{exc.msg}"
    if not isinstance(data, dict):
        return None, "project.json 顶层不是对象"
    return data, ""


def _project_findings(project: dict, rel: str, item_dir: Path) -> list[Finding]:
    findings: list[Finding] = []
    wtype = str(project.get("type", "") or "")
    wtype_lower = wtype.lower()

    if not wtype:
        findings.append(
            Finding(
                "project-no-type",
                "project.json 缺少 type 字段",
                Severity.LOW,
                "不是标准壁纸项目结构（可能是预设/依赖项），无法从类型上判断它会不会执行程序。",
                rel,
                tags=["structure"],
            )
        )
    elif wtype_lower not in WE_TYPES:
        findings.append(
            Finding(
                "project-unknown-type",
                f"未知的壁纸类型：{wtype}",
                Severity.MEDIUM,
                "壁纸引擎只支持 video/web/scene/application 等类型，未知类型可能被篡改。",
                rel,
                tags=["structure"],
            )
        )

    if wtype_lower == "application":
        findings.append(
            Finding(
                "project-application-type",
                "应用型壁纸：会直接运行外部程序",
                Severity.HIGH,
                "application 类型会把包里的程序当桌面程序运行。除非你完全信任作者，否则不建议订阅此类壁纸。",
                rel,
                tags=["execution"],
            )
        )

    target = project.get("file")
    if isinstance(target, str) and target.strip():
        value = target.strip()
        if re.match(r"^(?:[a-zA-Z]:[\\/]|\\\\)", value):
            findings.append(
                Finding(
                    "project-absolute-path",
                    "壁纸入口指向绝对路径 / 网络路径",
                    Severity.CRITICAL,
                    f"file 字段是「{value}」，会加载壁纸目录之外的文件（甚至局域网共享），属于刻意越权。",
                    rel,
                    tags=["execution", "traversal"],
                )
            )
        elif ".." in value.replace("\\", "/").split("/"):
            findings.append(
                Finding(
                    "project-traversal",
                    "壁纸入口使用 ../ 跳出目录",
                    Severity.CRITICAL,
                    f"file 字段是「{value}」，指向壁纸包外面，可能在加载系统里的其他程序。",
                    rel,
                    tags=["execution", "traversal"],
                )
            )
        else:
            candidate = (item_dir / value).resolve()
            try:
                candidate.relative_to(item_dir.resolve())
            except ValueError:
                findings.append(
                    Finding(
                        "project-escape",
                        "壁纸入口解析后跑到包外",
                        Severity.CRITICAL,
                        f"file 字段是「{value}」，实际指向 {candidate}。",
                        rel,
                        tags=["traversal"],
                    )
                )
            else:
                if wtype_lower in ("video", "web", "webpage", "application") and not candidate.exists():
                    findings.append(
                        Finding(
                            "project-missing-entry",
                            "壁纸入口文件不存在",
                            Severity.LOW,
                            f"project.json 指向「{value}」，但包里没有这个文件。",
                            rel,
                            tags=["structure"],
                        )
                    )
                if wtype_lower == "scene" and not (item_dir / "scene.pkg").is_file():
                    findings.append(
                        Finding(
                            "project-missing-pkg",
                            "场景壁纸缺少 scene.pkg",
                            Severity.LOW,
                            "scene 类型的壁纸数据应打包在 scene.pkg 中；缺失说明包不完整或被改动。",
                            rel,
                            tags=["structure"],
                        )
                    )

    for key in PROJECT_KEYS_SUSPICIOUS:
        if key in project and key != "file":
            findings.append(
                Finding(
                    f"project-key-{key}",
                    f"project.json 出现可疑字段「{key}」",
                    Severity.HIGH,
                    f"标准壁纸项目不需要「{key}」字段，它通常用于传递启动参数/命令。",
                    rel,
                    evidence=str(project.get(key))[:180],
                    tags=["structure", "execution"],
                )
            )

    workshop_id = project.get("workshopid")
    if workshop_id and str(workshop_id) != item_dir.name:
        findings.append(
            Finding(
                "project-workshopid-mismatch",
                "project.json 的 workshopid 与目录不一致",
                Severity.LOW,
                f"文件里写的是 {workshop_id}，实际目录是 {item_dir.name}；可能是复制/篡改的项目。",
                rel,
                tags=["structure"],
            )
        )

    try:
        if rel and (item_dir / rel).stat().st_size > 1024 * 1024:
            findings.append(
                Finding(
                    "project-huge",
                    "project.json 异常巨大",
                    Severity.LOW,
                    "超过 1MB 的 project.json 很少见，可能塞入了额外数据。",
                    rel,
                    tags=["structure"],
                )
            )
    except OSError:
        pass

    return findings


def _pick_files(item_dir: Path, follow_links: bool) -> tuple[list[Path], list[str]]:
    files: list[Path] = []
    notes: list[str] = []
    for root, dirs, names in os.walk(item_dir, followlinks=follow_links):
        dirs[:] = [d for d in dirs if d not in {"__pycache__"}]
        for name in names:
            full = Path(root) / name
            try:
                if full.is_symlink() and not follow_links:
                    notes.append(f"跳过符号链接：{full.relative_to(item_dir)}")
                    continue
            except OSError:
                continue
            files.append(full)
            if len(files) >= MAX_FILES_PER_ITEM:
                notes.append(f"文件数超过 {MAX_FILES_PER_ITEM}，只分析前 {MAX_FILES_PER_ITEM} 个")
                return files, notes
    return files, notes


def analyze_item(
    item_dir: Path,
    options: ScanOptions,
    progress: Callable[[str, int, int], None] | None = None,
) -> ItemReport:
    item_dir = item_dir.resolve()
    report = ItemReport(item_id=item_dir.name, path=str(item_dir))

    files, notes = _pick_files(item_dir, options.follow_links)
    report.findings.extend(
        Finding("item-note", note, Severity.INFO, "", tags=["note"]) for note in notes
    )

    project_path = find_project_json(item_dir)
    project: dict | None = None
    if project_path is None:
        report.findings.append(
            Finding(
                "no-project-json",
                "缺少 project.json",
                Severity.LOW if not files else Severity.MEDIUM,
                "壁纸引擎的每个项目都必须有 project.json；缺失说明目录结构异常或被改动。",
                tags=["structure"],
            )
        )
    else:
        project, error = load_project_json(project_path)
        rel_project = str(project_path.relative_to(item_dir))
        if error:
            report.findings.append(
                Finding(
                    "project-parse-error",
                    "project.json 无法解析",
                    Severity.MEDIUM,
                    error + "。损坏的清单可能掩盖真实内容。",
                    rel_project,
                    tags=["structure"],
                )
            )
        if project:
            report.title = str(project.get("title") or "")
            report.wtype = str(project.get("type") or "")
            report.findings.extend(_project_findings(project, rel_project, item_dir))

    report.size_bytes = sum(f.stat().st_size for f in files if f.exists())
    report.file_count = len(files)

    analyses: list[FileAnalysis] = [None] * len(files)  # type: ignore[list-item]
    lock_progress = {"done": 0}
    total = len(files)

    def work(index: int, path: Path) -> tuple[int, FileAnalysis | None]:
        rel = str(path.relative_to(item_dir))
        try:
            result = analyze_file(path, rel, report.wtype, options.ioc_hashes)
        except Exception as exc:  # 单个文件失败不影响整体
            result = FileAnalysis(
                info=FileInfo(rel=rel, size=0, note=f"分析失败：{exc}"),
                findings=[
                    Finding("file-error", "文件分析失败", Severity.INFO, f"{type(exc).__name__}: {exc}", rel, tags=["error"])
                ],
            )
        return index, result

    if options.jobs > 1 and total > 1:
        with ThreadPoolExecutor(max_workers=options.jobs) as pool:
            futures = [pool.submit(work, i, path) for i, path in enumerate(files)]
            for future in futures:
                index, result = future.result()
                analyses[index] = result
                lock_progress["done"] += 1
                if progress:
                    progress(report.item_id, lock_progress["done"], total)
    else:
        for index, path in enumerate(files):
            _, result = work(index, path)
            analyses[index] = result
            if progress:
                progress(report.item_id, index + 1, total)

    urls: set[str] = set()
    for result in analyses:
        if result is None:
            continue
        report.files.append(result.info)
        report.findings.extend(result.findings)
        urls |= result.urls

    if urls:
        report.findings.append(
            Finding(
                "url-summary",
                f"包内共出现 {len(urls)} 个外部链接",
                Severity.INFO,
                "；".join(sorted(urls)[:12]) + ("…" if len(urls) > 12 else ""),
                tags=["network"],
            )
        )

    if options.defender == "item":
        result = defender_scan_path(item_dir, timeout=options.defender_timeout)
        report.defender = result
        report.findings.extend(_defender_findings(result, item_dir))

    report.findings.sort(key=lambda f: (-_severity_rank(f.severity), f.file, f.line))
    report.score = min(100, sum(f.severity.weight for f in report.findings))
    report.verdict = _verdict(report, report.findings, options.defender)
    return report


def _defender_findings(result: DefenderResult, item_dir: Path) -> list[Finding]:
    findings: list[Finding] = []
    if result.error and not result.found:
        findings.append(
            Finding(
                "defender-error",
                "Defender 扫描未完成",
                Severity.INFO,
                result.error,
                tags=["defender"],
            )
        )
    for threat in result.threats:
        findings.append(
            Finding(
                "defender-detection",
                f"Windows Defender 检出：{threat.get('name') or '未知威胁'}",
                Severity.CRITICAL,
                "这是基于微软病毒库的签名/启发式判定，可信度高于静态规则。",
                threat.get("file", ""),
                evidence=threat.get("name", ""),
                tags=["defender", "signature"],
            )
        )
    return findings


def _verdict(report: ItemReport, findings: list[Finding], defender_mode: str) -> str:
    if report.error:
        return "error"
    if any(f.severity >= Severity.CRITICAL for f in findings):
        return "malicious"
    if report.defender and report.defender.found:
        return "malicious"
    if any(f.severity >= Severity.HIGH for f in findings):
        return "suspicious"
    if report.score >= 9:
        return "low"
    return "clean"
