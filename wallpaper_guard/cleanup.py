"""清理：收集“病毒文件”、删除、输出坐标、清理后复扫。

安全底线：
* 只处理严重度为「高危/严重」且落在工坊目录内的单个文件；
* 默认必须用户明确回答 y 才删除，回车/超时/非交互一律按“不删”处理；
* project.json 只有在「严重」结论（入口越界/绝对路径）时才会被删，避免误删普通配置；
* 删除前后都校验路径没有跑出工坊目录。
"""

from __future__ import annotations

import hashlib
import sys
from dataclasses import dataclass, field
from pathlib import Path

from .model import ItemReport, Severity

SKIP_RULES = {"url-summary", "file-error", "defender-error", "item-note", "item-error"}


@dataclass
class Target:
    """一个待清除的文件。"""

    path: Path
    item_id: str
    rel: str
    severity: Severity
    rules: list[str] = field(default_factory=list)
    lines: list[int] = field(default_factory=list)
    sha256: str = ""

    def to_dict(self) -> dict[str, str | int]:
        return {
            "path": str(self.path),
            "item_id": self.item_id,
            "rel": self.rel,
            "severity": self.severity.key,
            "rules": self.rules,
            "lines": self.lines,
            "sha256": self.sha256,
        }


def _inside(path: Path, roots: list[Path]) -> bool:
    for root in roots:
        try:
            path.relative_to(root.resolve())
            return True
        except (ValueError, OSError):
            continue
    return False


def collect_targets(items: list[ItemReport], roots: list[Path]) -> list[Target]:
    """把「恶意/可疑」条目里高危及以上的文件级命中汇总成待删列表。"""
    by_path: dict[str, Target] = {}
    for item in items:
        if item.verdict not in ("malicious", "suspicious"):
            continue
        item_dir = Path(item.path)
        hashes = {info.rel: info.sha256 for info in item.files}
        for finding in item.findings:
            if finding.severity < Severity.HIGH or not finding.file:
                continue
            if finding.rule_id in SKIP_RULES:
                continue
            rel = finding.file
            path = Path(rel) if Path(rel).is_absolute() else (item_dir / rel)
            try:
                path = path.resolve()
            except OSError:
                continue
            if not path.is_file() and not path.is_symlink():
                continue
            if not _inside(path, roots):
                continue
            if path.name.lower() == "project.json" and finding.severity < Severity.CRITICAL:
                continue
            key = str(path).lower()
            target = by_path.get(key)
            if target is None:
                target = Target(
                    path=path,
                    item_id=item.item_id,
                    rel=rel,
                    severity=finding.severity,
                    sha256=hashes.get(rel, ""),
                )
                by_path[key] = target
            target.severity = max(target.severity, finding.severity)
            if finding.rule_id not in target.rules:
                target.rules.append(finding.rule_id)
            if finding.line and finding.line not in target.lines:
                target.lines.append(finding.line)
    return sorted(by_path.values(), key=lambda t: (-int(t.severity), str(t.path)))


def format_coordinates(targets: list[Target], indent: str = "  ") -> str:
    """病毒文件坐标：完整路径 + 行号 + 命中规则 + SHA256。"""
    lines: list[str] = []
    for target in targets:
        line_info = f":{target.lines[0]}" if target.lines else ""
        lines.append(f"{indent}[{target.severity.label}] {target.path}{line_info}")
        lines.append(
            f"{indent}      条目 {target.item_id} ｜ 命中 {', '.join(target.rules) or '?'}"
            + (f" ｜ SHA256 {target.sha256}" if target.sha256 else "")
        )
    return "\n".join(lines)


def delete_targets(targets: list[Target]) -> tuple[list[Target], list[tuple[Target, str]]]:
    """删除文件，返回 (成功列表, [(失败目标, 原因)])。"""
    deleted: list[Target] = []
    failed: list[tuple[Target, str]] = []
    for target in targets:
        try:
            if target.path.is_symlink():
                target.path.unlink()
            elif target.path.is_file():
                target.path.unlink()
            else:
                failed.append((target, "目标已不是普通文件"))
                continue
        except OSError as exc:
            failed.append((target, str(exc)))
            continue
        deleted.append(target)
    return deleted, failed


def ask_yes(prompt: str) -> bool:
    try:
        answer = input(prompt)
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return answer.strip().lower() in {"y", "yes", "是", "1", "s"}


def unresolved_items(items: list[ItemReport], targets: list[Target]) -> list[ItemReport]:
    """判定为恶意/可疑、但没有可删文件的条目（例如只有 application 配置问题）。"""
    targeted = {target.item_id for target in targets}
    return [
        item
        for item in items
        if item.verdict in ("malicious", "suspicious") and item.item_id not in targeted
    ]


def format_unresolved(items: list[ItemReport], indent: str = "  ") -> str:
    lines: list[str] = []
    for item in items:
        rules = [
            finding.rule_id
            for finding in item.findings
            if finding.severity >= Severity.HIGH
        ]
        lines.append(f"{indent}[{item.max_severity.label}] 条目 {item.item_id}  {item.path}")
        lines.append(f"{indent}      命中 {', '.join(dict.fromkeys(rules)) or '?'}（无独立病毒文件，需人工处理）")
    return "\n".join(lines)


def write_coordinates(path: Path, targets: list[Target], stamp: str, unresolved: list[ItemReport] | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "Wallpaper Guard 病毒文件坐标",
        f"生成时间：{stamp}",
        f"共 {len(targets)} 个可删除文件（未删除）",
        "",
    ]
    for target in targets:
        lines.append(f"[{target.severity.label}] {target.path}")
        if target.lines:
            lines.append(f"    行号：{', '.join(str(n) for n in target.lines)}")
        lines.append(f"    条目：{target.item_id}")
        lines.append(f"    命中规则：{', '.join(target.rules) or '?'}")
        if target.sha256:
            lines.append(f"    SHA256：{target.sha256}")
        lines.append("")
    if unresolved:
        lines.append("以下条目无法通过删除单个文件清除，建议在 Steam 取消订阅后删除整个目录：")
        lines.append("")
        for item in unresolved:
            rules = [f.rule_id for f in item.findings if f.severity >= Severity.HIGH]
            lines.append(f"[{item.max_severity.label}] {item.path}")
            lines.append(f"    条目：{item.item_id} ｜ 命中规则：{', '.join(dict.fromkeys(rules)) or '?'}")
            lines.append("")
    lines.append("处置建议：在 Steam 中取消订阅对应条目，删除整个条目目录，")
    lines.append("或在确认后重新运行并选择 y 由本工具删除上述文件。")
    path.write_text("\n".join(lines), encoding="utf-8")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()
