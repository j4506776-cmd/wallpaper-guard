"""扫描结果的数据模型。"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    """严重程度，数值越大越危险。"""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return {
            Severity.INFO: "提示",
            Severity.LOW: "低危",
            Severity.MEDIUM: "中危",
            Severity.HIGH: "高危",
            Severity.CRITICAL: "严重",
        }[self]

    @property
    def key(self) -> str:
        return {
            Severity.INFO: "info",
            Severity.LOW: "low",
            Severity.MEDIUM: "medium",
            Severity.HIGH: "high",
            Severity.CRITICAL: "critical",
        }[self]

    @property
    def weight(self) -> int:
        return {
            Severity.INFO: 0,
            Severity.LOW: 3,
            Severity.MEDIUM: 9,
            Severity.HIGH: 24,
            Severity.CRITICAL: 60,
        }[self]

    @classmethod
    def parse(cls, text: str) -> "Severity":
        table = {
            "info": cls.INFO,
            "low": cls.LOW,
            "medium": cls.MEDIUM,
            "high": cls.HIGH,
            "critical": cls.CRITICAL,
            "严重": cls.CRITICAL,
            "高危": cls.HIGH,
            "中危": cls.MEDIUM,
            "低危": cls.LOW,
            "提示": cls.INFO,
        }
        return table[text.strip().lower()]


VERDICT_LABELS = {
    "malicious": "恶意/木马",
    "suspicious": "高度可疑",
    "low": "轻微异常",
    "clean": "未见异常",
    "error": "分析失败",
}


@dataclass
class Finding:
    """一条检测结论。"""

    rule_id: str
    title: str
    severity: Severity
    detail: str = ""
    file: str = ""
    line: int = 0
    evidence: str = ""
    tags: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.key,
            "severity_label": self.severity.label,
            "detail": self.detail,
            "file": self.file,
            "line": self.line,
            "evidence": self.evidence,
            "tags": self.tags,
            "extra": self.extra,
        }


@dataclass
class FileInfo:
    """单个文件的静态特征。"""

    rel: str
    size: int
    sha256: str = ""
    kind: str = "binary"  # text / binary / pe / media / image / package
    ext: str = ""
    entropy: float = 0.0
    magic: str = ""
    pe: dict[str, Any] | None = None
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = {
            "rel": self.rel,
            "size": self.size,
            "sha256": self.sha256,
            "kind": self.kind,
            "ext": self.ext,
            "entropy": round(self.entropy, 2),
            "magic": self.magic,
            "note": self.note,
        }
        if self.pe:
            data["pe"] = self.pe
        return data


@dataclass
class SignatureUpdate:
    """启动时联网更新 Defender 病毒库的结果。"""

    status: str = "skipped"  # updated / current / failed / timeout / skipped
    before: str = ""
    after: str = ""
    message: str = ""
    duration_sec: float = 0.0
    exit_code: int = 0

    def describe(self) -> str:
        if self.status == "updated":
            return f"{self.before or '?'} → {self.after}（已更新，{self.duration_sec:.0f}s）"
        if self.status == "current":
            return f"{self.after or self.before or '?'} 已是最新（{self.duration_sec:.0f}s）"
        if self.status == "timeout":
            return f"更新超时（>{self.message}）"
        if self.status == "failed":
            return f"更新失败：{self.message}"
        return "已跳过"

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "before": self.before,
            "after": self.after,
            "message": self.message,
            "duration_sec": round(self.duration_sec, 1),
            "exit_code": self.exit_code,
            "describe": self.describe(),
        }


@dataclass
class DefenderResult:
    """Windows Defender 命令行扫描结果。"""

    scanned_path: str = ""
    found: bool = False
    threats: list[dict[str, str]] = field(default_factory=list)
    exit_code: int = 0
    error: str = ""
    raw_tail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanned_path": self.scanned_path,
            "found": self.found,
            "threats": self.threats,
            "exit_code": self.exit_code,
            "error": self.error,
            "raw_tail": self.raw_tail,
        }


@dataclass
class ItemReport:
    """一个创意工坊条目的扫描结果。"""

    item_id: str
    path: str
    title: str = ""
    wtype: str = ""
    size_bytes: int = 0
    file_count: int = 0
    files: list[FileInfo] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    defender: DefenderResult | None = None
    error: str = ""
    score: int = 0
    verdict: str = "clean"

    def to_dict(self) -> dict[str, Any]:
        return {
            "item_id": self.item_id,
            "path": self.path,
            "title": self.title,
            "type": self.wtype,
            "size_bytes": self.size_bytes,
            "file_count": self.file_count,
            "files": [f.to_dict() for f in self.files],
            "findings": [f.to_dict() for f in self.findings],
            "defender": self.defender.to_dict() if self.defender else None,
            "error": self.error,
            "score": self.score,
            "verdict": self.verdict,
            "verdict_label": VERDICT_LABELS.get(self.verdict, self.verdict),
        }

    @property
    def max_severity(self) -> Severity:
        if not self.findings:
            return Severity.INFO
        return max(f.severity for f in self.findings)

    def count_by_severity(self) -> dict[str, int]:
        counts = {s.key: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.key] += 1
        return counts


@dataclass
class ScanReport:
    """一次完整扫描的结果。"""

    roots: list[str] = field(default_factory=list)
    items: list[ItemReport] = field(default_factory=list)
    started_at: str = ""
    finished_at: str = ""
    duration_sec: float = 0.0
    host: str = ""
    tool_version: str = ""
    defender_engine: str = ""
    defender_signature: str = ""
    signature_update: SignatureUpdate | None = None
    cleanup: dict[str, Any] | None = None
    notes: list[str] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        result = {key: 0 for key in VERDICT_LABELS}
        for item in self.items:
            result[item.verdict] = result.get(item.verdict, 0) + 1
        return result

    def totals(self) -> dict[str, Any]:
        counts = self.counts()
        return {
            "items": len(self.items),
            "files": sum(i.file_count for i in self.items),
            "bytes": sum(i.size_bytes for i in self.items),
            "malicious": counts.get("malicious", 0),
            "suspicious": counts.get("suspicious", 0),
            "low": counts.get("low", 0),
            "clean": counts.get("clean", 0),
            "error": counts.get("error", 0),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "wallpaper-guard",
            "tool_version": self.tool_version,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_sec": round(self.duration_sec, 2),
            "host": self.host,
            "roots": self.roots,
            "defender_engine": self.defender_engine,
            "defender_signature": self.defender_signature,
            "signature_update": self.signature_update.to_dict() if self.signature_update else None,
            "cleanup": self.cleanup,
            "notes": self.notes,
            "totals": self.totals(),
            "items": [i.to_dict() for i in self.items],
        }
