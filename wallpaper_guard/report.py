"""输出：终端摘要、JSON、独立 HTML 报告。"""

from __future__ import annotations

import html
import json
import os
import sys
from datetime import datetime
from pathlib import Path

from .model import ItemReport, ScanReport, Severity, VERDICT_LABELS

RESET = "\033[0m"
COLORS = {
    "critical": "\033[97;41m",
    "high": "\033[91m",
    "medium": "\033[93m",
    "low": "\033[94m",
    "info": "\033[90m",
    "clean": "\033[92m",
    "suspicious": "\033[95m",
    "malicious": "\033[97;41m",
    "error": "\033[90m",
    "bold": "\033[1m",
    "dim": "\033[2m",
}
VERDICT_COLOR = {
    "malicious": "critical",
    "suspicious": "suspicious",
    "low": "medium",
    "clean": "clean",
    "error": "info",
}


def _enable_ansi() -> bool:
    if not sys.stdout.isatty():
        return False
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
        except Exception:
            return False
    return True


def human_size(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{size} B"


def _truncate(text: str, width: int) -> str:
    text = text.replace("\n", " ")
    return text if len(text) <= width else text[: max(0, width - 1)] + "…"


def print_console(report: ScanReport, show_all: bool = False, color: bool | None = None) -> None:
    use_color = _enable_ansi() if color is None else color

    def paint(text: str, key: str) -> str:
        if not use_color or key not in COLORS:
            return text
        return f"{COLORS[key]}{text}{RESET}"

    totals = report.totals()
    print()
    print(paint(" Wallpaper Guard ", "bold") + paint(f"  v{report.tool_version}", "dim"))
    print(f" 扫描目录：{', '.join(report.roots) or '(无)'}")
    print(
        f" 条目 {totals['items']} 个 / 文件 {totals['files']} 个 / {human_size(totals['bytes'])}"
        f" / 用时 {report.duration_sec:.1f}s"
    )
    if report.defender_engine or report.defender_signature:
        print(f" Defender 引擎 {report.defender_engine or '?'}，病毒库 {report.defender_signature or '?'}")
    if report.signature_update:
        status = report.signature_update.status
        key = "clean" if status in ("updated", "current") else ("medium" if status in ("failed", "timeout") else "dim")
        print(" 病毒库更新：" + paint(report.signature_update.describe(), key))
    print()
    print(
        "  "
        + paint(f"恶意 {totals['malicious']}", "critical")
        + "   "
        + paint(f"可疑 {totals['suspicious']}", "suspicious")
        + "   "
        + paint(f"轻微 {totals['low']}", "medium")
        + "   "
        + paint(f"干净 {totals['clean']}", "clean")
        + (f"   失败 {totals['error']}" if totals["error"] else "")
    )
    print()

    header = f"  {'风险':<8}{'条目 ID':<14}{'类型':<12}{'大小':>10}  {'标题 / 主要问题'}"
    print(paint(header, "bold"))
    print(paint("  " + "─" * 96, "dim"))

    ordered = sorted(
        report.items,
        key=lambda i: (-int(i.max_severity), -i.score, i.item_id),
    )
    for item in ordered:
        if not show_all and item.verdict == "clean":
            continue
        badge = f"[{VERDICT_LABELS.get(item.verdict, item.verdict)}]"
        line = (
            f"  {paint(f'{badge:<8}', VERDICT_COLOR.get(item.verdict, 'info'))}"
            f"{item.item_id:<14}{_truncate(item.wtype or '?', 11):<12}"
            f"{human_size(item.size_bytes):>10}  {_truncate(item.title or '(无标题)', 46)}"
        )
        print(line)
        interesting = [f for f in item.findings if f.severity >= Severity.MEDIUM][:2]
        if not interesting:
            interesting = [f for f in item.findings if f.severity == Severity.LOW][:1]
        for finding in interesting:
            location = f" ({finding.file}{':' + str(finding.line) if finding.line else ''})" if finding.file else ""
            print(
                f"      {paint('· ' + finding.title, finding.severity.key)}"
                f"{paint(_truncate(location, 60), 'dim')}"
            )
    if not show_all and totals["clean"]:
        print(paint(f"  （{totals['clean']} 个干净条目未显示，加 --all 查看全部）", "dim"))
    print()


def write_json(report: ScanReport, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")


def _badge(text: str, kind: str) -> str:
    return f'<span class="badge badge-{kind}">{html.escape(text)}</span>'


def _render_findings(findings, level: str = "") -> str:
    rows = []
    for finding in findings:
        location = ""
        if finding.file:
            location = f"{finding.file}" + (f":{finding.line}" if finding.line else "")
        evidence = (
            f'<div class="evidence"><code>{html.escape(finding.evidence)}</code></div>'
            if finding.evidence
            else ""
        )
        rows.append(
            f"""<li class="finding sev-{finding.severity.key}">
  <div class="finding-head">{_badge(finding.severity.label, finding.severity.key)}<span class="finding-title">{html.escape(finding.title)}</span>
  <span class="rule-id">{html.escape(finding.rule_id)}</span></div>
  <div class="finding-detail">{html.escape(finding.detail)}</div>
  {f'<div class="finding-loc">{html.escape(location)}</div>' if location else ''}
  {evidence}
</li>"""
        )
    return "\n".join(rows)


def _render_files(item: ItemReport) -> str:
    if not item.files:
        return '<p class="muted">（无文件）</p>'
    rows = []
    for info in sorted(item.files, key=lambda f: (-f.size, f.rel)):
        note = f'<span class="muted">{html.escape(info.note)}</span>' if info.note else ""
        rows.append(
            f"""<tr>
  <td class="mono">{html.escape(info.rel)}</td>
  <td class="num">{human_size(info.size)}</td>
  <td>{html.escape(info.kind)}</td>
  <td class="num">{info.entropy:.2f}</td>
  <td class="mono hash" title="{info.sha256}">{html.escape(info.sha256[:16])}…</td>
  <td>{note}</td>
</tr>"""
        )
    return f"""<details class="files"><summary>文件清单（{len(item.files)} 个）</summary>
<table class="file-table">
<thead><tr><th>文件</th><th>大小</th><th>类型</th><th>熵</th><th>SHA256</th><th>备注</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table></details>"""


def _render_item(item: ItemReport) -> str:
    verdict = VERDICT_LABELS.get(item.verdict, item.verdict)
    counts = item.count_by_severity()
    chips = "".join(
        f'<span class="chip chip-{key}">{counts[key]} {Severity.parse(key).label}</span>'
        for key in ("critical", "high", "medium", "low")
        if counts[key]
    )
    defender = ""
    if item.defender:
        if item.defender.error:
            defender = f'<p class="muted">Defender：{html.escape(item.defender.error)}</p>'
        elif item.defender.found:
            names = "、".join(html.escape(t.get("name", "")) for t in item.defender.threats) or "已检出"
            defender = f'<p class="defender-hit">Defender 检出：{names}</p>'
        else:
            defender = '<p class="muted">Defender：未检出</p>'
    findings = _render_findings(item.findings)
    empty = '<p class="muted">没有发现可疑项。</p>' if not item.findings else ""
    return f"""<article class="item {'clean' if item.verdict == 'clean' else 'flagged'}" data-verdict="{item.verdict}" data-search="{html.escape((item.title + ' ' + item.item_id + ' ' + item.wtype).lower())}">
  <header class="item-head">
    <div class="item-title">
      <span class="verdict verdict-{item.verdict}">{html.escape(verdict)}</span>
      <h2>{html.escape(item.title or '(无标题)')}</h2>
      <span class="item-id">#{item.item_id}</span>
      <span class="item-type">{html.escape(item.wtype or '未知类型')}</span>
    </div>
    <div class="item-meta">
      <span>评分 <b>{item.score}</b>/100</span>
      <span>{human_size(item.size_bytes)}</span>
      <span>{item.file_count} 个文件</span>
      {chips}
    </div>
  </header>
  {defender}
  {'' if not item.findings else f'<ul class="findings">{findings}</ul>'}
  {empty}
  {_render_files(item)}
  <p class="path mono">{html.escape(item.path)}</p>
</article>"""


def _render_cleanup(report: ScanReport) -> str:
    cleanup = report.cleanup or {}
    deleted = cleanup.get("deleted") or []
    failed = cleanup.get("failed") or []
    before = cleanup.get("before_counts") or {}
    after = cleanup.get("after_counts") or {}
    rows = "".join(
        f'<li class="mono">{html.escape(str(item.get("path", "")))}</li>' for item in deleted[:200]
    )
    failed_rows = "".join(
        f'<li class="mono">{html.escape(str(item.get("target", {}).get("path", "")))}'
        f'<span class="muted">（{html.escape(str(item.get("error", "")))}）</span></li>'
        for item in failed
    )
    return f"""<div class="cleanup">
  <h3>清理结果</h3>
  <p>已删除 <b>{len(deleted)}</b> 个文件，失败 <b>{len(failed)}</b> 个。复扫对比：
     恶意 {before.get('malicious', 0)} → <b>{after.get('malicious', 0)}</b>，
     可疑 {before.get('suspicious', 0)} → <b>{after.get('suspicious', 0)}</b>。</p>
  {f'<details><summary>已删除文件（{len(deleted)}）</summary><ul>{rows}</ul></details>' if rows else ''}
  {f'<details><summary>删除失败（{len(failed)}）</summary><ul>{failed_rows}</ul></details>' if failed_rows else ''}
</div>"""


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Wallpaper Guard 扫描报告 __TIME__</title>
<style>
:root {
  --bg: #0f1115; --panel: #171a21; --panel2: #1e222b; --text: #e6e8ee; --muted: #8b93a7;
  --border: #2a2f3a; --critical: #ff4d4f; --high: #ff7a45; --medium: #faad14;
  --low: #4dabf7; --info: #8c8c8c; --clean: #52c41a;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text); font: 14px/1.6 "Segoe UI", "Microsoft YaHei", system-ui, sans-serif; }
.wrap { max-width: 1180px; margin: 0 auto; padding: 28px 20px 80px; }
h1 { font-size: 26px; margin: 0 0 6px; letter-spacing: .5px; }
h1 small { font-size: 13px; color: var(--muted); font-weight: 400; margin-left: 8px; }
.meta { color: var(--muted); font-size: 13px; margin-bottom: 22px; }
.meta b { color: var(--text); font-weight: 600; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin: 20px 0 6px; }
.card { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; }
.card .num { font-size: 28px; font-weight: 700; line-height: 1.1; }
.card .label { color: var(--muted); font-size: 12px; margin-top: 4px; }
.card.critical .num { color: var(--critical); } .card.suspicious .num { color: var(--high); }
.card.low .num { color: var(--medium); } .card.clean .num { color: var(--clean); }
.toolbar { position: sticky; top: 0; z-index: 5; background: rgba(15,17,21,.94); backdrop-filter: blur(6px); padding: 14px 0 12px; margin: 28px 0 8px; border-bottom: 1px solid var(--border); display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
.toolbar button { background: var(--panel); color: var(--text); border: 1px solid var(--border); border-radius: 999px; padding: 6px 14px; cursor: pointer; font-size: 13px; }
.toolbar button.active { background: #2b3a55; border-color: #4b6a9b; }
.toolbar input { flex: 1; min-width: 220px; background: var(--panel); border: 1px solid var(--border); border-radius: 8px; color: var(--text); padding: 8px 12px; font-size: 13px; }
.item { background: var(--panel); border: 1px solid var(--border); border-left: 4px solid #3a4152; border-radius: 12px; padding: 16px 18px; margin: 14px 0; }
.item.flagged { border-left-color: var(--high); }
.item.clean { border-left-color: var(--clean); opacity: .92; }
.item-head { display: flex; justify-content: space-between; gap: 16px; flex-wrap: wrap; }
.item-title { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.item-title h2 { font-size: 17px; margin: 0; font-weight: 600; }
.item-id, .item-type, .item-meta { color: var(--muted); font-size: 12px; }
.item-meta { display: flex; gap: 14px; flex-wrap: wrap; align-items: center; }
.item-meta b { color: var(--text); }
.verdict { font-size: 12px; padding: 2px 9px; border-radius: 999px; font-weight: 600; }
.verdict-malicious { background: rgba(255,77,79,.16); color: var(--critical); border: 1px solid rgba(255,77,79,.45); }
.verdict-suspicious { background: rgba(255,122,69,.14); color: var(--high); border: 1px solid rgba(255,122,69,.45); }
.verdict-low { background: rgba(250,173,20,.12); color: var(--medium); border: 1px solid rgba(250,173,20,.4); }
.verdict-clean { background: rgba(82,196,26,.12); color: var(--clean); border: 1px solid rgba(82,196,26,.4); }
.verdict-error { background: rgba(140,140,140,.15); color: var(--muted); }
.badge { display: inline-block; font-size: 11px; padding: 1px 8px; border-radius: 4px; font-weight: 600; white-space: nowrap; }
.badge-critical { background: var(--critical); color: #14060a; }
.badge-high { background: var(--high); color: #1a0c04; }
.badge-medium { background: var(--medium); color: #1a1403; }
.badge-low { background: var(--low); color: #04101a; }
.badge-info { background: #39404f; color: var(--text); }
.chip { font-size: 11px; color: var(--muted); border: 1px solid var(--border); border-radius: 999px; padding: 0 8px; }
.chip-critical { color: var(--critical); border-color: rgba(255,77,79,.4); }
.chip-high { color: var(--high); border-color: rgba(255,122,69,.4); }
.chip-medium { color: var(--medium); border-color: rgba(250,173,20,.35); }
.chip-low { color: var(--low); border-color: rgba(77,171,247,.35); }
.findings { list-style: none; margin: 14px 0 0; padding: 0; }
.finding { border-top: 1px solid var(--border); padding: 10px 0 10px 12px; }
.finding.sev-critical { border-left: 2px solid var(--critical); }
.finding.sev-high { border-left: 2px solid var(--high); }
.finding.sev-medium { border-left: 2px solid var(--medium); }
.finding.sev-low { border-left: 2px solid var(--low); }
.finding-head { display: flex; gap: 9px; align-items: center; flex-wrap: wrap; }
.finding-title { font-weight: 600; }
.rule-id { color: #5d6577; font-size: 11px; font-family: ui-monospace, Consolas, monospace; }
.finding-detail { color: #b9c0d0; margin-top: 4px; font-size: 13px; }
.finding-loc { color: var(--muted); font-size: 12px; font-family: ui-monospace, Consolas, monospace; margin-top: 3px; }
.evidence { margin-top: 6px; }
.evidence code { display: block; background: #0b0d11; border: 1px solid var(--border); border-radius: 6px; padding: 7px 10px; font-size: 12px; color: #ffd8a8; overflow-x: auto; white-space: pre-wrap; word-break: break-all; }
.defender-hit { color: var(--critical); font-weight: 600; }
.muted { color: var(--muted); font-size: 12px; }
details.files { margin-top: 12px; }
details.files summary { cursor: pointer; color: var(--muted); font-size: 12px; }
.file-table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 12px; }
.file-table th, .file-table td { text-align: left; padding: 5px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
.file-table th { color: var(--muted); font-weight: 500; }
.num { text-align: right; font-variant-numeric: tabular-nums; }
.mono { font-family: ui-monospace, Consolas, monospace; }
.hash { color: #6d7a90; }
.path { color: #4e5666; font-size: 11px; margin: 12px 0 0; word-break: break-all; }
.advice { background: var(--panel2); border: 1px solid var(--border); border-radius: 12px; padding: 18px 22px; margin-top: 34px; }.advice h3 { margin: 0 0 8px; font-size: 15px; }
.cleanup { background: rgba(82,196,26,.07); border: 1px solid rgba(82,196,26,.3); border-radius: 12px; padding: 16px 20px; margin: 18px 0 4px; }
.cleanup h3 { margin: 0 0 6px; font-size: 15px; color: var(--clean); }
.cleanup p { margin: 0; color: #c3c9d8; }
.cleanup ul { margin: 8px 0 0; padding-left: 18px; color: #b9c0d0; font-size: 12px; }
.cleanup details { margin-top: 8px; }
.cleanup summary { cursor: pointer; color: var(--muted); font-size: 12px; }
.advice ol { margin: 8px 0 0; padding-left: 20px; color: #c3c9d8; }
.advice li { margin: 5px 0; }
footer { color: #555d6e; font-size: 12px; margin-top: 28px; line-height: 1.8; }
.hidden { display: none !important; }
@media print { .toolbar { display: none; } body { background: #fff; color: #111; } .item, .card, .advice { break-inside: avoid; } }
</style>
</head>
<body>
<div class="wrap">
  <h1>Wallpaper Guard <small>Wallpaper Engine 创意工坊安全体检__TITLE_NOTE__</small></h1>
  <div class="meta">
    扫描时间 <b>__FINISHED__</b> ｜ 用时 <b>__DURATION__s</b> ｜ 主机 <b>__HOST__</b><br>
    扫描目录：__ROOTS__<br>
    Defender 引擎 <b>__ENGINE__</b> ｜ 病毒库 <b>__SIGNATURE__</b><br>
    病毒库更新：__UPDATE__ __NOTES__
  </div>
  <div class="cards">
    <div class="card"><div class="num">__N_ITEMS__</div><div class="label">壁纸条目</div></div>
    <div class="card critical"><div class="num">__N_MALICIOUS__</div><div class="label">恶意 / 木马</div></div>
    <div class="card suspicious"><div class="num">__N_SUSPICIOUS__</div><div class="label">高度可疑</div></div>
    <div class="card low"><div class="num">__N_LOW__</div><div class="label">轻微异常</div></div>
    <div class="card clean"><div class="num">__N_CLEAN__</div><div class="label">未见异常</div></div>
  </div>

  __CLEANUP__
  <div class="toolbar">
    <button data-filter="all" class="active">全部</button>
    <button data-filter="malicious">恶意</button>
    <button data-filter="suspicious">可疑</button>
    <button data-filter="low">轻微</button>
    <button data-filter="clean">干净</button>
    <input id="search" type="search" placeholder="搜索标题 / 条目 ID / 类型 / 规则…">
  </div>

  <div id="items">
__ITEMS__
  </div>

  <div class="advice">
    <h3>检出后怎么办</h3>
    <ol>
      <li><b>恶意 / 木马：</b>立刻在 Steam 里取消订阅，然后删除 <code>steamapps\\workshop\\content\\431960\\&lt;条目ID&gt;</code> 整个目录；重启后再运行一次 Windows Defender 全盘扫描。</li>
      <li><b>出现窃密迹象</b>（钱包、浏览器密码、Discord/Telegram 外传）：在<b>另一台干净设备</b>上修改重要账号密码，转移加密钱包资产。</li>
      <li><b>高度可疑：</b>把报告里的 SHA256 复制到 VirusTotal 查多引擎结果；确认安全前不要应用该壁纸。</li>
      <li><b>不要直接双击</b>壁纸包里的任何 exe/bat/ps1/lnk；也不要为了“看看是什么”而运行它。</li>
      <li>本工具是静态体检 + Defender 联动，<b>不能替代杀毒软件</b>；免杀木马可能绕过启发式规则。</li>
    </ol>
  </div>

  <footer>
    判定说明：严重 = 明确的恶意行为（编码执行、持久化、窃密、伪装可执行文件、Defender 检出）；高危 = 强可疑行为；中危 = 需要结合上下文；低危 = 轻微异常。<br>
    评分由命中规则的严重程度累加（封顶 100），仅用于排序参考。生成时间 __FINISHED__。
  </footer>
</div>
<script>
(function () {
  var buttons = document.querySelectorAll('.toolbar button[data-filter]');
  var search = document.getElementById('search');
  var items = Array.prototype.slice.call(document.querySelectorAll('.item'));
  var filter = 'all';
  function apply() {
    var q = (search.value || '').trim().toLowerCase();
    items.forEach(function (el) {
      var okFilter = filter === 'all' || el.dataset.verdict === filter;
      var okSearch = !q || (el.dataset.search + ' ' + el.textContent.toLowerCase()).indexOf(q) >= 0;
      el.classList.toggle('hidden', !(okFilter && okSearch));
    });
  }
  buttons.forEach(function (btn) {
    btn.addEventListener('click', function () {
      filter = btn.dataset.filter;
      buttons.forEach(function (b) { b.classList.toggle('active', b === btn); });
      apply();
    });
  });
  search.addEventListener('input', apply);
})();
</script>
</body>
</html>
"""


def write_html(report: ScanReport, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    totals = report.totals()
    ordered = sorted(report.items, key=lambda item: (-int(item.max_severity), -item.score, item.item_id))
    items_html = "\n".join(_render_item(item) for item in ordered)
    roots = "<br>".join(html.escape(root) for root in report.roots) or "(未找到)"
    notes = "<br>".join(html.escape(note) for note in report.notes)
    update_text = report.signature_update.describe() if report.signature_update else "未执行（仅静态分析或已跳过）"
    cleanup_html = _render_cleanup(report) if report.cleanup else ""
    title_note = " · 清理后复扫" if report.cleanup else ""
    document = (
        HTML_TEMPLATE.replace("__TIME__", html.escape(report.finished_at))
        .replace("__FINISHED__", html.escape(report.finished_at))
        .replace("__DURATION__", f"{report.duration_sec:.1f}")
        .replace("__HOST__", html.escape(report.host))
        .replace("__ROOTS__", roots)
        .replace("__NOTES__", f"<br>{notes}" if notes else "")
        .replace("__ENGINE__", html.escape(report.defender_engine or "未使用"))
        .replace("__SIGNATURE__", html.escape(report.defender_signature or "未使用"))
        .replace("__UPDATE__", html.escape(update_text))
        .replace("__N_ITEMS__", str(totals["items"]))
        .replace("__N_MALICIOUS__", str(totals["malicious"]))
        .replace("__N_SUSPICIOUS__", str(totals["suspicious"]))
        .replace("__N_LOW__", str(totals["low"]))
        .replace("__N_CLEAN__", str(totals["clean"]))
        .replace("__CLEANUP__", cleanup_html)
        .replace("__TITLE_NOTE__", title_note)
        .replace("__ITEMS__", items_html)
    )
    path.write_text(document, encoding="utf-8")


def default_report_path(prefix: str = "wallpaper-guard-report", suffix: str = ".html") -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return Path.cwd() / f"{prefix}-{stamp}{suffix}"
