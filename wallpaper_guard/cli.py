"""命令行入口。"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import sys
import time
import traceback
from datetime import datetime
from pathlib import Path

from . import __version__
from . import cleanup as cleanup_mod
from . import defender as defender_mod
from . import steampaths
from .item import ScanOptions, analyze_item
from .model import DefenderResult, Finding, ItemReport, ScanReport, Severity, SignatureUpdate
from .report import print_console, write_html, write_json


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wallpaper-guard",
        description="Wallpaper Engine 创意工坊壁纸木马检查工具：静态特征 + PE 分析 + Windows Defender 联动。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例：\n"
            "  python scan.py                         自动找 Steam 工坊目录并扫描\n"
            "  python scan.py --defender off -j 8     快速静态扫描（不调用 Defender）\n"
            "  python scan.py --only 123456,789012    只查指定条目\n"
            "  python scan.py --quarantine            把恶意/可疑条目移到隔离区（不删除）\n"
            "  python scan.py --restore reports\\quarantine\\20260101-120000\n"
        ),
    )
    parser.add_argument("paths", nargs="*", help="创意工坊 431960 目录，或单个壁纸条目目录")
    parser.add_argument("--path", action="append", default=[], help="同上，可重复指定")
    parser.add_argument("--deep", action="store_true", help="扫描所有盘符下的常见 Steam 库路径（自动定位失败时用）")
    parser.add_argument("--only", help="只扫描这些条目 ID（逗号分隔）")
    parser.add_argument("--exclude", help="跳过这些条目 ID（逗号分隔）")
    parser.add_argument("--limit", type=int, default=0, help="最多扫描多少个条目（调试用）")
    parser.add_argument("-j", "--jobs", type=int, default=4, help="单条目内并行分析文件数，默认 4")
    parser.add_argument(
        "--defender",
        choices=("item", "batch", "off"),
        default="item",
        help="Defender 联动方式：item=逐个壁纸扫描（默认，最准）；batch=整个目录扫一次；off=不调用",
    )
    parser.add_argument("--defender-timeout", type=int, default=180, help="单个条目 Defender 扫描超时秒数")
    parser.add_argument(
        "--no-update",
        action="store_true",
        help="启动时不联网更新 Defender 病毒库（默认每次启动都会更新）",
    )
    parser.add_argument("--update-timeout", type=int, default=180, help="病毒库更新超时秒数，默认 180")
    parser.add_argument("--iocs", help="已知恶意哈希列表（JSON），命中直接判恶意")
    parser.add_argument("--out", default="reports", help="报告输出目录，默认 reports")
    parser.add_argument("--host", help="报告里显示的主机名，默认本机名（分享报告前可用它脱敏）")
    parser.add_argument("--json-only", action="store_true", help="只写 JSON，不生成 HTML")
    parser.add_argument("--all", action="store_true", help="终端里也显示干净条目")
    parser.add_argument("--no-color", action="store_true", help="关闭终端颜色")
    parser.add_argument("--open", action="store_true", help="扫描完成后用默认浏览器打开 HTML 报告")
    parser.add_argument("--quarantine", action="store_true", help="把判定为恶意/可疑的条目移动到隔离区（可恢复）")
    parser.add_argument(
        "--clean",
        action="store_true",
        help="检出后不询问，直接删除病毒文件并重新扫描（危险，建议先看过报告再用）",
    )
    parser.add_argument(
        "--no-prompt",
        action="store_true",
        help="检出后不询问，只输出病毒文件坐标（适合脚本/非交互场景）",
    )
    parser.add_argument("--restore", metavar="DIR", help="恢复某个隔离目录里的所有条目")
    parser.add_argument("--version", action="version", version=f"wallpaper-guard {__version__}")
    return parser


def _load_iocs(path_text: str | None) -> dict[str, str]:
    if not path_text:
        return {}
    path = Path(path_text).expanduser()
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[!] 无法读取 IOC 文件 {path}：{exc}", file=sys.stderr)
        return {}
    result: dict[str, str] = {}
    if isinstance(data, dict):
        entries = data.get("hashes", data)
        if isinstance(entries, dict):
            for key, value in entries.items():
                result[str(key).strip().lower()] = str(value)
        elif isinstance(entries, list):
            for entry in entries:
                if isinstance(entry, dict) and entry.get("sha256"):
                    result[str(entry["sha256"]).strip().lower()] = str(entry.get("name") or "已知恶意样本")
    elif isinstance(data, list):
        for entry in data:
            if isinstance(entry, dict) and entry.get("sha256"):
                result[str(entry["sha256"]).strip().lower()] = str(entry.get("name") or "已知恶意样本")
    return {key: value for key, value in result.items() if len(key) == 64}


def _resolve_targets(args: argparse.Namespace) -> tuple[list[Path], list[Path], list[str]]:
    raw = [Path(p) for p in list(args.paths) + list(args.path) if p]
    notes: list[str] = []
    roots: list[Path] = []
    singles: list[Path] = []
    if not raw:
        detected = steampaths.workshop_dirs(deep=args.deep)
        if not detected:
            return [], [], ["没有自动找到 Wallpaper Engine 工坊目录，请用 --path 指定"]
        notes.append("自动定位到工坊目录：" + "；".join(str(p) for p in detected))
        return detected, [], notes

    for path in raw:
        if not path.exists():
            notes.append(f"路径不存在：{path}")
            continue
        if (path / "project.json").is_file():
            singles.append(path.resolve())
            notes.append(f"按单个壁纸条目扫描：{path}")
            continue
        root = steampaths.resolve_item_root(path)
        if root:
            roots.append(root)
            if root != path.resolve():
                notes.append(f"{path} 归一化为 {root}")
        else:
            notes.append(f"无法识别为工坊目录：{path}")
    return roots, singles, notes


def _selected_items(roots: list[Path], singles: list[Path], only: set[str], exclude: set[str]) -> list[Path]:
    items: list[Path] = []
    seen: set[str] = set()

    def add(item: Path) -> None:
        if only and item.name not in only:
            return
        if item.name in exclude:
            return
        key = str(item.resolve()).lower()
        if key in seen:
            return
        seen.add(key)
        items.append(item)

    for item in singles:
        add(item)
    for root in roots:
        for item in steampaths.item_dirs(root):
            add(item)
    return items


def _progress_printer(total: int):
    state = {"index": 0}

    def callback(item_id: str, done: int, count: int) -> None:
        if done != count:
            return
        state["index"] += 1
        line = f"\r  [{state['index']}/{total}] 已分析 {item_id}（{count} 个文件）"
        sys.stderr.write(line + " " * 8)
        sys.stderr.flush()

    return callback


def _attribute_batch_defender(report: ScanReport, result) -> None:
    if not result.threats:
        if result.error:
            report.notes.append(f"Defender 批量扫描未完成：{result.error}")
        return
    for threat in result.threats:
        threat_path = threat.get("file") or ""
        target: ItemReport | None = None
        for item in report.items:
            try:
                item_root = Path(item.path).resolve()
                if threat_path and Path(threat_path).resolve().is_relative_to(item_root):
                    target = item
                    break
            except (OSError, ValueError):
                continue
        if target is None:
            report.notes.append(f"Defender 检出但无法归属：{threat.get('name')} @ {threat_path}")
            continue
        target.findings.append(
            Finding(
                "defender-detection",
                f"Windows Defender 检出：{threat.get('name') or '未知威胁'}",
                Severity.CRITICAL,
                "基于微软病毒库的签名判定。",
                threat_path,
                evidence=threat.get("name", ""),
                tags=["defender", "signature"],
            )
        )
        target.defender = DefenderResult(
            scanned_path=target.path,
            found=True,
            threats=[threat],
            exit_code=result.exit_code,
        )
        target.findings.sort(key=lambda f: (-int(f.severity), f.file, f.line))
        target.score = min(100, sum(f.severity.weight for f in target.findings))
        if target.verdict != "malicious":
            target.verdict = "malicious"


def _quarantine(items: list[ItemReport], roots: list[Path], out_dir: Path) -> None:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = out_dir / "quarantine" / stamp
    base.mkdir(parents=True, exist_ok=True)
    manifest: list[dict[str, str]] = []
    for item in items:
        if item.verdict not in ("malicious", "suspicious"):
            continue
        src = Path(item.path)
        allowed = False
        for root in roots:
            try:
                src.resolve().relative_to(root.resolve())
                allowed = True
                break
            except ValueError:
                continue
        if not allowed:
            print(f"[!] 拒绝移动不在工坊目录内的路径：{src}", file=sys.stderr)
            continue
        if not src.name.isdigit():
            print(f"[!] 条目名不是数字，拒绝移动：{src}", file=sys.stderr)
            continue
        dest = base / src.name
        try:
            shutil.move(str(src), str(dest))
        except OSError as exc:
            print(f"[!] 移动失败 {src}：{exc}", file=sys.stderr)
            continue
        manifest.append({"item_id": src.name, "original": str(src), "quarantined": str(dest), "verdict": item.verdict})
        print(f"  已隔离 {src.name} -> {dest}")
    if manifest:
        (base / "manifest.json").write_text(
            json.dumps({"created_at": stamp, "entries": manifest}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        print(f"  隔离清单：{base / 'manifest.json'}")
        print("  恢复命令：python scan.py --restore " + str(base))


def _restore(quarantine_dir: Path) -> int:
    manifest_path = quarantine_dir / "manifest.json"
    if not manifest_path.is_file():
        print(f"[!] 找不到 {manifest_path}", file=sys.stderr)
        return 1
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    for entry in data.get("entries", []):
        src = Path(entry["quarantined"])
        dest = Path(entry["original"])
        if not src.exists():
            print(f"[!] 隔离文件已不存在：{src}", file=sys.stderr)
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            shutil.move(str(src), str(dest))
        except OSError as exc:
            print(f"[!] 恢复失败 {src}：{exc}", file=sys.stderr)
            continue
        print(f"  已恢复 {src.name} -> {dest}")
    return 0


def _configure_stdio() -> None:
    """避免非中文 Windows / CI 环境因 cp1252 编码打印中文时崩溃。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            if stream.isatty():
                stream.reconfigure(errors="replace")
            else:
                stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            continue


def _echo(message: str = "") -> None:
    """输出到已关闭的管道（例如 | head）时不要抛 BrokenPipeError。"""
    try:
        print(message)
    except BrokenPipeError:
        pass


def _save_report(report: ScanReport, out_dir: Path, suffix: str, json_only: bool) -> tuple[Path, Path | None]:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S") + suffix
    json_path = out_dir / f"report-{stamp}.json"
    write_json(report, json_path)
    _echo(f" JSON 报告：{json_path}")
    html_path: Path | None = None
    if not json_only:
        html_path = out_dir / f"report-{stamp}.html"
        write_html(report, html_path)
        _echo(f" HTML 报告：{html_path}")
        latest = out_dir / f"report-latest{suffix}.html"
        try:
            shutil.copyfile(html_path, latest)
            _echo(f" 最新报告副本：{latest}")
        except OSError:
            pass
    return json_path, html_path


def _cleanup_flow(
    args: argparse.Namespace,
    report: ScanReport,
    items: list[Path],
    scan_roots: list[Path],
    options: ScanOptions,
    out_dir: Path,
    stamp: str,
) -> ScanReport | None:
    """询问—删除—复扫。返回清理后复扫报告；没有执行清理时返回 None。"""
    targets = cleanup_mod.collect_targets(report.items, scan_roots)
    unresolved = cleanup_mod.unresolved_items(report.items, targets)
    if not targets and not unresolved:
        return None

    _echo("")
    if targets:
        _echo(" 检出以下可清除文件（高危及以上）：")
        _echo(cleanup_mod.format_coordinates(targets))
    else:
        _echo(" 没有可单独删除的病毒文件。")
    if unresolved:
        _echo("")
        _echo(" 以下条目无法通过删文件清除，建议取消订阅：")
        _echo(cleanup_mod.format_unresolved(unresolved))

    answer = False
    if targets:
        if args.clean:
            answer = True
            _echo("\n --clean：自动删除并复扫")
        elif args.no_prompt:
            _echo("\n 已指定 --no-prompt，只输出坐标不删除。")
        elif sys.stdin is not None and sys.stdin.isatty():
            answer = cleanup_mod.ask_yes("\n 是否删除上述文件并重新扫描？删除不可恢复（不进回收站）。[y/N] ")
        else:
            _echo("\n 当前不是交互终端，默认不删除。")

    if not answer or not targets:
        coords = out_dir / f"virus-files-{stamp}.txt"
        cleanup_mod.write_coordinates(coords, targets, report.finished_at, unresolved)
        _echo(f" 病毒文件坐标：{coords}")
        return None

    started = time.time()
    deleted, failed = cleanup_mod.delete_targets(targets)
    for target, reason in failed:
        _echo(f" [!] 删除失败：{target.path}（{reason}）")
    _echo("")
    _echo(f" 已删除 {len(deleted)} 个文件，失败 {len(failed)} 个。")
    if not deleted:
        coords = out_dir / f"virus-files-{stamp}.txt"
        cleanup_mod.write_coordinates(coords, targets, report.finished_at, unresolved)
        _echo(f" 病毒文件坐标：{coords}")
        return None

    rescan_ids = {
        item.item_id for item in report.items if item.verdict in ("malicious", "suspicious")
    }
    rescan_options = ScanOptions(
        defender="item" if options.defender == "item" else "off",
        jobs=options.jobs,
        defender_timeout=options.defender_timeout,
        ioc_hashes=options.ioc_hashes,
    )
    _echo(f" 正在复扫 {len(rescan_ids)} 个相关条目 …")
    after_items: list[ItemReport] = []
    for item_dir in items:
        if item_dir.name not in rescan_ids:
            continue
        try:
            after_items.append(analyze_item(item_dir, rescan_options))
        except Exception as exc:  # 复扫失败不影响已完成的删除
            failed_item = ItemReport(item_id=item_dir.name, path=str(item_dir), error=str(exc))
            failed_item.verdict = "error"
            after_items.append(failed_item)

    after = ScanReport(
        roots=report.roots,
        started_at=report.started_at,
        finished_at=datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z"),
        host=report.host,
        tool_version=report.tool_version,
        defender_engine=report.defender_engine,
        defender_signature=report.defender_signature,
        signature_update=report.signature_update,
        notes=["清理后复扫（仅复扫本次判定为恶意/可疑的条目）"],
    )
    after.items = after_items
    after.duration_sec = time.time() - started
    after.cleanup = {
        "requested": True,
        "deleted": [target.to_dict() for target in deleted],
        "failed": [{"target": target.to_dict(), "error": reason} for target, reason in failed],
        "rescanned_items": sorted(rescan_ids),
        "before_counts": report.counts(),
        "after_counts": after.counts(),
    }

    _echo("")
    print_console(after, show_all=True, color=False if args.no_color else None)
    _save_report(after, out_dir, "-after", args.json_only)

    remaining = [item for item in after.items if item.verdict in ("malicious", "suspicious")]
    if remaining:
        _echo("")
        _echo(" 复扫后仍有风险（文件已删但配置/结构仍可疑，建议取消订阅）：")
        _echo(cleanup_mod.format_unresolved(remaining, indent="   "))
    else:
        _echo(" 复扫未再发现恶意 / 可疑项。")
    return after


def _main(argv: list[str] | None, double_click: bool) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.restore:
        return _restore(Path(args.restore))

    if args.clean and args.quarantine:
        print("[!] --clean 与 --quarantine 不能同时使用", file=sys.stderr)
        return 1
    if args.clean and args.no_prompt:
        print("[!] --clean 与 --no-prompt 不能同时使用", file=sys.stderr)
        return 1

    roots, singles, notes = _resolve_targets(args)
    if not roots and not singles:
        for note in notes:
            print(f"[!] {note}", file=sys.stderr)
        return 1

    only = {value.strip() for value in (args.only or "").split(",") if value.strip()}
    exclude = {value.strip() for value in (args.exclude or "").split(",") if value.strip()}
    items = _selected_items(roots, singles, only, exclude)
    if args.limit:
        items = items[: args.limit]
    if not items:
        print("[!] 没有找到可扫描的壁纸条目", file=sys.stderr)
        return 1

    scan_roots = roots or sorted({item.parent for item in singles}, key=str)
    ioc_hashes = _load_iocs(args.iocs)
    options = ScanOptions(
        defender=args.defender,
        jobs=max(1, args.jobs),
        defender_timeout=max(10, args.defender_timeout),
        ioc_hashes=ioc_hashes,
    )

    info = defender_mod.defender_info()
    defender_used = args.defender != "off" and bool(info.get("path"))

    signature_update: SignatureUpdate | None = None
    if defender_used and not args.no_update:
        print(
            " 正在联网更新 Windows Defender 病毒库（首次可能约 1 分钟，可用 --no-update 跳过）…",
            file=sys.stderr,
        )
        try:
            signature_update = defender_mod.update_signatures(timeout=max(30, args.update_timeout))
        except Exception as exc:  # 更新失败绝不能阻断扫描
            signature_update = SignatureUpdate(status="failed", message=f"{type(exc).__name__}: {exc}")
        print(f" 病毒库：{signature_update.describe()}", file=sys.stderr)
    elif defender_used and args.no_update:
        print(" 已跳过病毒库更新（--no-update）", file=sys.stderr)

    latest_signature = info.get("signature", "")
    if signature_update and signature_update.status in ("updated", "current") and signature_update.after:
        latest_signature = signature_update.after

    report = ScanReport(
        roots=[str(root) for root in scan_roots],
        started_at=datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z"),
        host=args.host or platform.node() or "unknown",
        tool_version=__version__,
        defender_engine=info.get("engine", "") if defender_used else "",
        defender_signature=latest_signature if defender_used else "",
        signature_update=signature_update,
    )
    report.notes.extend(notes)
    if ioc_hashes:
        report.notes.append(f"已加载 {len(ioc_hashes)} 条已知恶意哈希")
    if args.defender != "off" and not info.get("path"):
        report.notes.append("找不到 MpCmdRun.exe，已跳过 Defender 扫描")
        options.defender = "off"
    if signature_update and signature_update.status in ("failed", "timeout"):
        report.notes.append(
            f"病毒库更新未成功（{signature_update.describe()}），本次使用现有病毒库继续扫描"
        )
    if args.defender == "off":
        report.notes.append("Defender 未参与本次扫描（仅静态分析），因此未联网更新病毒库")
    elif args.no_update:
        report.notes.append("本次按 --no-update 跳过了病毒库更新")

    print(f" 准备扫描 {len(items)} 个壁纸条目 …", file=sys.stderr)
    started = time.time()
    batch_result = None
    if options.defender == "batch" and not roots:
        options.defender = "item"
    if options.defender == "batch":
        print(" 先用 Defender 对整个工坊目录扫描一次 …", file=sys.stderr)
        batch_result = defender_mod.scan_path(roots[0], timeout=max(600, args.defender_timeout))
        if batch_result.found:
            print(f" Defender 命中 {len(batch_result.threats)} 项", file=sys.stderr)

    progress = _progress_printer(len(items))
    interrupted = False
    try:
        for index, item_dir in enumerate(items, 1):
            sys.stderr.write(f"\r  [{index}/{len(items)}] 正在扫描 {item_dir.name} …" + " " * 10)
            sys.stderr.flush()
            try:
                item_report = analyze_item(item_dir, options, progress)
            except Exception as exc:  # 条目级兜底
                item_report = ItemReport(item_id=item_dir.name, path=str(item_dir), error=f"{type(exc).__name__}: {exc}")
                item_report.verdict = "error"
                item_report.findings.append(
                    Finding("item-error", "条目分析失败", Severity.INFO, str(exc), tags=["error"])
                )
            report.items.append(item_report)
    except KeyboardInterrupt:
        interrupted = True
        print("\n[!] 已中断，输出已完成部分的结果", file=sys.stderr)
    sys.stderr.write("\n")

    if batch_result is not None:
        report.items.sort(key=lambda i: i.item_id)
        _attribute_batch_defender(report, batch_result)

    report.finished_at = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z")
    report.duration_sec = time.time() - started
    if signature_update and signature_update.duration_sec:
        report.duration_sec += signature_update.duration_sec  # 把联网更新耗时也算进总用时

    if options.defender == "off" and args.defender != "off":
        report.notes.append("Defender 未参与本次扫描（仅静态分析）")

    try:
        print_console(report, show_all=args.all, color=False if args.no_color else None)
    except BrokenPipeError:
        pass

    out_dir = Path(args.out).expanduser().resolve()
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        fallback = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "WallpaperGuard" / "reports"
        fallback.mkdir(parents=True, exist_ok=True)
        print(f"[!] 无法写入 {out_dir}（{exc}），报告改存到 {fallback}", file=sys.stderr)
        out_dir = fallback
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    _json_path, html_path = _save_report(report, out_dir, "", args.json_only)

    after_report: ScanReport | None = None
    if args.quarantine:
        _echo("\n 已启用 --quarantine，跳过“删除并复扫”流程。")
    else:
        after_report = _cleanup_flow(args, report, items, scan_roots, options, out_dir, stamp)

    if args.quarantine:
        _quarantine(report.items, scan_roots, out_dir)

    if not args.json_only:
        candidates = sorted(
            (p for p in out_dir.glob("report-*.html") if not p.name.startswith("report-latest")),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        target_html = candidates[0] if candidates else html_path
        if target_html and (args.open or double_click):
            try:
                os.startfile(str(target_html))  # type: ignore[attr-defined]
                _echo(f" 已在浏览器打开报告：{target_html}")
            except (AttributeError, OSError) as exc:
                _echo(f" 无法自动打开报告（{exc}），请手动打开：{target_html}")

    basis = after_report or report
    totals = basis.totals()
    if interrupted:
        return 130
    if totals["error"]:
        return 1
    if totals["malicious"]:
        return 2
    if totals["suspicious"]:
        return 3
    return 0


def main(argv: list[str] | None = None) -> int:
    """入口：双击 exe（无参数、有控制台）时自动打开报告并在结束后停留。"""
    _configure_stdio()
    cli_args = list(sys.argv[1:]) if argv is None else list(argv)
    double_click = (
        bool(getattr(sys, "frozen", False))
        and not cli_args
        and sys.stdin is not None
        and sys.stdin.isatty()
    )
    try:
        code = _main(argv, double_click)
    except SystemExit:
        raise
    except KeyboardInterrupt:
        _echo("\n 已中断")
        code = 130
    except Exception:
        traceback.print_exc()
        code = 1
    if double_click:
        try:
            input("\n 按回车键关闭窗口 …")
        except (EOFError, KeyboardInterrupt):
            pass
    return code


if __name__ == "__main__":
    raise SystemExit(main())
