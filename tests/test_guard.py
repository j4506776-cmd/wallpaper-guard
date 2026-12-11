"""Wallpaper Guard 测试：合成样本 → 结论、规则命中、PE 解析、CLI 与报告。"""

from __future__ import annotations

import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from wallpaper_guard import cli, defender, pe, report as report_mod, steampaths  # noqa: E402
from wallpaper_guard.analysis import analyze_file  # noqa: E402
from wallpaper_guard.item import ScanOptions, analyze_item  # noqa: E402
from wallpaper_guard.model import DefenderResult, Severity, SignatureUpdate  # noqa: E402
from tests import samples  # noqa: E402


class SampleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.base = Path(cls._tmp.name)
        cls.content, cls.expected = samples.build_workshop_layout(cls.base)
        cls.options = ScanOptions(defender="off", jobs=2)
        cls.reports = {
            item_id: analyze_item(cls.content / item_id, cls.options)
            for item_id in cls.expected
        }

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_verdicts(self) -> None:
        for item_id, expected in self.expected.items():
            with self.subTest(item=item_id):
                self.assertEqual(self.reports[item_id].verdict, expected, self.reports[item_id].to_dict())

    def test_clean_items_have_no_medium_findings(self) -> None:
        for item_id in ("1001", "1002", "1007", "1009"):
            with self.subTest(item=item_id):
                medium = [f for f in self.reports[item_id].findings if f.severity >= Severity.MEDIUM]
                self.assertEqual(medium, [], [f.to_dict() for f in medium])

    def test_obfuscated_web_wallpaper(self) -> None:
        ids = {f.rule_id for f in self.reports["1003"].findings}
        self.assertIn("base64-payload", ids)
        self.assertIn("js-remote-script", ids)
        self.assertIn("url-reputation", ids)
        self.assertGreaterEqual(self.reports["1003"].score, 60)
        ip_findings = [
            f
            for f in self.reports["1003"].findings
            if f.rule_id == "url-reputation" and "45.13.22.9" in f.title
        ]
        self.assertTrue(ip_findings, "裸 IP 外联应单独保留一条高危结论")
        self.assertEqual(ip_findings[0].severity, Severity.HIGH)

    def test_application_dropper(self) -> None:
        ids = {f.rule_id for f in self.reports["1004"].findings}
        self.assertIn("project-application-type", ids)
        self.assertIn("suspicious-file-type", ids)
        self.assertIn("pe-overlay-exe", ids)
        self.assertIn("pe-unsigned", ids)

    def test_polyglot_media(self) -> None:
        ids = {f.rule_id for f in self.reports["1005"].findings}
        self.assertIn("magic-mismatch-pe", ids)
        self.assertEqual(self.reports["1005"].verdict, "malicious")

    def test_script_in_scene_is_not_critical_by_itself(self) -> None:
        findings = {f.rule_id: f for f in self.reports["1006"].findings}
        self.assertIn("suspicious-file-type", findings)
        self.assertEqual(findings["suspicious-file-type"].severity, Severity.HIGH)
        self.assertIn("ps-hidden-window", findings)

    def test_embedded_archive_is_low(self) -> None:
        ids = {f.rule_id for f in self.reports["1008"].findings}
        self.assertIn("embedded-archive", ids)
        self.assertEqual(self.reports["1008"].verdict, "low")


class FileAnalysisTests(unittest.TestCase):
    def test_pe_parser(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.exe"
            path.write_bytes(samples.make_pe(overlay=samples.pe_stub()))
            info = pe.parse_pe(path)
            self.assertIsNotNone(info)
            self.assertEqual(info["machine"], "x86")
            self.assertEqual(info["section_count"], 1)
            self.assertFalse(info["signed"])
            self.assertGreaterEqual(info["overlay_size"], 1024)

    def test_embedded_pe_in_image(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cover.png"
            path.write_bytes(samples.make_png() + b"\x00" * 64 + samples.pe_stub())
            analysis = analyze_file(path, "cover.png", "scene")
            ids = {f.rule_id for f in analysis.findings}
            self.assertIn("embedded-pe", ids)

    def test_double_extension(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "holiday.jpg.exe"
            path.write_bytes(samples.make_pe())
            analysis = analyze_file(path, "holiday.jpg.exe", "video")
            ids = {f.rule_id for f in analysis.findings}
            self.assertIn("filename-double-ext", ids)

    def test_web_scope_only_in_web_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            html = Path(tmp) / "index.html"
            html.write_text("<script>fetch('https://example.org/x')</script>", encoding="utf-8")
            js = Path(tmp) / "notes.ps1"
            js.write_text("fetch('https://example.org/x')", encoding="utf-8")
            html_ids = {f.rule_id for f in analyze_file(html, "index.html", "web").findings}
            ps_ids = {f.rule_id for f in analyze_file(js, "notes.ps1", "web").findings}
            self.assertIn("js-network-request", html_ids)
            self.assertNotIn("js-network-request", ps_ids)

    def test_base64_loader_decoded(self) -> None:
        import base64

        payload = base64.b64encode(
            b"powershell -nop -w hidden -enc "
            b"SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"
            b"LgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcA"
        ).decode()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "boot.js"
            path.write_text(f'eval(atob("{payload}"));', encoding="utf-8")
            analysis = analyze_file(path, "boot.js", "web")
            ids = {f.rule_id for f in analysis.findings}
            self.assertIn("base64-payload", ids)


class DefenderParsingTests(unittest.TestCase):
    def test_parse_found_lines(self) -> None:
        output = (
            "Scan starting...\n"
            "Found Trojan:Win32/Wacatac.B!ml in C:\\wallpaper\\wallpaper.exe\n"
            "Scan finished.\n"
        )
        threats = defender.parse_output(output)
        self.assertEqual(len(threats), 1)
        self.assertIn("Wacatac", threats[0]["name"])
        self.assertTrue(threats[0]["file"].endswith("wallpaper.exe"))

    def test_no_threat(self) -> None:
        self.assertEqual(defender.parse_output("Scan starting...\nScan finished."), [])

    def test_scan_path_never_remediates(self) -> None:
        completed = types.SimpleNamespace(
            returncode=2,
            stdout=b"Found Trojan:Win32/Test in C:\\demo\\evil.exe\n",
            stderr=b"",
        )
        with mock.patch.object(defender, "find_mpcmdrun", return_value=Path("MpCmdRun.exe")), mock.patch.object(
            defender.subprocess, "run", return_value=completed
        ) as run:
            result = defender.scan_path(Path("C:/demo"), timeout=10)
        command = run.call_args[0][0]
        self.assertIn("-DisableRemediation", command, "绝不能允许 Defender 自动隔离用户文件")
        self.assertTrue(result.found)
        self.assertEqual(result.threats[0]["name"], "Trojan:Win32/Test")

    def test_defender_detection_makes_item_malicious(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            item = Path(tmp) / "3001"
            item.mkdir()
            (item / "project.json").write_text('{"type": "video", "file": "a.mp4"}', encoding="utf-8")
            (item / "a.mp4").write_bytes(samples.make_mp4())
            fake = DefenderResult(
                scanned_path=str(item),
                found=True,
                threats=[{"name": "Trojan:Win32/Test", "file": str(item / "a.mp4")}],
            )
            with mock.patch("wallpaper_guard.item.defender_scan_path", return_value=fake):
                report = analyze_item(item, ScanOptions(defender="item"))
            self.assertEqual(report.verdict, "malicious")
            self.assertIn("defender-detection", {f.rule_id for f in report.findings})


class SignatureUpdateTests(unittest.TestCase):
    def test_parse_no_update_needed(self) -> None:
        text = (
            "Signature update started . . .\n"
            "AntiVirus Signature Version: 1.465.39.0\n"
            "Signature update finished. No updates needed\n"
        )
        status, after, _message = defender.parse_update_output(text, 0, "1.465.39.0")
        self.assertEqual(status, "current")
        self.assertEqual(after, "1.465.39.0")

    def test_parse_updated(self) -> None:
        text = (
            "Signature update started . . .\n"
            "AntiVirus Signature Version: 1.465.39.0\n"
            "Signature update finished.\n"
        )
        status, after, _message = defender.parse_update_output(text, 0, "1.465.36.0")
        self.assertEqual(status, "updated")
        self.assertEqual(after, "1.465.39.0")

    def test_parse_failure(self) -> None:
        text = "Signature update started . . .\nSignature update failed with error 0x80070424\n"
        status, _after, message = defender.parse_update_output(text, 1, "1.465.36.0")
        self.assertEqual(status, "failed")
        self.assertIn("0x80070424", message)

    def test_update_calls_signatureupdate(self) -> None:
        completed = types.SimpleNamespace(
            returncode=0,
            stdout=b"Signature update started . . .\nAntiVirus Signature Version: 1.2.3.4\nSignature update finished.\n",
            stderr=b"",
        )
        with mock.patch.object(defender, "find_mpcmdrun", return_value=Path("MpCmdRun.exe")), mock.patch.object(
            defender, "signature_version", return_value="1.2.3.3"
        ), mock.patch.object(defender.subprocess, "run", return_value=completed) as run:
            result = defender.update_signatures(timeout=5)
        command = run.call_args[0][0]
        self.assertIn("-SignatureUpdate", command)
        self.assertEqual(result.status, "updated")
        self.assertEqual(result.after, "1.2.3.4")

    def test_cli_updates_signatures_before_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            content, _ = samples.build_workshop_layout(base / "steamlib")
            out = base / "out"
            fake_info = {"engine": "4.18", "signature": "1.0", "path": "MpCmdRun.exe"}
            update = SignatureUpdate(status="current", before="1.0", after="2.0", message="病毒库已是最新")
            with mock.patch.object(defender, "defender_info", return_value=fake_info), mock.patch.object(
                defender, "update_signatures", return_value=update
            ) as updater, mock.patch(
                "wallpaper_guard.item.defender_scan_path", return_value=DefenderResult(found=False)
            ):
                code = cli.main(
                    [str(content), "--defender", "item", "--out", str(out), "--only", "1001"]
                )
            self.assertEqual(code, 0)
            updater.assert_called_once()
            data = json.loads(next(out.glob("report-*.json")).read_text(encoding="utf-8"))
            self.assertEqual(data["signature_update"]["status"], "current")
            self.assertEqual(data["defender_signature"], "2.0")

    def test_no_update_flag_skips(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            content, _ = samples.build_workshop_layout(base / "steamlib")
            out = base / "out"
            fake_info = {"engine": "4.18", "signature": "1.0", "path": "MpCmdRun.exe"}
            with mock.patch.object(defender, "defender_info", return_value=fake_info), mock.patch.object(
                defender, "update_signatures"
            ) as updater, mock.patch(
                "wallpaper_guard.item.defender_scan_path", return_value=DefenderResult(found=False)
            ):
                code = cli.main(
                    [str(content), "--defender", "item", "--no-update", "--out", str(out), "--only", "1001"]
                )
            self.assertEqual(code, 0)
            updater.assert_not_called()

    def test_update_failure_does_not_block_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            content, _ = samples.build_workshop_layout(base / "steamlib")
            out = base / "out"
            fake_info = {"engine": "4.18", "signature": "1.0", "path": "MpCmdRun.exe"}
            with mock.patch.object(defender, "defender_info", return_value=fake_info), mock.patch.object(
                defender, "update_signatures", side_effect=RuntimeError("network down")
            ), mock.patch(
                "wallpaper_guard.item.defender_scan_path", return_value=DefenderResult(found=False)
            ):
                code = cli.main([str(content), "--defender", "item", "--out", str(out), "--only", "1001"])
            self.assertEqual(code, 0, "更新失败不应中断扫描")
            data = json.loads(next(out.glob("report-*.json")).read_text(encoding="utf-8"))
            self.assertEqual(data["signature_update"]["status"], "failed")
            self.assertTrue(any("病毒库更新未成功" in note for note in data["notes"]))

    def test_defender_off_skips_update(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            content, _ = samples.build_workshop_layout(base / "steamlib")
            out = base / "out"
            with mock.patch.object(defender, "update_signatures") as updater:
                cli.main([str(content), "--defender", "off", "--out", str(out), "--only", "1001"])
            updater.assert_not_called()


class CleanupTests(unittest.TestCase):
    def test_collect_targets_only_high_severity_files(self) -> None:
        from wallpaper_guard import cleanup

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            content, _ = samples.build_workshop_layout(base / "steamlib")
            options = ScanOptions(defender="off", jobs=1)
            reports = [analyze_item(content / item_id, options) for item_id in ("1003", "1004", "1008")]
            targets = cleanup.collect_targets(reports, [content])
            names = {target.rel for target in targets}
            self.assertIn("index.html", names)
            self.assertIn("wallpaper.exe", names)
            self.assertNotIn("preview.png", names, "低危文件不应进入删除列表")
            self.assertNotIn("project.json", names, "仅高危的 application 配置不应被删")

    def test_project_json_deleted_when_critical(self) -> None:
        from wallpaper_guard import cleanup

        with tempfile.TemporaryDirectory() as tmp:
            content = Path(tmp) / "431960"
            item = content / "9001"
            item.mkdir(parents=True)
            (item / "project.json").write_text(
                json.dumps({"type": "video", "file": "C:\\Windows\\System32\\calc.exe"}), encoding="utf-8"
            )
            (item / "preview.jpg").write_bytes(b"\xff\xd8\xff\xe0")
            report = analyze_item(item, ScanOptions(defender="off"))
            targets = cleanup.collect_targets([report], [content])
            self.assertEqual([target.rel for target in targets], ["project.json"])

    def test_clean_deletes_files_and_rescans(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            content, _ = samples.build_workshop_layout(base / "steamlib")
            out = base / "out"
            code = cli.main(
                [str(content), "--defender", "off", "--clean", "--out", str(out), "-j", "1"]
            )
            self.assertEqual(code, 3, "1004 的 application 配置仍在，复扫应判可疑")
            self.assertFalse((content / "1003" / "index.html").exists())
            self.assertFalse((content / "1004" / "wallpaper.exe").exists())
            self.assertFalse((content / "1005" / "movie.mp4").exists())
            self.assertFalse((content / "1006" / "update.ps1").exists())
            self.assertTrue((content / "1004" / "project.json").exists())
            self.assertTrue((content / "1001" / "wallpaper.mp4").exists(), "干净文件不能被动")
            after_json = next(out.glob("report-*-after.json"))
            data = json.loads(after_json.read_text(encoding="utf-8"))
            self.assertTrue(data["cleanup"]["requested"])
            self.assertGreaterEqual(len(data["cleanup"]["deleted"]), 4)

    def test_declining_writes_coordinates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            content, _ = samples.build_workshop_layout(base / "steamlib")
            out = base / "out"
            code = cli.main([str(content), "--defender", "off", "--out", str(out), "-j", "1", "--no-prompt"])
            self.assertEqual(code, 2)
            self.assertTrue((content / "1003" / "index.html").exists(), "未确认时不能删除")
            coords = next(out.glob("virus-files-*.txt"))
            text = coords.read_text(encoding="utf-8")
            self.assertIn("index.html", text)
            self.assertIn("SHA256", text)


class BatchDefenderTests(unittest.TestCase):
    def test_batch_result_is_attributed_to_item(self) -> None:
        from wallpaper_guard.model import ItemReport, ScanReport

        with tempfile.TemporaryDirectory() as tmp:
            item_dir = Path(tmp) / "431960" / "4242"
            item_dir.mkdir(parents=True)
            report = ScanReport()
            report.items = [ItemReport(item_id="4242", path=str(item_dir))]
            batch = DefenderResult(
                scanned_path=str(item_dir.parent),
                found=True,
                threats=[{"name": "Trojan:Win32/Batch", "file": str(item_dir / "dropper.exe")}],
            )
            cli._attribute_batch_defender(report, batch)
            self.assertEqual(report.items[0].verdict, "malicious")
            self.assertEqual(report.items[0].defender.threats[0]["name"], "Trojan:Win32/Batch")
            self.assertIn("defender-detection", {f.rule_id for f in report.items[0].findings})


class PathTests(unittest.TestCase):
    def test_resolve_from_content_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            content, _ = samples.build_workshop_layout(Path(tmp))
            self.assertEqual(steampaths.resolve_item_root(content), content.resolve())
            self.assertEqual(steampaths.resolve_item_root(content / "1001").name, "431960")

    def test_item_dirs_sorted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            content, expected = samples.build_workshop_layout(Path(tmp))
            names = [p.name for p in steampaths.item_dirs(content)]
            self.assertEqual(sorted(expected), names)


class CliTests(unittest.TestCase):
    def test_report_latest_copy_and_open(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            content, _ = samples.build_workshop_layout(base / "steamlib")
            out = base / "out"
            with mock.patch.object(cli.os, "startfile", create=True) as opener:
                code = cli.main(
                    [
                        str(content),
                        "--defender",
                        "off",
                        "--no-prompt",
                        "--open",
                        "--only",
                        "1001",
                        "--out",
                        str(out),
                    ]
                )
            self.assertEqual(code, 0)
            self.assertTrue((out / "report-latest.html").is_file())
            opener.assert_called_once()
            self.assertTrue(str(opener.call_args[0][0]).endswith(".html"))

    def test_double_click_opens_and_pauses(self) -> None:
        with mock.patch.object(cli, "_main", return_value=0) as inner, mock.patch.object(
            sys, "frozen", True, create=True
        ), mock.patch.object(sys.stdin, "isatty", return_value=True), mock.patch(
            "builtins.input", return_value=""
        ) as pause:
            code = cli.main([])
        self.assertEqual(code, 0)
        self.assertTrue(inner.call_args[0][1], "双击启动应启用自动打开/停留")
        pause.assert_called_once()

    def test_command_line_does_not_pause(self) -> None:
        with mock.patch.object(cli, "_main", return_value=0) as inner, mock.patch(
            "builtins.input"
        ) as pause:
            cli.main([])
        pause.assert_not_called()
        self.assertFalse(inner.call_args[0][1])

    def test_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            content, expected = samples.build_workshop_layout(base / "steamlib")
            out = base / "out"
            code = cli.main([str(content), "--defender", "off", "--out", str(out), "-j", "2", "--no-prompt"])
            self.assertEqual(code, 2)
            reports = list(out.glob("report-*.json"))
            self.assertEqual(len(reports), 1)
            data = json.loads(reports[0].read_text(encoding="utf-8"))
            by_id = {item["item_id"]: item for item in data["items"]}
            self.assertEqual(set(by_id), set(expected))
            self.assertEqual(by_id["1003"]["verdict"], "malicious")
            self.assertEqual(by_id["1001"]["verdict"], "clean")
            html_files = [
                p for p in out.glob("report-*.html") if not p.name.startswith("report-latest")
            ]
            self.assertEqual(len(html_files), 1)
            text = html_files[0].read_text(encoding="utf-8")
            self.assertIn("Wallpaper Guard", text)
            self.assertIn("1003", text)

    def test_quarantine_and_restore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            content, _ = samples.build_workshop_layout(base / "steamlib")
            out = base / "out"
            code = cli.main([str(content), "--defender", "off", "--out", str(out), "--quarantine", "--only", "1003,1001"])
            self.assertEqual(code, 2)
            self.assertFalse((content / "1003").exists(), "恶意条目应被移走")
            self.assertTrue((content / "1001").exists(), "干净条目不应被移动")
            manifests = list((out / "quarantine").glob("*/manifest.json"))
            self.assertEqual(len(manifests), 1)
            self.assertEqual(cli.main(["--restore", str(manifests[0].parent)]), 0)
            self.assertTrue((content / "1003").exists(), "恢复后条目应回到原位")

    def test_single_item_path_only_scans_that_item(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            content, _ = samples.build_workshop_layout(base / "steamlib")
            out = base / "out"
            code = cli.main([str(content / "1003"), "--defender", "off", "--out", str(out), "--no-prompt"])
            self.assertEqual(code, 2)
            data = json.loads(next(out.glob("report-*.json")).read_text(encoding="utf-8"))
            self.assertEqual([item["item_id"] for item in data["items"]], ["1003"])

    def test_ioc_hash_list(self) -> None:
        import hashlib

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            content, _ = samples.build_workshop_layout(base / "steamlib")
            target = content / "1001" / "wallpaper.mp4"
            digest = hashlib.sha256(target.read_bytes()).hexdigest()
            iocs = base / "iocs.json"
            iocs.write_text(json.dumps({"hashes": [{"sha256": digest, "name": "测试样本"}]}), encoding="utf-8")
            out = base / "out"
            code = cli.main(
                [str(content / "1001"), "--defender", "off", "--out", str(out), "--iocs", str(iocs), "--no-prompt"]
            )
            self.assertEqual(code, 2)
            data = json.loads(next(out.glob("report-*.json")).read_text(encoding="utf-8"))
            rules = {f["rule_id"] for f in data["items"][0]["findings"]}
            self.assertIn("ioc-hash", rules)

    def test_report_escapes_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            content = base / "431960"
            item = content / "2001"
            item.mkdir(parents=True)
            (item / "project.json").write_text(
                json.dumps({"type": "web", "file": "index.html", "title": "<img src=x onerror=alert(1)>"}),
                encoding="utf-8",
            )
            (item / "index.html").write_text("<html></html>", encoding="utf-8")
            out = base / "out"
            cli.main([str(content), "--defender", "off", "--out", str(out)])
            page = next(
                p for p in out.glob("report-*.html") if not p.name.startswith("report-latest")
            ).read_text(encoding="utf-8")
            self.assertNotIn("<img src=x onerror=alert(1)>", page)
            self.assertIn("&lt;img src=x onerror=alert(1)&gt;", page)


if __name__ == "__main__":
    unittest.main(verbosity=2)
