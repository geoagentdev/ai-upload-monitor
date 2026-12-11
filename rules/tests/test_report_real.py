import json
import sys
import unittest
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from report_real import (
    FAIL, LATE_ENABLE, NOT_APPLICABLE, NO_ESTATS, NO_PAIRS, PASS, PROXY_LONG_LIVED, SKIP,
    UNMATCHED, main, markdown, summarize,
)
from targets import utc
from test_monitor import proxy_row, proxy_snapshot, scratch


BASE = utc("2026-12-04T10:00:00Z")
FAKE = "198.18.0.2:443"
PUBLIC = "192.0.2.10:443"
LOOP = "127.0.0.1:7890"
PROC = "testboot:101:639004392010000000"
TOOL = "Codex CLI"


def stamp(seconds):
    return (BASE + timedelta(seconds=seconds)).isoformat()


def window(sent, seconds=0, **fields):
    return dict(window_start=stamp(seconds), window_end=stamp(seconds + 10), proc=PROC,
                proc_create_utc=stamp(1.01), pid=101, exe="codex.exe", tool=TOOL,
                tracked=True, proto="tcp", remote=FAKE, sent_bytes=sent, recv_bytes=9) | fields


def health(seconds, mode, **fields):
    return dict(window_start=stamp(seconds), window_end=stamp(seconds + 10), mode=mode,
                etw_events_lost=0 if mode == "etw" else None, etw_buffers_lost=None,
                queue_dropped=0, collector_gap=False) | fields


class ReportRealTests(unittest.TestCase):
    def setUp(self):
        self.directory = self.enterContext(scratch())
        self.segment = dict(id="codex", tool=TOOL, kind="cli", status="ran", start_utc=stamp(1),
                            end_utc=stamp(5), measure_end_utc=stamp(7),
                            launched=[dict(pid=101, create_utc=stamp(1), exe="codex.exe")])
        self.run = dict(mode="tools", window_seconds=10, capture_start_utc=stamp(0), capture_end_utc=stamp(8),
                        segments=[self.segment], collectors={mode: dict(status="已启动", alive_at_stop=True, exit_code=0)
                                                             for mode in ("etw", "estats")})
        for mode in self.run["collectors"]:
            self.write_json(f"{mode}/run.json", dict(boot_id="testboot", start_utc=stamp(0)))
            self.write_json(f"{mode}/stopped.json", stamp(9))
            (self.directory / mode / "done").touch()
            self.write_rows(f"{mode}/health.jsonl", [health(0, mode)])

    def write_json(self, name, data):
        path = self.directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8-sig")

    def write_rows(self, name, rows):
        path = self.directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8")

    def report(self):
        self.write_json("run.json", self.run)
        return summarize(self.directory)

    def test_cli_exactly_one_percent_and_different_collector_keys(self):
        self.write_rows("etw/windows.jsonl", [window(900), window(100, late=True)])
        self.write_rows("estats/windows.jsonl", [window(990, proc="testboot:101:639004392010100001")])
        self.write_rows("etw/events.jsonl", [dict(type="process_start", utc=stamp(1.01), proc=PROC,
                                                 pid=101, exe="codex.exe", tracked=True, parent_pid=44,
                                                 tool=TOOL, command_line="DO_NOT_EXPORT_SYNTHETIC_CONTENT")])
        result = self.report()
        report = result["sections"][0]
        self.assertEqual((result["verdict"], report["attribution"], report["byte_comparison"]), (PASS, PASS, PASS))
        self.assertEqual(report["processes"][0]["parent_pid"], 44)
        self.assertEqual(report["byte_checks"][0]["relative_difference"], 0.01)
        self.assertEqual(report["launched"][0]["matched_proc"], PROC)
        self.assertEqual(main([str(self.directory)]), 0)
        for name in ("p1b-real-report.md", "p1b-real-summary.json"):
            self.assertNotIn("DO_NOT_EXPORT_SYNTHETIC_CONTENT", (self.directory / name).read_text(encoding="utf-8"))

    def test_report_files_with_only_tracked_windows_and_no_dns(self):
        self.write_json("etw/run.json", dict(boot_id="testboot", start_utc=stamp(0), record_untracked=False))
        self.write_rows("etw/windows.jsonl", [window(1000, remote=PUBLIC)])
        self.write_rows("estats/windows.jsonl", [window(1000, remote=PUBLIC)])
        self.write_json("run.json", self.run)

        self.assertEqual(main([str(self.directory)]), 0)
        summary = json.loads((self.directory / "p1b-real-summary.json").read_text(encoding="utf-8"))
        self.assertIs(summary["record_untracked"], False)
        section, = summary["sections"]
        self.assertEqual((PASS, PASS, PASS), (summary["verdict"], section["attribution"], section["byte_comparison"]))
        self.assertEqual([], section["untracked"])
        self.assertEqual([], section["targets"][0]["candidate_domains"])
        report = (self.directory / "p1b-real-report.md").read_text(encoding="utf-8")
        self.assertIn("未记录未跟踪进程", report)
        self.assertIn("域名未知", report)
        self.assertNotIn("工具名单内有发送的未跟踪实例", report)

    def test_byte_difference_above_threshold_fails(self):
        self.write_rows("etw/windows.jsonl", [window(1000)])
        self.write_rows("estats/windows.jsonl", [window(1011)])
        report = self.report()["sections"][0]
        self.assertEqual(report["attribution"], PASS)
        self.assertEqual(report["byte_comparison"], FAIL)
        self.assertAlmostEqual(report["byte_checks"][0]["relative_difference"], 0.011)

    def prepare_proxy_long_connection(self):
        self.write_rows("etw/events.jsonl", [
            dict(type="net", direction="recv", proto="tcp", utc=stamp(4), local=LOOP, exe="verge-mihomo.exe"),
        ])
        self.write_rows("estats/estats_gaps.jsonl", [
            dict(utc=stamp(3), pid=101, proc=PROC, remote=LOOP, reason=LATE_ENABLE),
        ])

    def test_proxy_long_connection_is_not_applicable(self):
        endpoint = "127.0.0.1:17890"
        sent = window(1000, remote=endpoint, local_port=51501)
        received = window(0, proc="testboot:98:1", pid=98, exe="verge-mihomo.exe", tool=None,
                          tracked=False, remote="127.0.0.1:51501", local_port=17890, recv_bytes=1000)
        event = dict(type="net", direction="recv", proto="tcp", utc=stamp(4), exe=received["exe"],
                     local=endpoint, remote=received["remote"], tracked=False)
        self.write_rows("estats/windows.jsonl", [dict(sent, sent_bytes=100)])
        self.write_rows("estats/estats_gaps.jsonl", [dict(utc=stamp(3), pid=101, proc=PROC,
                                                         remote=endpoint, reason=LATE_ENABLE)])
        self.write_json("run.json", self.run)

        for source in ("windows", "events", "both"):
            with self.subTest(source=source):
                self.write_json("etw/run.json", dict(boot_id="testboot", start_utc=stamp(0),
                                                     record_untracked=source != "windows"))
                self.write_rows("etw/windows.jsonl", [sent] if source == "events" else [sent, received])
                if source != "windows":
                    self.write_rows("etw/events.jsonl", [event])
                self.assertEqual(main([str(self.directory)]), 0)
                result = json.loads((self.directory / "p1b-real-summary.json").read_text(encoding="utf-8"))
                report, = result["sections"]
                target, = report["targets"]
                self.assertEqual((["本机代理端点"], "代理目标未知"), (target["routes"], target["target_source"]))
                self.assertEqual((report["byte_comparison"], report["verdict"], result["verdict"]),
                                 (NOT_APPLICABLE, PASS, PASS))
                check, = report["byte_checks"]
                self.assertEqual((check["status"], check["estats_sent_bytes"], check["relative_difference"]),
                                 (PROXY_LONG_LIVED, 100, None))
                text = (self.directory / "p1b-real-report.md").read_text(encoding="utf-8")
                self.assertIn("代理长连接不适用组数 1", text)
                self.assertIn("本机代理端点", text)

    def test_proxy_long_connection_does_not_mask_a_comparable_failure(self):
        self.prepare_proxy_long_connection()
        self.write_rows("etw/windows.jsonl", [window(1000, remote=LOOP), window(1000, remote=PUBLIC)])
        self.write_rows("estats/windows.jsonl", [window(100, remote=LOOP), window(1011, remote=PUBLIC)])
        result = self.report()
        report = result["sections"][0]
        self.assertEqual((report["byte_comparison"], report["verdict"], result["verdict"]), (FAIL, FAIL, FAIL))
        self.assertEqual([check["status"] for check in report["byte_checks"]], [PROXY_LONG_LIVED, FAIL])

    def test_proxy_long_connection_does_not_mask_a_direct_gap(self):
        # 同段既有代理长连接、又有一条直连的缺测组：整段应记"未能对照"而不是"不适用"，且不判失败
        self.prepare_proxy_long_connection()
        self.write_rows("estats/estats_gaps.jsonl", [
            dict(utc=stamp(3), pid=101, proc=PROC, remote=LOOP, reason=LATE_ENABLE),
            dict(utc=stamp(3), pid=101, proc=PROC, remote=PUBLIC, reason=LATE_ENABLE),
        ])
        self.write_rows("etw/windows.jsonl", [window(1000, remote=LOOP), window(1000, remote=PUBLIC)])
        self.write_rows("estats/windows.jsonl", [window(100, remote=LOOP), window(500, remote=PUBLIC)])
        report = self.report()["sections"][0]
        self.assertEqual((report["byte_comparison"], report["verdict"]), (NO_PAIRS, PASS))
        self.assertEqual([check["status"] for check in report["byte_checks"]], [PROXY_LONG_LIVED, "缺测"])

    def test_stderr_is_quoted_only_for_a_nonzero_exit(self):
        tail = self.directory / "cli-codex" / "stderr-tail.txt"
        tail.parent.mkdir()
        tail.write_text("older\n错误一\n" + "x" * 301 + "\n<error>\n", encoding="utf-8-sig")
        self.segment.update(status="failed", reason="工具退出码 1", exit_code=1)
        text = markdown(self.report())
        self.assertIn("工具退出码 1\n\n>     错误一\n>     " + "x" * 300 + "\n>     <error>\n", text)
        self.assertNotIn("older", text)
        self.segment.update(status="ran", reason=None, exit_code=0)
        self.assertNotIn("<error>", markdown(self.report()))

    def test_byte_pairing_reserves_exact_instance_before_tolerance(self):
        tool = "Kimi 桌面版"
        self.segment.update(id="kimi", kind="gui", tool=tool, launched=[])
        older = window(100, exe="Kimi.exe", tool=tool)
        newer = dict(older, proc="testboot:101:639004392020000000", proc_create_utc=stamp(2.01))
        self.write_rows("estats/windows.jsonl", [newer])
        for rows in ([older, newer], [newer, older]):
            with self.subTest(order=[row["proc"] for row in rows]):
                self.write_rows("etw/windows.jsonl", rows)
                report = self.report()["sections"][0]
                checks = {row["proc"]: row for row in report["byte_checks"]}
                self.assertEqual(report["byte_comparison"], PASS)
                self.assertEqual(checks[newer["proc"]]["status"], PASS)
                self.assertEqual(checks[PROC]["status"], UNMATCHED)
                self.assertIsNone(checks[PROC]["estats_sent_bytes"])
                self.assertIsNone(checks[PROC]["relative_difference"])
        self.assertEqual(main([str(self.directory)]), 0)
        markdown = (self.directory / "p1b-real-report.md").read_text(encoding="utf-8")
        unmatched = markdown.split("### 无法对应的实例与远端", 1)[1].split("###", 1)[0]
        self.assertIn(PROC, unmatched)
        self.assertNotIn(newer["proc"], unmatched)

    def test_byte_pairing_rejects_competing_tolerance_matches(self):
        tool = "Kimi 桌面版"
        self.segment.update(id="kimi", kind="gui", tool=tool, launched=[])
        older = window(100, exe="Kimi.exe", tool=tool)
        newer = dict(older, proc="testboot:101:639004392020000000", proc_create_utc=stamp(2.01), remote=PUBLIC)
        estimate = dict(older, proc="testboot:101:639004392015000000", proc_create_utc=stamp(1.51))
        self.write_rows("etw/windows.jsonl", [older, newer])
        self.write_rows("estats/windows.jsonl", [estimate, dict(estimate, remote=PUBLIC)])
        report = self.report()["sections"][0]
        self.assertEqual(report["byte_comparison"], NO_PAIRS)
        self.assertEqual([row["status"] for row in report["byte_checks"]], [UNMATCHED, UNMATCHED])

    def test_forced_descendants_are_reported(self):
        self.segment["forced_descendants"] = [
            dict(pid=102, exe="helper.exe", command_line="DO_NOT_EXPORT_CHILD_COMMAND"),
            dict(pid=103, exe="worker.exe"),
        ]
        self.write_rows("etw/windows.jsonl", [window(100)])
        self.write_json("run.json", self.run)

        self.assertEqual(main([str(self.directory)]), 0)
        markdown = (self.directory / "p1b-real-report.md").read_text(encoding="utf-8")
        self.assertIn("被强制终止的后代", markdown)
        self.assertIn("| 102 | helper.exe |", markdown)
        self.assertIn("| 103 | worker.exe |", markdown)
        self.assertNotIn("DO_NOT_EXPORT_CHILD_COMMAND", markdown)
        summary = json.loads((self.directory / "p1b-real-summary.json").read_text(encoding="utf-8"))
        self.assertEqual(summary["sections"][0]["forced_descendants"],
                         [dict(pid=102, exe="helper.exe"), dict(pid=103, exe="worker.exe")])

    def test_one_report_write_failure_still_writes_the_other_output(self):
        self.write_json("run.json", self.run)
        for blocked, writable in (("p1b-real-summary.json", "p1b-real-report.md"),
                                  ("p1b-real-report.md", "p1b-real-summary.json")):
            with self.subTest(blocked=blocked):
                blocked_path = self.directory / blocked
                writable_path = self.directory / writable
                blocked_path.mkdir()
                try:
                    self.assertEqual(main([str(self.directory)]), 4)
                    self.assertTrue(writable_path.is_file())
                finally:
                    blocked_path.rmdir()
                    writable_path.unlink(missing_ok=True)

    def test_gap_without_matching_estats_counter_does_not_count_as_zero(self):
        self.write_rows("etw/windows.jsonl", [window(1000), window(100, remote=PUBLIC)])
        self.write_rows("estats/estats_gaps.jsonl", [dict(utc=stamp(3), pid=101, proc=PROC,
                                                         local="127.0.0.1:10000", remote=FAKE,
                                                         proto="tcp", reason="enabled_after_connection_start")])
        report = self.report()["sections"][0]
        self.assertEqual(report["byte_comparison"], NO_PAIRS)
        gap, unseen = report["byte_checks"]
        self.assertEqual(gap["status"], "缺测")
        self.assertIsNone(gap["estats_sent_bytes"])
        self.assertEqual(unseen["status"], NO_PAIRS)

    def test_gap_in_same_aggregate_keeps_partial_counter_and_excludes_pair(self):
        self.write_rows("etw/windows.jsonl", [window(1000)])
        self.write_rows("estats/windows.jsonl", [window(200)])
        self.write_rows("estats/estats_gaps.jsonl", [dict(utc=stamp(10.5), pid=101, proc=PROC,
                                                         local="127.0.0.1:10000", remote=FAKE,
                                                         proto="tcp", reason="closed_between_samples")])
        report = self.report()["sections"][0]
        self.assertEqual(report["byte_comparison"], NO_PAIRS)
        check = report["byte_checks"][0]
        self.assertEqual((check["status"], check["estats_sent_bytes"], check["relative_difference"]), ("缺测", 200, None))

    def test_correct_pid_wrong_tool_still_fails(self):
        self.write_rows("etw/windows.jsonl", [window(100, tool="Claude Code")])
        report = self.report()["sections"][0]
        self.assertEqual(report["launched"][0]["matched_proc"], PROC)
        self.assertFalse(report["launched"][0]["attributed"])
        self.assertEqual(report["attribution"], FAIL)

    def test_pid_reuse_does_not_satisfy_launch(self):
        reused = window(100, proc="testboot:101:639004392020000000", proc_create_utc=stamp(2))
        self.write_rows("etw/windows.jsonl", [reused])
        result = self.report()
        report = result["sections"][0]
        self.assertIsNone(report["launched"][0]["matched_proc"])
        self.assertEqual((report["attribution"], result["verdict"]), (FAIL, FAIL))

        self.write_rows("etw/windows.jsonl", [window(100, proc_create_utc=stamp(1.5)), reused])
        report = self.report()["sections"][0]
        self.assertEqual(report["launched"][0]["matched_proc"], PROC)
        self.assertEqual(report["attribution"], PASS)

    def test_untracked_same_exe_fails_but_unrelated_exe_is_ignored(self):
        self.write_rows("etw/windows.jsonl", [window(100),
                         window(23, proc="testboot:102:2", pid=102, tracked=False, tool=None, exe=r"C:\bin\Kimi.EXE"),
                         window(24, proc="testboot:103:3", pid=103, tracked=False, tool=None, exe="other.exe")])
        report = self.report()["sections"][0]
        self.assertTrue(report["launched"][0]["attributed"])
        self.assertEqual(report["attribution"], FAIL)
        self.assertEqual([row["pid"] for row in report["untracked"]], [102])

    def test_fake_ip_loopback_and_proxy_are_reported_separately(self):
        self.write_json("etw/run.json", dict(boot_id="testboot", start_utc=stamp(0), record_untracked=False))
        proxy = dict(proc="testboot:98:1", pid=98, exe="VERGE-MIHOMO.EXE", tool=None, tracked=False)
        listener = "127.0.0.1:17890"
        self.write_rows("etw/windows.jsonl", [window(100, local_port=51500), window(15, remote=listener, local_port=51501),
                         window(23, remote=PUBLIC, **proxy),
                         window(0, remote="127.0.0.1:51501", local_port=17890, recv_bytes=15, **proxy)])
        self.write_rows("etw/proxy.jsonl", [proxy_row(51500, BASE, type="Tun")])
        self.write_rows("etw/events.jsonl", [
            dict(type="dns", provider="Microsoft-Windows-DNS-Client", event_id=3008, utc=stamp(6), proc=PROC,
                 payload={"QueryName": "dns.example.org", "QueryResults": "type: 1 198.18.0.2"}),
        ])
        self.write_rows("alerts/alerts.jsonl", [dict(rule="R1", priority="警告", tool=TOOL, remote=FAKE,
                                                     window_start=stamp(0), condition_utc=stamp(10), latency_ms=2500)])
        result = self.report()
        report = result["sections"][0]
        self.assertEqual(report["targets"][0]["candidate_domains"], ["allowed.example.com"])
        self.assertEqual(report["targets"][0]["target_source"], "代理记录")
        self.assertEqual(report["targets"][0]["routes"], ["TUN 假 IP 范围"])
        self.assertEqual(report["targets"][1]["routes"], ["本机代理端点"])
        self.assertEqual(report["targets"][1]["target"], "代理目标未知")
        self.assertIn("经代理补回 1 个 / 代理目标未知 1 个", markdown(result))
        self.assertEqual([(row["remote"], row["sent_bytes"]) for row in report["proxies"]], [(PUBLIC, 23)])
        self.assertEqual(report["proxies"][0]["proxy_hint"], "可能经本机代理转发")
        self.assertEqual(report["alerts"][0]["latency_ms"], 2500)
        self.assertEqual(report["verdict"], PASS)

    def test_proxy_target_split_preserves_endpoint_byte_comparison(self):
        self.write_rows("etw/windows.jsonl", [window(400, remote=LOOP, local_port=51500),
                         window(600, remote=LOOP, local_port=51501)])
        self.write_rows("etw/proxy.jsonl", [proxy_row(51500, BASE),
                         proxy_row(51501, BASE, host="other.example.com")])
        self.write_rows("estats/windows.jsonl", [window(1000, remote=LOOP)])
        report = self.report()["sections"][0]
        self.assertEqual({"allowed.example.com", "other.example.com"}, {row["target"] for row in report["targets"]})
        check, = report["byte_checks"]
        self.assertEqual((PASS, 1000, 1000), (check["status"], check["etw_sent_bytes"], check["estats_sent_bytes"]))

    def test_gui_requires_positive_attributed_bytes_from_its_exe(self):
        self.segment.update(id="kimi", kind="gui", tool="Kimi 桌面版", launched=[])
        self.run["collectors"]["estats"]["status"] = "未启用"
        self.write_rows("etw/windows.jsonl", [window(100, exe="other.exe", tool="Kimi 桌面版")])
        self.assertEqual(self.report()["sections"][0]["attribution"], FAIL)
        self.write_rows("etw/windows.jsonl", [window(100, exe="Kimi.exe", tool="Kimi 桌面版")])
        report = self.report()["sections"][0]
        self.assertEqual((report["attribution"], report["byte_comparison"]), (PASS, NO_ESTATS))

    def test_skipped_and_missing_commands_do_not_count_as_failures(self):
        self.segment.update(status="not_run", reason="找不到命令", launched=[])
        self.run["segments"].append(dict(id="vscode", tool="VS Code（宿主）", kind="gui", status="skipped", reason="用户跳过"))
        result = self.report()
        self.assertEqual(result["verdict"], SKIP)
        self.assertEqual(result["counts"], {PASS: 0, FAIL: 0, SKIP: 2})

    def test_failed_segment_prevents_passing_run(self):
        self.write_rows("etw/windows.jsonl", [window(100)])
        self.run["segments"].append(
            dict(id="agy", tool="Antigravity agy", kind="cli", status="failed", launched=[],
                 start_utc=stamp(6), end_utc=stamp(7), reason="工具段执行异常（Win32Exception）"))
        result = self.report()
        self.assertTrue(result["health"]["etw"]["clean_stop"])
        self.assertEqual(result["counts"], {PASS: 1, FAIL: 1, SKIP: 0})
        self.assertEqual(result["verdict"], FAIL)

    def prepare_smoke(self):
        self.run.update(mode="smoke", smoke_minutes=1, capture_end_utc=stamp(60))
        for mode in self.run["collectors"]:
            self.write_json(f"{mode}/stopped.json", stamp(61))
            self.write_rows(f"{mode}/health.jsonl", [health(i, mode) for i in range(0, 61, 10)])

    def test_smoke_summary_and_resource_peaks(self):
        self.prepare_smoke()
        self.write_rows("etw/windows.jsonl", [window(100, local_port=51500), window(200, 10, local_port=51500),
                         window(300, 20, remote=PUBLIC), window(50, 20, remote=LOOP, local_port=51501)])
        proxy = proxy_row(51500, BASE, type="Tun")
        self.write_rows("etw/proxy.jsonl", [proxy, proxy_snapshot(11, proxy, clock=BASE)])
        self.write_rows("etw/events.jsonl", [dict(type="dns", core_field="", provider="Microsoft-Windows-DNS-Client",
                                                 event_id=3008, utc=stamp(2), proc=PROC,
                                                 payload={"QueryName": "dns.example.org", "QueryResults": "198.18.0.2"})])
        self.write_rows("alerts/alerts.jsonl", [dict(rule="R1", tool=TOOL, window_start=stamp(0)),
                                                dict(rule="R1", tool=TOOL, window_start=stamp(10))])
        self.write_rows("resources.jsonl", [dict(mode="etw", cpu_percent=1, working_set_bytes=2000),
                                            dict(mode="etw", cpu_percent=3, working_set_bytes=1000),
                                            dict(mode="estats", cpu_percent=0.5, working_set_bytes=500)])
        result = self.report()
        self.assertEqual(result["verdict"], PASS)
        smoke = result["smoke"]
        self.assertEqual(smoke["tools"], [dict(tool=TOOL, sent_bytes=650, target_count=3, unknown_targets=2,
                                               unknown_ratio=2 / 3, proxy_recovered=1, proxy_unknown=1)])
        self.assertEqual(smoke["alerts"], [dict(rule="R1", tool=TOOL, count=2)])
        self.assertEqual(smoke["resources"]["etw"], dict(sample_count=2, cpu_average=2, cpu_peak=3, memory_peak_bytes=2000))
        # 第二个采集器也要有样本：资源行以生成器传入时，曾被第一个采集器的循环读空
        self.assertEqual(smoke["resources"]["estats"], dict(sample_count=1, cpu_average=0.5, cpu_peak=0.5, memory_peak_bytes=500))

    def test_smoke_fails_for_early_exit_missing_window_and_late_loss(self):
        self.prepare_smoke()
        self.run["collectors"]["estats"]["alive_at_stop"] = False
        self.write_rows("etw/health.jsonl", [health(i, "etw") for i in (0, 20, 30, 40, 50, 60)] +
                        [health(20, "etw", late=True, etw_events_lost=3, etw_buffers_lost=1, queue_dropped=2)])
        result = self.report()
        self.assertEqual(result["verdict"], FAIL)
        self.assertFalse(result["health"]["estats"]["clean_stop"])
        etw = result["health"]["etw"]
        self.assertEqual(etw["missing_windows"], [stamp(10)])
        self.assertEqual(etw["loss_windows"], [dict(window_start=stamp(20), etw_events_lost=3, etw_buffers_lost=1, queue_dropped=2)])


if __name__ == "__main__":
    unittest.main()
