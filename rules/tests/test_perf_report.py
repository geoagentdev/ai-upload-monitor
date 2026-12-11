import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest

RULES = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RULES))

from perf_report import MB, main
from test_monitor import scratch
from web import background_web


class PerfLoadTests(unittest.TestCase):
    def test_cli_generates_activity_and_removes_only_its_workspace(self):
        with scratch() as parent:
            keep = parent / "existing.txt"
            keep.write_text("keep", encoding="ascii")
            with background_web(parent / "absent.db", 0) as url:
                port = url.rsplit(":", 1)[1].rstrip("/")
                result = subprocess.run(
                    [sys.executable, "-I", "-S", "-B", str(RULES / "perf_load.py"),
                     "--duration", "0.2", "--work-dir", str(parent), "--web-port", port],
                    check=True, capture_output=True, text=True, timeout=10,
                )
            counts = json.loads(result.stdout)
            self.assertGreaterEqual(counts["file_pairs"], 16)
            for metric in ("sensitive_reads", "child_processes", "loopback_bytes", "web_requests"):
                self.assertGreater(counts[metric], 0)
            self.assertEqual(list(parent.iterdir()), [keep])
            self.assertEqual(keep.read_text(encoding="ascii"), "keep")


def sample(time, cpu, working_set, private):
    return {"elapsed_seconds": time, "processes": {
        name: dict(cpu_seconds=seconds, working_set_bytes=ws * MB, private_bytes=pm * MB)
        for name, seconds, ws, pm in zip(("collector", "monitor", "web"), cpu, working_set, private)
    }}


def health_row(window, **changes):
    return dict({"window_start": window, "mode": "etw", "etw_events_lost": 0,
                 "etw_buffers_lost": 0, "queue_dropped": 0, "collector_gap": False}, **changes)


class PerfReportTests(unittest.TestCase):
    def setUp(self):
        directory = scratch()
        self.root = directory.__enter__()
        self.addCleanup(directory.__exit__, None, None, None)
        self.samples_path = self.root / "samples.json"
        self.health_path = self.root / "health.jsonl"
        self.markdown_path = self.root / "report.md"
        self.evidence = {"logical_cpu_count": 8, "samples": [
            sample(0, (10, 20, 30), (40, 15, 10), (30, 5, 5)),
            sample(1, (10.125, 20, 30), (10, 30, 35), (15, 20, 25)),
            sample(3, (10.125, 20.0625, 30.0625), (20, 20, 15), (20, 15, 10)),
        ]}
        self.windows = [f"2026-12-11T00:00:{second:02}Z" for second in (0, 2, 4)]
        self.write_health(*(health_row(window) for window in self.windows))

    def write_health(self, *rows):
        self.health_path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")

    def run_report(self, *options, stdout=False):
        # Windows PowerShell 5.1 writes the sample file with a UTF-8 BOM.
        self.samples_path.write_text(json.dumps(self.evidence), encoding="utf-8-sig")
        argv = ["--samples", str(self.samples_path), "--health", str(self.health_path), *options]
        if not stdout:
            argv += ["--markdown", str(self.markdown_path)]
        capture = io.StringIO()
        with contextlib.redirect_stdout(capture):
            code = main(argv)
        summary = json.loads((self.root / "perf-summary.json").read_text(encoding="utf-8"))
        text = capture.getvalue() if stdout else self.markdown_path.read_text(encoding="utf-8")
        return code, summary, text

    def test_pass_and_report_separate_groups_and_synchronized_totals(self):
        code, summary, markdown = self.run_report()
        self.assertEqual(code, 0)
        self.assertTrue(summary["passed"])
        for label in ("**结果 通过**", "C# 采集器", "Python（monitor.py + web.py）", "总计", "`queue_dropped`"):
            self.assertIn(label, markdown)
        groups = summary["resources"]["groups"]
        for name, cpu_peak, ws_peak, private_peak in (
            ("collector", 1.5625, 40, 30), ("python", 0.78125, 65, 45), ("total", 1.5625, 75, 60),
        ):
            with self.subTest(group=name):
                group = groups[name]
                self.assertEqual(group["cpu_peak_pct"], cpu_peak)
                self.assertEqual(group["working_set_peak_mb"], ws_peak)
                self.assertEqual(group["private_peak_mb"], private_peak)
        total = groups["total"]
        self.assertAlmostEqual(total["cpu_average_pct"], 0.25 / 3 / 8 * 100)
        self.assertAlmostEqual(total["working_set_average_mb"], (65 + 75 + 55) / 3)
        self.assertAlmostEqual(total["private_average_mb"], (40 + 60 + 45) / 3)

    def test_cpu_and_both_memory_limits(self):
        for flag, limit, label in (("--cpu-limit", "1", "总平均 CPU"),
                                   ("--memory-limit", "75", "总工作集峰值")):
            with self.subTest(flag=flag):
                code, summary, markdown = self.run_report(flag, limit, stdout=True)
                self.assertEqual(code, 1)
                self.assertFalse(summary["passed"])
                self.assertIn(label, markdown)
        self.evidence["samples"][0]["processes"]["collector"]["private_bytes"] = 150 * MB
        code, _, markdown = self.run_report()
        self.assertEqual(code, 1)
        self.assertIn("总私有内存峰值", markdown)

    def test_sums_late_loss_deltas_and_counts_distinct_gap_windows(self):
        first, second, third = self.windows
        self.write_health(
            health_row(first, etw_events_lost=1, collector_gap=True),
            health_row(second, etw_buffers_lost=3, queue_dropped=4, collector_gap=True),
            health_row(third, etw_buffers_lost=None),
            health_row(first, late=True, etw_events_lost=2, etw_buffers_lost=None, collector_gap=True),
        )
        code, summary, _ = self.run_report()
        self.assertEqual(code, 1)
        health = summary["health"]
        for field, value in (("etw_events_lost", 3), ("etw_buffers_lost", 3),
                             ("queue_dropped", 4), ("collector_gap", 2)):
            self.assertEqual(health[field], value)
            self.assertTrue(any(error.startswith(field) for error in summary["errors"]))
        self.assertTrue(health["complete"])
        self.assertEqual(self.run_report("--max-loss", "4")[0], 0)

    def test_incomplete_health_or_netguard_failure_cannot_pass(self):
        first, second, third = self.windows
        self.write_health(health_row(first), health_row(second, etw_buffers_lost=None), health_row(third),
                          health_row(first, late=True, etw_events_lost=None, etw_buffers_lost=None,
                                     netguard_status="Firewall subscription failed"))
        code, summary, _ = self.run_report()
        self.assertEqual(code, 1)
        self.assertFalse(summary["health"]["complete"])
        self.assertTrue(any("Firewall subscription failed" in error for error in summary["errors"]))


if __name__ == "__main__":
    unittest.main()
