import unittest
from contextlib import ExitStack
from datetime import timedelta
from unittest.mock import Mock

from test_monitor import T0, scratch
from storage import Storage, StorageReader
from tray import AlertPoller, fit_balloon, parse_args, utf16_size


class TrayTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        folder = stack.enter_context(scratch())
        self.path = folder / "monitor.db"
        self.receipts = folder / "test-receipts.json"
        self.reader = StorageReader(self.path)
        self.backend = Mock()
        self.backend.notify.return_value = True

    def poller(self, quiet=False):
        return AlertPoller(self.reader, self.backend, quiet=quiet, state_path=self.receipts)

    def alert(self, alert_id, rule, priority, *, second=10, **details):
        at = (T0 + timedelta(seconds=second)).isoformat()
        return dict(alert_id=alert_id, rule=rule, priority=priority, tool="Codex CLI", proc="boot:42:1",
                    evidence="观测到发送", written_utc=at, condition_utc=at) | details

    def write(self, *alerts):
        with Storage(self.path, acl=Mock()) as store, store.transaction():
            for alert in alerts:
                store.upsert_alert(alert)

    def test_severity_and_status_only_rules(self):
        self.write(self.alert("info", "R1", "提示"), self.alert("warn", "R2", "警告"), self.alert("high", "R5", "高"),
                   self.alert("admin", "R8", "高"), self.alert("system", "R6", "高", configuration={"attribution": "系统代建"}),
                   self.alert("system-merged", "R6+R7", "高", details={"R6": {"configuration": {"attribution": "系统代建"}}}))
        poller = self.poller()
        poller.poll()
        self.assertEqual(["高 · R5", "警告 · R2"], [call.args[0] for call in self.backend.notify.call_args_list])
        self.backend.update_status.assert_called_once_with({"提示": 1, "警告": 1, "高": 4}, False, True)

    def test_combination_reuses_id_across_polls_and_tray_restarts(self):
        self.write(self.alert("first", "R7", "警告"), self.alert("subthreshold", "R6", "提示"))
        poller = self.poller()
        poller.poll()
        self.write(self.alert("first", "R6+R7", "高", second=11),
                   self.alert("subthreshold", "R6+R7", "高", second=11))
        poller.poll()
        poller.poll()
        self.poller().poll()
        self.assertEqual(["警告 · R7", "高 · R6+R7"], [call.args[0] for call in self.backend.notify.call_args_list])

    def test_complete_evidence_fields_and_native_text_budget(self):
        self.write(self.alert("chain", "R6+R7", "高", title="改动网络防护配置并绕过代理直连", details={
            "R6": {"proc": "boot:43:2", "configuration": {"rule_name": "Outbound Allow", "operation": "add"},
                   "evidence": "观测到配置改动"},
            "R7": {"proc": "boot:42:1", "file_path": r"C:\project\.env", "target": "api.example",
                   "window_start": "2026-12-03T00:00:00Z", "window_end": "2026-12-03T00:00:10Z", "bytes": 2048,
                   "evidence": "与文件读取时间相关"},
        }))
        self.poller().poll()
        title, body, priority = self.backend.notify.call_args.args
        self.assertIn("高 · R6+R7", title)
        self.assertEqual("高", priority)
        for part in ("Codex CLI", "boot:42:1", "boot:43:2", r"C:\project\.env", "api.example", "Outbound Allow",
                     "2026-12-03T00:00:00Z", "2026-12-03T00:00:10Z", "2048 B", "与文件读取时间相关", "观测到配置改动"):
            self.assertIn(part, body)
        native = fit_balloon(body.replace("project", "文件🎛" * 150))
        self.assertLessEqual(utf16_size(native), 255)
        self.assertIn("证据强度", native)
        self.assertIn(".env", native)
        self.assertIn("2048 B", native)

    def test_quiet_consumes_observed_alerts_and_later_new_alert_notifies(self):
        self.write(self.alert("quiet", "R5", "高"))
        poller = self.poller(quiet=parse_args(["--quiet-baseline"]).quiet_baseline)
        poller.poll()
        self.backend.update_status.assert_called_once_with({"高": 1}, True, True)
        self.backend.notify.assert_not_called()
        poller.set_quiet(False)
        poller.poll()
        self.poller().poll()
        self.backend.notify.assert_not_called()
        self.write(self.alert("new", "R1", "警告", second=5))  # Committed later, earlier wall-clock timestamp.
        self.poller().poll()
        self.backend.notify.assert_called_once()
        self.assertIn("R1", self.backend.notify.call_args.args[0])

    def test_unavailable_database_and_failed_submission_are_retried(self):
        poller = self.poller()
        poller.poll()
        self.backend.update_status.assert_called_once_with({}, False, False)
        self.backend.notify.side_effect = [False, True]
        self.write(self.alert("retry", "R7", "警告"))
        for _ in range(3):
            poller.poll()
        self.assertEqual(2, self.backend.notify.call_count)


if __name__ == "__main__":
    unittest.main()
