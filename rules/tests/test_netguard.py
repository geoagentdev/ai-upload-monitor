import json
import sys
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from detector import Alerts, Detector
from monitor import AlertFile, JsonlTail, follow
from targets import Targets, utc
from test_monitor import scratch


class NetguardTests(unittest.TestCase):
    def setUp(self):
        directory = scratch()
        self.folder = directory.__enter__()
        self.addCleanup(directory.__exit__, None, None, None)
        self.alert_path = self.folder / "alerts.jsonl"
        self.summary_path = self.folder / "summary.json"
        self.config = {"r2_window_bytes": 1000, "r3_bytes": 10000,
                       "r3_minutes": 10, "dns_retention_minutes": 30}
        self.detector = Detector(Targets([]), self.config, ["mihomo.exe"],
                                 Alerts(AlertFile(self.alert_path), self.summary_path))
        self.start = datetime.now(timezone.utc) - timedelta(minutes=20)

    def event(self, kind, at, **fields):
        return {"type": kind, "utc": (self.start + timedelta(seconds=at)).isoformat(),
                "tracked": True, "tool": "tool", "proc": "boot:1:1", "pid": 1, "exe": "tool.exe", **fields}

    def send(self, at, local="192.0.2.12:10000", remote="192.0.2.10:443", **fields):
        return self.event("net", at, direction="send", bytes=1, local=local, remote=remote, **fields)

    def state(self, at, tun=(), endpoints=()):
        return self.event("netguard_proxy_state", at, tracked=False, tool=None,
                          proxy_state={"tun_addresses": tun, "loopback_endpoints": endpoints})

    def config_event(self, at, kind="netguard_firewall", attribution="跟踪进程", **fields):
        return self.event(kind, at, netguard={"operation": "modify", "attribution": attribution,
                                             "rule_name": "fixture", "before": None, "after": "updated"}, **fields)

    def decide(self, *events):
        self.detector.observe_events(events)
        self.detector.netguard.settle(datetime.now(timezone.utc), True)
        return list(JsonlTail(self.alert_path).read())

    def test_r6_sources_and_process_chain(self):
        root = self.event("process_start", 0)
        child = self.event("process_start", 1, proc="child", parent_proc=root["proc"], pid=2, exe="netsh.exe")
        metadata = self.config_event(2, proc="child", pid=2, exe="netsh.exe", command_line="netsh advfirewall")
        events = [self.config_event(i, kind) for i, kind in enumerate(
            ("netguard_command", "netguard_proxy", "netguard_hosts"), start=3)]
        alerts = self.decide(root, child, metadata, *events,
                             self.config_event(10, attribution="系统代建"),
                             self.config_event(11, attribution="改动者未知"),
                             self.config_event(12, tracked=False))
        self.assertEqual(["高"] * 4 + ["提示"], [alert["priority"] for alert in alerts])
        self.assertTrue(all(alert["rule"] == "R6" and alert["evidence"] == "观测到配置改动" for alert in alerts))
        chain = alerts[0]["process_chain"]
        self.assertEqual(["tool.exe", "netsh.exe"], [step["exe"] for step in chain])
        self.assertEqual("netsh advfirewall", chain[-1]["command_summary"])
        self.assertIn("执行结果未知", alerts[1]["note"])
        self.assertNotIn("process_chain", alerts[-1])

    def test_unknown_route_requires_nearby_activity_in_either_direction(self):
        first = self.config_event(100, "netguard_route", "改动者未知", tracked=False, proc=None, tool=None)
        second = {**first, "utc": self.event("dns", 130)["utc"]}
        isolated = {**first, "utc": self.event("dns", 200)["utc"]}
        activity = self.event("file_read", 110, path=r"C:\fixture\.env")
        alerts = self.decide(first, activity, self.event("process_start", 125), second, isolated)
        self.assertEqual([self.event("dns", 110)["utc"], self.event("dns", 130)["utc"]],
                         [alert["condition_utc"] for alert in alerts])
        self.assertTrue(all(alert["priority"] == "提示" and alert["configuration"]["attribution"] == "改动者未知"
                            and alert["proc"] is None for alert in alerts))
        self.assertEqual(activity["proc"], alerts[0]["nearby_activity"]["process_chain"][-1]["proc"])

    def test_r7_requires_proxy_activity_and_non_tun_source(self):
        start = self.state(0, tun=("198.18.0.1",))
        via_tun = self.send(2, local="198.18.0.1:10000")
        alerts = self.decide(start, self.send(1), via_tun,
                             self.send(3, local="198.18.0.1:10001"),
                             self.send(4, remote="198.19.12.5:443"),
                             self.send(5, local="0.0.0.0:10000"),
                             self.send(6, remote="127.0.0.1:1234"),
                             self.send(7, tool="other"), self.send(8), self.send(9),
                             self.send(605, remote="192.0.2.8:443"),
                             self.state(606), self.send(607))
        self.assertEqual(1, len(alerts))
        self.assertEqual(("R7", "警告", "观测到发送"), (alerts[0]["rule"], alerts[0]["priority"], alerts[0]["evidence"]))
        self.assertEqual(self.send(8)["utc"], alerts[0]["event_utc"])

    def test_r7_system_endpoint_requires_configured_port_and_live_state(self):
        alerts = self.decide(self.send(0, remote="127.0.0.1:7890", local="127.0.0.1:10000"),
                             self.send(1), self.state(2, endpoints=("[::1]:7890",)),
                             self.send(3, remote="[::1]:17890", local="[::1]:10000"),
                             self.send(4), self.send(5, remote="[::1]:7890", local="[::1]:10000"),
                             self.send(6), self.state(7), self.send(8),
                             self.state(9, endpoints=("[::1]:7890",)), self.send(10))
        self.assertEqual(1, len(alerts))
        self.assertEqual(self.send(6)["utc"], alerts[0]["event_utc"])

    def test_r8_deduplicates_snapshot_and_start_by_instance(self):
        alerts = self.decide(self.event("process_snapshot", 1, elevated=True),
                             self.event("process_start", 2, elevated=True),
                             self.event("process_start", 3, proc="boot:1:3", elevated=True),
                             self.event("process_start", 4, proc="other", elevated=None),
                             self.event("process_start", 5, proc="proxy", elevated=True, exe="mihomo.exe"))
        self.assertEqual(["boot:1:1", "boot:1:3"], [alert["proc"] for alert in alerts])
        self.assertTrue(all(alert["rule"] == "R8" and alert["priority"] == "提示" for alert in alerts))

    def test_r6_r7_merge_replaces_standalone_row_in_both_orders(self):
        self.start = datetime.now(timezone.utc) - timedelta(seconds=63)
        for first_rule in ("R6", "R7"):
            with self.subTest(first_rule=first_rule):
                self.detector = Detector(Targets([]), self.config, [],
                                         Alerts(AlertFile(self.alert_path), self.summary_path))
                initial = self.config_event(2) if first_rule == "R6" else self.send(2)
                first, = self.decide(self.state(0, tun=("198.18.0.1",)),
                                     self.send(1, local="198.18.0.1:10000"), initial)
                self.assertEqual(first_rule, first["rule"])
                second = self.send(62) if first_rule == "R6" else self.config_event(62)
                merged, = self.decide(second)
                self.assertEqual((first["alert_id"], "R6+R7", "高"),
                                 (merged["alert_id"], merged["rule"], merged["priority"]))
                self.assertEqual(first["written_utc"], merged["first_written_utc"])
                self.assertEqual({"R6", "R7"}, merged["details"].keys())
                self.assertEqual(["R6+R7"], [row["rule"] for row in json.loads(
                    self.summary_path.read_text(encoding="utf-8"))["alerts"]])

    def test_follow_publishes_without_waiting_for_merge_window_and_matches_once(self):
        self.start = datetime.now(timezone.utc)
        self.config["r6_r7_merge_seconds"] = 60
        source = self.folder / "collector"
        source.mkdir()
        change = self.config_event(0)
        with (source / "events.jsonl").open("w", encoding="utf-8") as stream:
            stream.write(json.dumps(change) + "\n")
        failures = []

        def monitor():
            try:
                follow(source, self.detector)
            except Exception as exc:
                failures.append(exc)

        task = threading.Thread(target=monitor, daemon=True)
        task.start()
        try:
            deadline = time.monotonic() + 9
            alerts = []
            while not alerts and time.monotonic() < deadline:
                alerts = list(JsonlTail(self.alert_path).read())
                time.sleep(0.05)
            first, = alerts
            self.assertEqual("R6", first["rule"])
            self.assertLessEqual(first["latency_ms"], 10000)
            elapsed = (datetime.now(timezone.utc) - self.start).total_seconds()
            with (source / "events.jsonl").open("a", encoding="utf-8") as stream:
                for event in (self.state(elapsed, tun=("198.18.0.1",)),
                              self.send(elapsed + .01, local="198.18.0.1:10000"), self.send(elapsed + .02)):
                    stream.write(json.dumps(event) + "\n")
            deadline = time.monotonic() + 9
            while time.monotonic() < deadline:
                merged, = list(JsonlTail(self.alert_path).read())
                if merged["rule"] == "R6+R7":
                    break
                time.sleep(0.05)
            self.assertEqual("R6+R7", merged["rule"])
            self.assertEqual(first["alert_id"], merged["alert_id"])
            self.assertLessEqual(merged["latency_ms"], 10000)
        finally:
            (source / "done").touch()
            task.join(5)
        self.assertFalse(task.is_alive())
        self.assertFalse(failures)
        replay_log = self.folder / "replay.jsonl"
        replay = Detector(Targets([]), self.config, [],
                          Alerts(AlertFile(replay_log), self.folder / "replay-summary.json"))
        follow(source, replay, once=True)
        row, = list(JsonlTail(replay_log).read())
        self.assertEqual(utc(merged["condition_utc"]), utc(row["condition_utc"]))
        self.assertEqual(merged["rule"], row["rule"])
