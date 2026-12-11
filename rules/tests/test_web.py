import http.client
import json
import sqlite3
import subprocess
import sys
import unittest
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit
from unittest.mock import Mock

from test_monitor import ROOT, proxy_row, scratch, window, write_rows
from storage import Storage, StorageReader, timestamp
from web import WebServer, background_web


class WebTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.folder = self.stack.enter_context(scratch())
        self.path = self.folder / "监视 #1.db"
        self.base = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=2)
        self.url = urlsplit(self.stack.enter_context(background_web(self.path, 0)))

    def at(self, offset):
        return timestamp(self.base + timedelta(seconds=offset))

    def request(self, route, *, headers=None, status=200):
        connection = http.client.HTTPConnection(self.url.hostname, self.url.port, timeout=5)
        try:
            connection.request("GET", route, headers=headers or {})
            response = connection.getresponse()
            self.assertEqual(status, response.status)
            self.assertEqual("no-store", response.getheader("Cache-Control"))
            body = response.read().decode("utf-8")
            return json.loads(body) if response.getheader("Content-Type").startswith("application/json") else body
        finally:
            connection.close()

    def test_loopback_only(self):
        for host in ("0.0.0.0", "192.0.2.12", "::", "", "localhost"):
            with self.subTest(host=host), self.assertRaisesRegex(ValueError, "127.0.0.1"):
                WebServer(self.path, host=host, port=0)
        self.assertEqual("127.0.0.1", self.url.hostname)
        self.assertGreater(self.url.port, 0)
        self.request("/api/overview", headers={"Host": f"example.org:{self.url.port}"}, status=403)

    def test_missing_empty_and_read_only_snapshot(self):
        for state in ("missing", "blank SQLite", "empty schema"):
            with self.subTest(state=state):
                if state == "blank SQLite":
                    sqlite3.connect(self.path).close()
                if state == "empty schema":
                    store = self.stack.enter_context(Storage(self.path, acl=Mock()))
                    with StorageReader(self.path).snapshot() as reader:
                        with self.assertRaisesRegex(sqlite3.OperationalError, "readonly"):
                            reader.execute("DELETE FROM alerts")
                payload = self.request("/api/overview")
                self.assertEqual({"mode": "etw", "tools": []}, payload)
                self.assertEqual({"sessions": []}, self.request("/api/health"))
                self.assertEqual([], self.request("/api/timeline")["events"])
                self.assertIn("暂无记录", self.request("/"))
                self.assertEqual(state != "missing", self.path.exists())
        with store.transaction():
            store.upsert_alert(dict(alert_id="uncommitted", rule="R1", condition_utc=self.at(1),
                                    written_utc=self.at(2)))
            self.assertEqual([], self.request("/api/alerts")["alerts"])
        self.assertEqual("uncommitted", self.request("/api/alerts")["alerts"][0]["alert_id"])

    def test_ingested_proxy_totals_and_separate_config_view_with_escaped_html(self):
        source = self.folder / "collector"
        source.mkdir()
        bad = '<script>alert("x")</script>'
        tool = "Codex CLI"

        def net(sent, **extra):
            return dict(window(sent), window_start=self.at(0), window_end=self.at(10)) | extra

        write_rows(source / "windows.jsonl", [
            net(100, local_port=51500, remote="127.0.0.1:7890", recv_bytes=9),
            net(20, local_port=51501, remote="198.18.0.5:443"),
            net(7, late=True), net(0, recv_bytes=3), net(400, exe="mihomo.exe"), net(500, tracked=False),
            net(16, tool=bad, proc="boot:22:1", pid=22),
        ])
        write_rows(source / "proxy.jsonl", [proxy_row(51500, self.base, host="resolved.example")])
        process = dict(utc=self.at(1), tool=tool, proc="boot:42:1", pid=42, tracked=True, exe="codex.exe")
        write_rows(source / "events.jsonl", [dict(process, type="process_start", elevated=True),
                   dict(process, type="netguard_firewall", netguard={"operation": "add", "rule_name": bad,
                                                                     "attribution": "跟踪进程", "before": bad})])
        result = subprocess.run([sys.executable, str(ROOT / "rules" / "monitor.py"), "--collector-out", str(source),
                                 "--targets", str(ROOT / "config" / "targets.json"),
                                 "--config", str(ROOT / "config" / "rules.json"),
                                 "--out", str(self.folder), "--db", str(self.path), "--once"], cwd=ROOT,
                                capture_output=True, timeout=10)
        self.assertEqual(0, result.returncode, result.stderr.decode("utf-8", "replace"))
        with Storage(self.path, acl=Mock()) as store, store.transaction():
            for rule in ("R7", "R6+R7"):
                store.upsert_alert(dict(rule=rule, alert_id=rule, bytes=1000000, condition_utc=self.at(10),
                                        written_utc=self.at(11), evidence="观测到发送", tool=tool, remote="192.0.2.59:443"))

        totals = {entry["tool"]: entry for entry in self.request("/api/overview")["tools"]}
        self.assertEqual((127, 12), (totals[tool]["sent_bytes"], totals[tool]["recv_bytes"]))
        targets = {target["destination"]: target for target in totals[tool]["targets"]}
        self.assertEqual("resolved.example", targets["resolved.example"]["proxy_target"])
        self.assertEqual(1, targets["代理目标未知"]["proxy_target_unknown"])
        self.assertEqual([], self.request("/api/overview?mode=estats")["tools"])
        config = self.request("/api/configuration")
        self.assertEqual({"R6", "R7", "R8", "R6+R7"}, {alert["rule"] for alert in config["alerts"]})
        self.assertEqual("观测到配置改动", config["observation"])
        self.assertEqual(bad, config["netguard_events"][0]["object"])
        self.assertEqual(self.request("/api/alerts")["alerts"],
                         [{k: v for k, v in event.items() if k not in ("kind", "utc")}
                          for event in self.request("/api/timeline")["events"] if event["kind"] == "alert"])
        self.assertEqual({"R1", "R7"}, {alert["rule"] for alert in self.request("/api/alerts")["alerts"]})
        html = self.request("/")
        self.assertNotIn(bad, html)
        self.assertIn("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;", html)
        self.assertIn("resolved.example（mihomo 补回）", html)
        self.assertIn("代理目标未知", html)

    def test_per_start_health_stop_timeout_and_incomplete_intervals(self):
        with Storage(self.path, acl=Mock()) as store, store.transaction():
            def add(source, session, start, offset, *, etw="kernel-a", mode="etw", status=None,
                    window_start=None, **counts):
                run = dict(start_utc=self.at(start), kernel_session_name=etw, boot_id="boot", mode=mode)
                row = dict(utc=self.at(offset), status=status, **counts)
                record_id = None
                if window_start is not None:
                    row["window_start"] = self.at(window_start)
                    batch = store.connection.execute("INSERT INTO ingest_batches(source, session, poll_utc, final, snapshot) "
                                                     "VALUES (?, ?, ?, 0, 0)", (source, session, self.at(offset))).lastrowid
                    record_id = store.record_input(batch, 5, f"{source}/{session}/{etw}", 0, offset, "health", self.at(offset), row)
                store.record_health(source, session, run, row, record_id=record_id)

            add("A", "once", 0, 0, status="started")
            add("A", "once", 0, 10, window_start=0, etw_events_lost=0, etw_buffers_lost=None, queue_dropped=0)
            add("A", "once", 0, 40, status="interrupted", reason="采集心跳超时")
            add("A", "once", 0, 50, window_start=40, collector_gap=True, etw_events_lost=0, queue_dropped=0)
            add("A", "once", 0, 52, status="stopped")
            add("A", "twice", 60, 60, status="restarted")
            add("A", "twice", 60, 70, window_start=60, etw_events_lost=0, etw_buffers_lost=0, queue_dropped=0)
            add("A", "twice", 60, 70, window_start=60, etw="kernel-b", etw_events_lost=2, queue_dropped=0)
            add("A", "twice", 60, 71, window_start=61, etw="kernel-b", late=True, queue_dropped=1)
            add("B", "fallback", 0, 0, etw=None, mode="estats", status="disabled")
            add("B", "fallback", 0, 10, etw=None, mode="estats", window_start=0, queue_dropped=0)
            add("C", "long-window", 110, 110, status="started", window_seconds=60)

        sessions = {(s["session_id"], s["etw_session"]): s for s in self.request("/api/health")["sessions"]}
        self.assertEqual(5, len(sessions))
        current = sessions["twice", "kernel-a"]
        old = sessions["once", "kernel-a"]
        self.assertEqual("已重启", current["startup_label"])
        self.assertEqual("确实为 0", current["counters"]["etw_events_lost"]["label"])
        self.assertEqual("查询失败", old["counters"]["etw_buffers_lost"]["label"])
        self.assertEqual("未启用", sessions["fallback", None]["counters"]["etw_events_lost"]["label"])
        self.assertEqual("采集器未运行", old["state"])
        self.assertTrue(current["heartbeat_interrupted"])
        self.assertEqual("等待心跳", sessions["long-window", "kernel-a"]["state"])
        self.assertEqual(self.at(70), sessions["twice", "kernel-b"]["heartbeat_utc"])
        incomplete = [e for e in self.request("/api/timeline")["events"] if e["kind"] == "gap"]
        intervals = {(e["window_start"], e["window_end"]) for e in incomplete}
        self.assertIn((self.at(40), self.at(50)), intervals)
        self.assertIn((self.at(52), self.at(60)), intervals)
        self.assertTrue(any(e["window_start"] == self.at(100) and e["status"] == "interrupted" for e in incomplete))
        self.assertTrue(any(e.get("etw_events_lost") == 2 for e in incomplete))
        self.assertTrue(any(e.get("collector_gap") for e in incomplete))
        page = self.request("/")
        for text in ("确实为 0", "查询失败", "未启用", "心跳中断", "采集器未运行", "已重启", "采集不完整"):
            self.assertIn(text, page)


if __name__ == "__main__":
    unittest.main()
