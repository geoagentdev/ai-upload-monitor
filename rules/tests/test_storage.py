import csv
import json
import os
import sqlite3
import struct
import subprocess
import sys
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

from test_monitor import ROOT, proxy_row, scratch, window, write_rows

from monitor import JsonlTail
from storage import DatabaseACL, Storage, StorageReader, timestamp


class StorageTests(unittest.TestCase):
    def setUp(self):
        directory = scratch()
        self.folder = directory.__enter__()
        self.addCleanup(directory.__exit__, None, None, None)
        self.source = self.folder / "collector"
        self.source.mkdir()
        self.output = self.folder / "alerts"
        self.path = self.folder / "监视.db"
        self.reader = StorageReader(self.path)
        self.clock = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=2)

    def at(self, seconds):
        return (self.clock + timedelta(seconds=seconds)).isoformat()

    def event(self, kind, seconds, **fields):
        return dict(type=kind, utc=self.at(seconds), proc="boot:42:1", pid=42, tool="Codex CLI",
                    exe=r"C:\Apps\codex.exe", tracked=True) | fields

    def window(self, sent, seconds=0, **fields):
        return dict(window(sent), window_start=self.at(seconds), window_end=self.at(seconds + 10)) | fields

    def write(self, name, *rows, append=False):
        write_rows(self.source / (name + ".jsonl"), rows, "a" if append else "w")

    def command(self, *args):
        return [sys.executable, str(ROOT / "rules" / "monitor.py"), "--collector-out", str(self.source),
                "--targets", str(ROOT / "config" / "targets.json"), "--config", str(ROOT / "config" / "rules.json"),
                "--out", str(self.output), *args]

    def once(self, *args, expected=0):
        result = subprocess.run(self.command("--once", "--db", str(self.path), *args),
                                capture_output=True, timeout=10)
        self.assertEqual(expected, result.returncode, result.stderr.decode("utf-8", "replace"))

    def test_wal_reader_acl_and_alert_upsert(self):
        acl = Mock(spec=DatabaseACL)
        detail = dict(alert_id="one", rule="R6", condition_utc=self.at(0), written_utc=self.at(2),
                      priority="高", evidence="观测到配置改动", proc="boot:42:1", tool="Codex CLI")
        with Storage(self.path, acl=acl) as store:
            db = store.connection
            self.assertEqual("wal", db.execute("PRAGMA journal_mode").fetchone()[0])
            self.assertEqual(5000, db.execute("PRAGMA busy_timeout").fetchone()[0])
            self.assertEqual({store.path, *store.companions}, {call.args[0] for call in acl.protect.call_args_list})
            tables = {row["name"] for row in self.reader.query("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertTrue({"ingest_offsets", "processes", "net_windows", "file_events", "netguard_events",
                             "health_records", "alerts"} <= tables)

            with store.transaction():
                store.upsert_alert(detail)
                store.upsert_alert(detail)
                self.assertEqual([], self.reader.recent_alerts())
            with store.transaction():
                store.upsert_alert(dict(detail, rule="R6+R7", written_utc=self.at(4), condition_utc=self.at(3)))
            merged, = self.reader.configuration_alerts()
            self.assertEqual(("one", "R6+R7", timestamp(self.at(2)), timestamp(self.at(4))),
                             tuple(merged[key] for key in ("alert_id", "rule", "created_utc", "updated_utc")))
            with self.assertRaises(sqlite3.OperationalError):
                self.reader.query("DELETE FROM alerts")

    @unittest.skipUnless(os.name == "nt", "Windows ACL API")
    def test_acl_replacement_and_failure_is_logged(self):
        acl = DatabaseACL()
        output = subprocess.check_output(["whoami.exe", "/user", "/fo", "csv", "/nh"])
        _, sid = next(csv.reader(output.decode("ascii", errors="replace").splitlines()))
        acl._prepare_windows_dacl()
        # The test runner may use a restricted token without WRITE_DAC.
        # Keep native ACL construction and intercept only the file security write.
        acl._set_security = Mock(side_effect=[0, 5])
        acl.protect(self.path)
        path, object_type, flags, owner, group, dacl, sacl = acl._set_security.call_args.args
        self.assertEqual((str(self.path), 1, 0x80000004), (path, object_type, flags))
        self.assertEqual((None, None, None), (owner, group, sacl))

        # Decode the ACL header, the sole ACE, and the SID at its end.
        _, _, acl_size, ace_count, _ = struct.unpack_from("<BBHHH", dacl)
        ace_type, ace_flags, ace_size, access_mask = struct.unpack_from("<BBHI", dacl, 8)
        self.assertEqual(1, ace_count)
        self.assertEqual((0, 0, 0x001F01FF), (ace_type, ace_flags, access_mask))
        self.assertEqual(len(dacl), acl_size)
        self.assertEqual(acl_size - 8, ace_size)
        revision, count = struct.unpack_from("<BB", dacl, 16)
        authority = int.from_bytes(dacl[18:24], "big")
        subauthorities = struct.unpack_from(f"<{count}I", dacl, 24)
        self.assertEqual(sid, "-".join(map(str, ("S", revision, authority, *subauthorities))))

        with self.assertLogs("storage", level="WARNING") as logs:
            acl.protect(self.path)
        self.assertIn(str(self.path), logs.output[0])
        self.assertIn("WinError 5", logs.output[0])

    def test_once_resumes_and_detects_truncation_and_rotation(self):
        self.write("windows", self.window(13), self.window(13))
        self.once()
        existing = self.reader.recent_alerts()
        self.once()
        self.assertEqual(existing, self.reader.recent_alerts())
        self.assertEqual([{"tool": "Codex CLI", "sent_bytes": 26}], self.reader.sent_by_tool())

        self.write("windows", self.window(17, 10), append=True)
        self.once()
        log = list(JsonlTail(self.output / "alerts.jsonl").read())
        original, = existing
        self.assertEqual([original["alert_id"]], [row["alert_id"] for row in log])
        summary = json.loads(self.reader.recent_alerts()[0]["summary_json"])
        self.assertEqual(2, summary["count"])
        self.assertEqual(43, self.reader.sent_by_tool()[0]["sent_bytes"])

        self.write("windows", self.window(23, 20))
        self.once()
        replacement = self.source / "replacement.jsonl"
        write_rows(replacement, [self.window(31, 30), self.window(37, 40)])
        replacement.replace(self.source / "windows.jsonl")
        self.once()
        self.assertEqual(134, self.reader.sent_by_tool()[0]["sent_bytes"])
        cursor, = self.reader.query("SELECT * FROM ingest_offsets")
        self.assertEqual((2, (self.source / "windows.jsonl").stat().st_size), (cursor["generation"], cursor["offset"]))
        self.assertEqual([0, 0, 0, 1, 2, 2], [r["generation"] for r in self.reader.query(
            "SELECT generation FROM input_records ORDER BY id")])
        # Rewriting in place can grow past the old offset before the next poll.
        self.write("windows", self.window(3, 50), self.window(5, 60), self.window(7, 70))
        self.once()
        self.assertEqual(149, self.reader.sent_by_tool()[0]["sent_bytes"])
        self.assertEqual(3, self.reader.query("SELECT generation FROM ingest_offsets")[0]["generation"])

    def test_bad_batch_rolls_back_rows_and_cursor(self):
        self.write("windows", self.window(13))
        self.once()
        saved = self.reader.query("SELECT * FROM ingest_offsets")
        self.write("events", self.event("process_start", 1, elevated=True))
        path = self.source / "windows.jsonl"
        with path.open("ab") as stream:
            stream.write(b'{bad json}\n')
        self.once(expected=1)
        self.assertEqual(saved, self.reader.query("SELECT * FROM ingest_offsets"))
        self.assertEqual([], self.reader.configuration_alerts())
        self.write("windows", self.window(13))
        self.write("windows", self.window(17, 10), append=True)
        self.once()
        self.assertEqual(30, self.reader.sent_by_tool()[0]["sent_bytes"])
        elevated, = self.reader.configuration_alerts()
        self.assertEqual("R8", elevated["rule"])

    def test_follow_restart_resumes_partial_line(self):
        self.write("windows", self.window(13))
        path = self.source / "windows.jsonl"
        line = (json.dumps(self.window(17, 10)) + "\n").encode("utf-8")
        with path.open("ab") as stream:
            stream.write(line[:20])

        def follow_until(total):
            child = subprocess.Popen(self.command("--follow", "--db", str(self.path)),
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.addCleanup(lambda: child.kill() if child.poll() is None else None)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and child.poll() is None:
                try:
                    if self.reader.sent_by_tool() == [{"tool": "Codex CLI", "sent_bytes": total}]:
                        return child
                except sqlite3.OperationalError:
                    pass
                time.sleep(0.02)
            self.fail(f"监听未写入 {total} 字节，进程退出码 {child.poll()}")

        child = follow_until(13)
        child.kill()
        child.wait(timeout=5)
        with path.open("ab") as stream:
            stream.write(line[20:])
        child = follow_until(30)
        (self.source / "done").touch()
        self.assertEqual(0, child.wait(timeout=5))
        self.assertEqual(1, len(self.reader.recent_alerts()))

    def test_real_merge_recovers_original_alert_id_across_invocations(self):
        state = self.event("netguard_proxy_state", 0, proxy_state={"tun_addresses": ["198.18.0.1"]})
        via = self.event("net", 1, direction="send", bytes=1, local="198.18.0.1:10000", remote="192.0.2.40:443")
        direct = self.event("net", 4, direction="send", bytes=1, local="192.0.2.12:10000", remote="192.0.2.40:443")
        change = self.event("netguard_proxy", 3, netguard={"operation": "modify", "attribution": "跟踪进程"})
        self.write("events", state, via, change)
        self.once()
        first, = self.reader.configuration_alerts()
        self.assertEqual("R6", first["rule"])
        self.write("events", direct, append=True)
        self.once()
        merged, = self.reader.configuration_alerts()
        log, = JsonlTail(self.output / "alerts.jsonl").read()
        self.assertEqual((first["alert_id"], first["created_utc"], "R6+R7"),
                         (merged["alert_id"], merged["created_utc"], merged["rule"]))
        self.assertEqual(log, json.loads(merged["detail_json"]))
        self.assertEqual({"R6", "R7"}, log["details"].keys())

    def test_projections_health_totals_and_retention(self):
        run = dict(mode="etw", start_utc=self.at(-1), kernel_session_name="kernel-fixture", boot_id="boot")
        (self.source / "run.json").write_text(json.dumps(run), encoding="utf-8")
        change_types = ("firewall", "proxy", "hosts", "command", "route")
        actors = ("系统代建", "跟踪进程", "跟踪进程", "跟踪进程", "改动者未知")
        events = [self.event("process_snapshot", 0, elevated=True), self.event("file_create", 1, path=r"C:\p\.env"),
                  self.event("file_read", 2, path=r"C:\p\.env", bytes=5),
                  self.event("process_stop", 2, proc="boot:71:2", pid=71, tracked=False)]
        for kind, actor in zip(change_types, actors):
            events.append(self.event("netguard_" + kind, 3, netguard={"attribution": actor, "setting": "fixture",
                                                                     "operation": "modify", "before": 1, "after": 2}))
        events.append(self.event("process_stop", 20))
        self.write("events", *events)
        self.write("proxy", proxy_row(51500, self.clock, host="resolved.example"))
        self.write("windows", self.window(100, local_port=51500, remote="127.0.0.1:7890", recv_bytes=9),
                   self.window(20, local_port=51501, remote="198.18.0.5:443"),
                   self.window(5, 20), self.window(10, 20, late=True),
                   self.window(900, exe="mihomo.exe"), self.window(700, tracked=False))
        self.write("health", dict(window_start=self.at(0), window_end=self.at(10), mode="etw",
                                  etw_events_lost=None, etw_buffers_lost=0, queue_dropped=2, collector_gap=True))
        self.once()
        self.assertEqual([{"tool": "Codex CLI", "sent_bytes": 135}], self.reader.sent_by_tool(source=self.source))
        resolved, unknown = self.reader.query("SELECT * FROM net_windows WHERE local_port IS NOT NULL ORDER BY record_id")
        self.assertEqual(("resolved.example", ["resolved.example"], "both", "127.0.0.1", 7890, 9),
                         (resolved["proxy_target"], json.loads(resolved["candidate_domains_json"]), resolved["direction"],
                          resolved["remote_ip"], resolved["remote_port"], resolved["recv_bytes"]))
        self.assertEqual((None, "代理目标未知", 1), (unknown["proxy_target"], unknown["target_source"], unknown["proxy_target_unknown"]))
        proc, = self.reader.query("SELECT * FROM processes WHERE pid=42")
        self.assertEqual((1, r"C:\Apps\codex.exe", timestamp(self.at(20))), (proc["elevated"], proc["exe_path"], proc["exit_utc"]))
        self.assertEqual([("file_create", 1, None), ("file_read", 1, 5)], [tuple(row.values()) for row in self.reader.query(
            "SELECT kind, sensitive, read_bytes FROM file_events ORDER BY record_id")])
        guard = self.reader.query("SELECT * FROM netguard_events ORDER BY record_id")
        self.assertEqual(["netguard_" + name for name in change_types], [row["kind"] for row in guard])
        self.assertEqual((1, "1", "2", 1), (guard[0]["system_created"], guard[0]["before_json"],
                                            guard[0]["after_json"], guard[-1]["attribution_unknown"]))
        health, = self.reader.query("SELECT * FROM health_records WHERE record_id IS NOT NULL")
        self.assertEqual(("kernel-fixture", None, 0, 2, "interrupted"), (health["etw_session"], health["etw_events_lost"],
                         health["etw_buffers_lost"], health["queue_dropped"], health["status"]))
        self.assertIn("file_read", {row["kind"] for row in self.reader.timeline(self.at(-1), self.at(40), source=self.source)})

        # The last two windows are exactly at the cutoff and survive with their late delta.
        with Storage(self.path, acl=Mock(spec=DatabaseACL)) as store:
            store.prune_older_than(now=self.clock + timedelta(days=30, seconds=30))
        self.assertEqual(15, self.reader.sent_by_tool()[0]["sent_bytes"])
        for table in ("file_events", "netguard_events"):
            self.assertEqual([], self.reader.query(f"SELECT * FROM {table}"))
        self.assertEqual([{"reason": "采集心跳超时"}], self.reader.query("SELECT reason FROM health_records"))
        self.assertEqual([{"pid": 42}], self.reader.query("SELECT pid FROM processes"))
        self.assertTrue(self.reader.query("SELECT * FROM ingest_offsets"))
        remaining, = self.reader.recent_alerts()
        self.assertEqual(("R1", timestamp(self.at(30))), (remaining["rule"], remaining["activity_utc"]))

    def test_disabled_and_restart_states_and_no_db_mode(self):
        marker = self.source / "run.json"
        marker.write_text(json.dumps(dict(mode="estats", start_utc=self.at(-10))), encoding="utf-8")
        self.once()
        marker.write_text(json.dumps(dict(mode="etw", start_utc=self.at(0), kernel_session_name="new")), encoding="utf-8")
        (self.source / "done").touch()
        self.once()
        self.assertEqual({"started", "disabled", "interrupted", "restarted", "stopped"},
                         {row["status"] for row in self.reader.query("SELECT status FROM health_records")})
        self.write("windows", self.window(3))
        result = subprocess.run(self.command("--once", "--no-db"), capture_output=True, timeout=10)
        self.assertEqual(0, result.returncode, result.stderr.decode("utf-8", "replace"))
        self.assertFalse((self.output / "monitor.db").exists())
        self.assertTrue(list(JsonlTail(self.output / "alerts.jsonl").read()))
