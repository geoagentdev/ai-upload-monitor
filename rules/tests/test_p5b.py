"""P5b tests use a local JSON protocol fake and never open the real WFP engine."""

import json
import sqlite3
import subprocess
import sys
import unittest
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from blocker import Blocker, Protection, WfpBackend
from storage import BlockJournal, StorageReader
from test_monitor import scratch


PROGRAM = r"C:\Controlled\Sender.exe"
PROTECTED = r"C:\Protected\Session.exe"
IP = "192.0.2.8"
REQUEST = (PROGRAM, IP, ())

FAKE = r"""
import ipaddress
import json
import sys
from datetime import datetime, timezone
from uuid import uuid4

active = {}
next_id = 2**63
for line in sys.stdin:
    req = json.loads(line)
    reply = {"ok": True, "filters": []}
    op = req["op"]
    if op == "install":
        pending = {}
        for rule in req["rules"]:
            if rule["program"].endswith("failed.exe"):
                reply = {"ok": False, "error": "fixture transaction aborted"}
                break
            if rule["program"].endswith("broken.exe"):
                print("broken protocol")
                sys.exit(1)
            network = ipaddress.ip_address(rule["remote"])
            variants = [network]
            if network.version == 4:
                variants.append(ipaddress.ip_address("::ffff:" + str(network)))
            for port in sorted(set(rule["remote_ports"])) or [None]:
                for peer in variants:
                    key = str(uuid4())
                    next_id += 1
                    pending[key] = dict(name=rule["name"], filter_key=key, filter_id=str(next_id),
                                        remote=str(peer), application=rule["program"],
                                        port=port, protocol=rule["protocol"],
                                        valid_from_utc=datetime.now(timezone.utc).isoformat())
        else:
            active.update(pending)
            reply["filters"] = list(pending.values())
    elif op == "list":
        reply["filters"] = list(active.values())
    elif op == "remove":
        if any(active[key]["application"].endswith("retain.exe") for key in req["filter_keys"] if key in active):
            reply = {"ok": False, "error": "fixture removal failed"}
        else:
            reply["filters"] = [active.pop(key) for key in req["filter_keys"] if key in active]
    elif op == "quit":
        print(json.dumps(reply))
        break
    else:
        raise AssertionError(op)
    print(json.dumps(reply))
"""


class P5bTests(unittest.TestCase):
    def setUp(self):
        self.run_audit = Mock(return_value=subprocess.CompletedProcess([], 0, '{"ok":true,"matches":[]}'))
        self.launch = Mock(side_effect=lambda args, **opts: subprocess.Popen(
            [sys.executable, "-u", "-B", "-c", FAKE, *args[1:]], **opts))
        self.backend = WfpBackend("WfpBlocker.exe", popen=self.launch, run=self.run_audit)
        self.addCleanup(self.backend.close)
        self.guard = Protection(programs=[PROTECTED], addresses=["192.0.2.9"], canonical=lambda value: value)

    def test_protocol_install_ports_and_rollback_all(self):
        with Blocker(self.backend, self.guard) as controller:
            rule, = controller.install([REQUEST], remote_ports=[443, 8443, 443], protocol=6)
            self.assertEqual([rule.name], self.backend.names())
            filters = controller.wfp_filters[rule.name]
            self.assertEqual(4, len({row["filter_key"] for row in filters}))
            self.assertTrue(all(int(row["filter_id"]) > 2 ** 63 for row in filters))
            self.assertEqual({443, 8443}, {row["port"] for row in filters})
            self.assertTrue(all(row["protocol"] == 6 for row in filters))
            self.assertEqual(1, controller.rollback_all())
            self.assertEqual([], self.backend.names())
        self.assertIsNone(self.backend.process)
        self.assertEqual("serve", self.launch.call_args.args[0][1])

    def test_protection_rejects_whole_batch_before_launch(self):
        with Blocker(self.backend, self.guard, log=Mock()) as controller:
            for other in ((PROTECTED.lower(), IP, ()), (PROGRAM, "192.0.2.9", ())):
                with self.subTest(other=other), self.assertRaisesRegex(ValueError, "受保护"):
                    controller.install([REQUEST, other])
            self.launch.assert_not_called()

    def test_failed_batch_leaves_existing_rule_and_rolls_back_new_rules(self):
        with Blocker(self.backend, self.guard, log=Mock()) as controller:
            original, = controller.install([REQUEST])
            with self.assertRaisesRegex(OSError, "fixture transaction aborted"):
                controller.install([REQUEST, (r"C:\Controlled\failed.exe", IP, ())])
            self.assertEqual([original.name], self.backend.names())
            self.assertEqual([original.name], list(controller.active))
            self.assertFalse(controller.log.call_args.kwargs["effective"])

    def test_ttl_removes_every_filter_for_logical_rule(self):
        clock = Mock(return_value=10)
        with Blocker(self.backend, self.guard, clock=clock, poll=60, log=Mock()) as controller:
            first, = controller.install([REQUEST], ttl=2)
            second, = controller.install([REQUEST], ttl=3)
            clock.return_value = 12
            self.assertEqual(1, controller.expire_due())
            self.assertEqual([second.name], self.backend.names())
            self.assertNotIn(first.name, controller.active)
            filters = controller.log.call_args.kwargs["wfp_filters"]
            self.assertEqual(2, len(filters))
            self.assertTrue(all(row["valid_to_utc"] for row in filters))

    def test_abnormal_exit_clears_local_state_and_never_replays(self):
        log = Mock()
        with Blocker(self.backend, self.guard, log=log) as controller:
            controller.install([REQUEST])
            process = self.backend.process
            process.kill()
            process.wait(timeout=5)
            self.assertEqual(0, controller.expire_due())
            self.assertEqual({}, controller.active)
            self.assertEqual([], self.backend.names())
            self.assertEqual("wfp_session_ended", log.call_args.args[0])
            self.assertEqual(1, self.launch.call_count)
            controller.install([REQUEST])
            self.assertEqual(2, self.launch.call_count)

    def test_failed_ttl_removal_ends_session(self):
        clock = Mock(return_value=10)
        log = Mock()
        with Blocker(self.backend, self.guard, clock=clock, poll=60, log=log) as controller:
            controller.install([(r"C:\Controlled\retain.exe", IP, ())], ttl=1)
            process = self.backend.process
            clock.return_value = 11
            self.assertEqual(1, controller.expire_due())
            self.assertIsNotNone(process.poll())
            self.assertFalse(controller.active)
            self.assertEqual("wfp_session_ended", log.call_args.args[0])

    def test_bad_pipe_reply_ends_session(self):
        with Blocker(self.backend, self.guard, log=Mock()) as controller:
            controller.install([REQUEST])
            with self.assertRaisesRegex(OSError, "通信失败"):
                controller.install([(r"C:\Controlled\broken.exe", IP, ())])
            self.assertIsNone(self.backend.process)
            self.assertEqual(0, controller.expire_due())
            self.assertFalse(controller.active)

    def test_legacy_db_migration_and_reconciled_audit_after_removal(self):
        with scratch() as temp:
            path = temp / "monitor.db"
            with closing(sqlite3.connect(path)) as db, db:
                db.executescript("""
                    CREATE TABLE block_logs (event_id TEXT PRIMARY KEY, utc TEXT NOT NULL, action TEXT NOT NULL,
                        target TEXT NOT NULL, reason TEXT NOT NULL, rule_name TEXT NOT NULL, effective INTEGER NOT NULL,
                        expires_at TEXT, program TEXT, source_id TEXT);
                    INSERT INTO block_logs VALUES ('p5a','2026-01-01','block_target','a','old','old',1,NULL,NULL,NULL);
                """)
            journal = BlockJournal(path, acl=Mock())
            with Blocker(self.backend, self.guard, log=journal.record) as controller:
                rule, = controller.install([REQUEST], remote_ports=[443], protocol=6)
                row = controller.wfp_filters[rule.name][0]
                event = dict(record="712", utc=datetime.now(timezone.utc).isoformat(), filter_id=row["filter_id"],
                             filter_origin="{origin}", application=row["application"], dest_address=IP,
                             dest_port=443, protocol=6, direction="%%14593")
                self.run_audit.return_value = subprocess.CompletedProcess([], 0, json.dumps(dict(ok=True, matches=[
                    dict(name=rule.name, filter_key=row["filter_key"], event=event),
                    dict(name=rule.name, filter_key=row["filter_key"], event=dict(event, filter_id="5"))
                ])))
                controller.rollback_all()
                controller.collect_audit()
                controller.collect_audit()
                payload = json.loads(self.run_audit.call_args.kwargs["input"])
                self.assertTrue(payload["filters"][0]["valid_to_utc"])
                self.assertLess(datetime.fromisoformat(payload["since"]), datetime.fromisoformat(event["utc"]))
            rows = StorageReader(path).block_logs()
            matches = [row for row in rows if row["action"] == "firewall_block"]
            self.assertEqual(1, len(matches))
            self.assertEqual(event, json.loads(matches[0]["wfp_audit_json"]))
            self.assertEqual(event["filter_id"], json.loads(matches[0]["wfp_filters_json"])[0]["filter_id"])
            installed = next(row for row in rows if row["action"] == "block_target" and row["rule_name"] == rule.name)
            self.assertEqual(2, len(json.loads(installed["wfp_filters_json"])))
            self.assertIsNone(next(row for row in rows if row["event_id"] == "p5a")["wfp_filters_json"])


if __name__ == "__main__":
    unittest.main()
