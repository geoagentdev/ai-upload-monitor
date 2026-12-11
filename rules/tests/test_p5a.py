import http.client
import json
import re
import sys
import unittest
from datetime import datetime, timezone
from html import unescape
from threading import Event
from types import SimpleNamespace
from urllib.parse import urlencode, urlsplit
from unittest.mock import DEFAULT, Mock, patch

from test_monitor import scratch
from test_mitm_proxy import UNIQUE, UNRELATED, upstream
from blocker import Blocker, GROUP, PREFIX, Protection, Rule
from daily_report import read_report, render_html, render_markdown
from mitm_addon import AuditAddon
from proxy_runner import parse_args, run_proxy
from storage import BlockJournal, Storage, StorageReader, allowed_records, timestamp
from web import background_web, main as web_main


PROGRAM = r"C:\Tools\test-sender.exe"
MAIN = r"C:\Tools\node.exe"
REMOTE = "192.0.2.44"
OTHER = "192.0.2.55"


class FakeBackend:
    def __init__(self):
        def user_rule(name, group):
            return Rule(name, group, PROGRAM, REMOTE, datetime.now(timezone.utc))

        self.user = {
            "User-rule": user_rule("User-rule", GROUP),
            PREFIX + "foreign": user_rule(PREFIX + "foreign", "User-rules"),
        }
        self.rules = dict(self.user)
        self.installs = 0
        self.fail = None

    def install(self, rule):
        self.installs += 1
        self.rules[rule.name] = rule
        if self.installs == self.fail:
            raise OSError("synthetic failure after creating a rule")

    def names(self):
        return [name for name, rule in self.rules.items() if name.startswith(PREFIX) and rule.group == GROUP]

    def remove(self, names):
        for name in set(names).intersection(self.names()):
            del self.rules[name]


def protection(**kwargs):
    return Protection(programs=[MAIN], canonical=str, **kwargs)


class FirewallTests(unittest.TestCase):
    def test_web_protected_hosts_include_only_public_defaults_and_explicit_hosts(self):
        with patch("web.os", SimpleNamespace(name="nt")), patch.multiple(
            "web", controller_lock=DEFAULT, Protection=DEFAULT, PowerShellBackend=DEFAULT,
            BlockJournal=DEFAULT, Blocker=DEFAULT, WebServer=DEFAULT,
        ) as web:
            web["PowerShellBackend"].return_value.names.return_value = []
            web["WebServer"].return_value.__enter__.return_value.url = "http://127.0.0.1:80/"
            with patch("builtins.print"):
                self.assertEqual(0, web_main([
                    "--enable-firewall", "--protect-pid", "123",
                    "--protect-host", "relay.example.invalid",
                ]))
            self.assertEqual(
                ["api.anthropic.com", "platform.claude.com", "relay.example.invalid"],
                web["Protection"].call_args.kwargs["hosts"],
            )

    def test_batch_rollback_and_group_revoke_preserve_user_rules(self):
        backend = FakeBackend()
        backend.fail = 2
        log = Mock()
        with Blocker(backend, protection(), log=log) as blocker:
            with self.assertRaisesRegex(OSError, "synthetic failure"):
                blocker.install([(PROGRAM, REMOTE, ()), (PROGRAM, OTHER, ())])
            self.assertEqual(backend.user, backend.rules)
            self.assertFalse(log.call_args.kwargs["effective"])
            rules = blocker.install([(PROGRAM, REMOTE, ()), (PROGRAM, OTHER, ())])
            for rule in rules:
                self.assertTrue(rule.name.startswith(PREFIX))
                self.assertEqual(GROUP, rule.group)
                self.assertEqual(PROGRAM, rule.program)
            self.assertEqual(2, blocker.rollback_all())
            self.assertEqual([], backend.names())
        self.assertEqual(backend.user, backend.rules)

    def test_protected_program_pid_observed_domain_and_shared_address(self):
        backend = FakeBackend()
        guard = protection(pids=[123], lookup_pid=lambda _: r"C:\Tools\ide.exe",
                           hosts=["api.example.invalid"], resolve=lambda _: {REMOTE})
        with Blocker(backend, guard) as blocker:
            for path, ip, domains in [
                (MAIN.upper(), OTHER, ()), (r"c:\tools\ide.exe", OTHER, ()),
                (PROGRAM, OTHER, ("API.EXAMPLE.INVALID.",)), (PROGRAM, REMOTE, ()),
            ]:
                with self.subTest(path=path, ip=ip, domains=domains), self.assertRaisesRegex(ValueError, "受保护"):
                    blocker.install([(PROGRAM, OTHER, ()), (path, ip, domains)])
        self.assertEqual(0, backend.installs)

    def test_unresolved_protected_domain_fails_closed(self):
        backend = FakeBackend()
        guard = protection(hosts=["api.example.invalid"], resolve=Mock(side_effect=OSError("offline")))
        with Blocker(backend, guard) as blocker, self.assertRaisesRegex(ValueError, "无法核实"):
            blocker.install([(PROGRAM, REMOTE, ())])
        self.assertEqual(0, backend.installs)

    def test_expiry_background_worker_and_context_exception(self):
        backend = FakeBackend()
        now = Mock(return_value=10)
        expired = Event()

        def log(action, *_, **__):
            if action == "expire_rules":
                expired.set()

        with self.assertRaisesRegex(RuntimeError, "synthetic exception"):
            with Blocker(backend, protection(), log=log, clock=now, poll=0.01) as blocker:
                blocker.install([(PROGRAM, REMOTE, ())], ttl=1)
                now.return_value = 11
                self.assertTrue(expired.wait(2))
                self.assertEqual([], backend.names())
                blocker.install([(PROGRAM, OTHER, ())])
                raise RuntimeError("synthetic exception")
        self.assertEqual(backend.user, backend.rules)

    def test_audit_counts_only_matching_owned_connection_once(self):
        backend = FakeBackend()
        backend.blocked_connections = Mock(return_value=[])
        with scratch() as folder:
            journal = BlockJournal(folder / "monitor.db", acl=Mock())
            with Blocker(backend, protection(), log=journal.record) as blocker:
                rule, = blocker.install([(PROGRAM, REMOTE, ())])
                entry = dict(record="5157", utc=timestamp(datetime.now(timezone.utc)), name=rule.name, remote=REMOTE)
                backend.blocked_connections.return_value = [
                    dict(entry, record="5156", name=PREFIX + "foreign"),
                    dict(entry, record="5158", remote=OTHER), entry,
                ]
                blocker.rollback_all()
                blocker.collect_audit()
                blocker.collect_audit()
            rows = [row for row in StorageReader(journal.path).block_logs() if row["action"] == "firewall_block"]
            self.assertEqual(1, len(rows))
            self.assertEqual((rule.name, REMOTE, entry["utc"]), (rows[0]["rule_name"], rows[0]["target"], rows[0]["utc"]))


def http_flow(payload):
    request = SimpleNamespace(host="127.0.0.1", port=8080, method="POST", raw_content=payload.encode(),
                              headers={"content-type": "text/plain"}, stream=False)
    return SimpleNamespace(id="synthetic-flow", request=request, response=None)


class ProxyTests(unittest.TestCase):
    def test_explicit_file_and_credential_rules_and_outbound_websocket(self):
        with scratch() as folder:
            fixture = folder / "synthetic.py"
            fixture.write_text(UNIQUE, encoding="utf-8")
            evidence = folder / "events.jsonl"
            db = folder / "monitor.db"
            journal = BlockJournal(db, acl=Mock())
            denial = SimpleNamespace(status_code=403)
            options = dict(proxy_instance="test", tool="test", proc="test", http_denial=lambda: denial)
            observer = AuditAddon([folder], evidence, **options)
            flow = http_flow(UNIQUE)
            observer.request(flow)
            self.assertIsNone(flow.response)
            self.assertEqual([], StorageReader(db).block_logs())

            addon = AuditAddon([folder], evidence, **options,
                               block_rules=[f"file={fixture}", "credential=private_key_header"],
                               block_log=journal.record)
            for content, status in [(UNRELATED, None), (UNIQUE, 403), ("-----BEGIN PRIVATE KEY-----", 403),
                                    ("token=Q7vG2mP9zR5xK4sD1nL8", None)]:
                flow = http_flow(content)
                addon.request(flow)
                self.assertEqual(status, getattr(flow.response, "status_code", None))
            message = SimpleNamespace(content=UNIQUE.encode(), from_client=False, is_text=True, drop=Mock())
            flow.websocket = SimpleNamespace(messages=[message])
            addon.websocket_message(flow)
            message.drop.assert_not_called()
            message.from_client = True
            addon.websocket_message(flow)
            message.drop.assert_called_once()
            saved = StorageReader(db).block_logs()
            self.assertEqual(["proxy_block"] * 3, [entry["action"] for entry in saved])
            self.assertTrue(all(entry["effective"] for entry in saved))
            jsonl = journal.log_path.read_text(encoding="utf-8")
            self.assertNotIn("calculate_invoice", jsonl)
            self.assertNotIn("BEGIN PRIVATE KEY", jsonl)


class DispositionTests(unittest.TestCase):
    def test_loopback_post_and_sqlite_daily_report(self):
        backend = FakeBackend()
        with scratch() as folder:
            db = folder / "monitor.db"
            acl = Mock()
            now = datetime.now(timezone.utc)
            with Storage(db, acl=acl) as store:
                with store.transaction():
                    store.record_process(dict(type="process_start", proc="test:42:1", pid=42, tool="test",
                                              tracked=True, image_path=PROGRAM), timestamp(now))
                    store.upsert_alert(dict(alert_id="test-alert", rule="R1", tool="test", proc="test:42:1",
                                            remote=f"{REMOTE}:443", condition_utc=timestamp(now), written_utc=timestamp(now)))
                journal = BlockJournal(db, acl=acl)
                with (Blocker(backend, protection(), log=journal.record) as blocker,
                      background_web(db, 0, blocker=blocker) as url):
                    split = urlsplit(url)
                    origin = url.rstrip("/")

                    def request(method, path, expected, *, headers=None, form=None):
                        connection = http.client.HTTPConnection(split.hostname, split.port, timeout=5)
                        try:
                            connection.request(method, path, urlencode(form) if form is not None else None, headers or {})
                            response = connection.getresponse()
                            self.assertEqual(expected, response.status)
                            return response.read().decode("utf-8")
                        finally:
                            connection.close()

                    html = request("GET", "/", 200)
                    token, = set(re.findall(r'name="csrf" value="([^"]+)"', html))
                    for label in ("拦这个目标", "放行并加入名单", "一键撤销全部阻断规则"):
                        self.assertIn(label, html)
                    headers = {"Origin": origin, "Content-Type": "application/x-www-form-urlencoded"}
                    form = {"action": "block_target", "alert_id": "test-alert", "csrf": token}
                    path = "/api/disposition"
                    request("POST", path, 403, headers=dict(headers, Origin="https://example.invalid"), form=form)
                    request("POST", path, 403, headers=dict(headers, Host="example.invalid"), form=form)
                    request("POST", path, 403, headers=headers, form=dict(form, csrf="wrong"))
                    request("POST", path, 400, headers=headers, form=dict(form, target="0.0.0.0"))
                    self.assertEqual(0, backend.installs)
                    request("POST", path, 200, headers=headers, form=form)
                    self.assertEqual(1, len(backend.names()))
                    request("POST", path, 200, headers=headers, form=dict(form, action="allow_target"))
                    self.assertEqual(backend.user, backend.rules)
                    request("POST", path, 200, headers=headers, form=form)
                    request("POST", path, 200, headers=headers,
                            form=dict(form, action="rollback_all", alert_id=""))
                    self.assertEqual(backend.user, backend.rules)
                    payload = json.loads(request("GET", "/api/block-logs", 200))
                    self.assertEqual(["rollback_all", "block_target", "allow_target", "block_target"],
                                     [row["action"] for row in payload["block_logs"]])
                    self.assertEqual("test-alert", payload["block_logs"][1]["source_id"])
                    self.assertIn("拦截与处置日志", request("GET", "/", 200))
                with store.transaction():
                    records = allowed_records(store.connection, timestamp(datetime.now(timezone.utc)))
                    self.assertEqual((["test"], f"{REMOTE}/32"), (records[0]["tools"], records[0]["cidr"]))
                report = read_report(StorageReader(db), now.date().isoformat())
                self.assertTrue(report["reconciled"])
                for rendered in (render_markdown(report), render_html(report)):
                    self.assertIn("拦截与处置日志", rendered)
                    self.assertIn("allow_target", unescape(rendered))
                self.assertEqual(4, len(journal.log_path.read_text(encoding="utf-8").splitlines()))


PROXY_CLIENT = """
import http.client
import os
import sys
from urllib.parse import urlsplit

port, fixture, normal = sys.argv[1:]
proxy = urlsplit(os.environ["HTTP_PROXY"])
for body, expected in ((open(fixture, "rb").read(), 403), (normal.encode(), 200)):
    connection = http.client.HTTPConnection(proxy.hostname, proxy.port, timeout=5)
    connection.request("POST", f"http://127.0.0.1:{port}/", body, {"Content-Type": "text/plain"})
    response = connection.getresponse()
    status, payload = response.status, response.read()
    connection.close()
    if status != expected or (status == 403 and b"blocked_by_ai_upload_monitor" not in payload):
        raise RuntimeError(f"unexpected proxy status {status}, expected {expected}")
"""


def real_proxy_check(output, db):
    """Used by the separate administrator acceptance script."""
    workspace = output / "synthetic-workspace"
    workspace.mkdir()
    fixture = workspace / "synthetic.py"
    fixture.write_bytes(UNIQUE.encode())
    (output / "ca").mkdir()
    received = []
    with upstream(received) as port:
        args = parse_args(["--workspace", str(workspace), "--events", str(output / "proxy.jsonl"),
                           "--stats", str(output / "proxy-stats.json"), "--confdir", str(output / "ca"),
                           "--block-db", str(db), "--block-rules", f"file={fixture}",
                           "--", sys.executable, "-B", "-c", PROXY_CLIENT, str(port), str(fixture), UNRELATED])
        if run_proxy(args) or received != [UNRELATED.encode()]:
            raise RuntimeError("proxy rejected or forwarded the wrong request")
    matches = [row for row in StorageReader(db).block_logs() if row["action"] == "proxy_block" and row["effective"]]
    if len(matches) != 1:
        raise RuntimeError("proxy block missing from SQLite")
