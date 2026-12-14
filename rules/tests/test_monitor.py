import io
import json
import shutil
import subprocess
import sys
import time
import unittest
import uuid
from contextlib import ExitStack, contextmanager
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from detector import Alerts, Detector
from monitor import JsonlTail, ROOT, follow, load_alert_summary, load_json
from sensitive import SensitivePaths
from targets import PROXY_UNKNOWN, DnsCandidates, Targets, parse_ip, utc
from verify_p1b import KIB, MIB, STEPS, TOOL, verify


T0 = utc("2026-12-03T00:00:00Z")
IP = "192.0.2.10"
REMOTE = IP + ":443"


@contextmanager
def scratch():
    # Use inherited workspace permissions. On Windows tempfile's mode 0700
    # can deny the restricted token access to its own test files.
    path = ROOT / "out" / ("rules-test-" + uuid.uuid4().hex)
    path.mkdir(parents=True)
    try:
        yield path
    finally:
        shutil.rmtree(path)


def window(sent, offset=0, **fields):
    start = T0 + timedelta(seconds=offset)
    return {"window_start": start.isoformat(), "window_end": (start + timedelta(seconds=10)).isoformat(),
            "proc": "boot:42:1", "pid": 42, "tool": "Codex CLI", "exe": "codex.exe", "tracked": True,
            "remote": REMOTE, "proto": "tcp", "sent_bytes": sent, **fields}


def dns_event(name, seconds, proc, answers=IP, **fields):
    return {"type": "dns", "provider": "Microsoft-Windows-DNS-Client", "event_id": 3008,
            "utc": (T0 + timedelta(seconds=seconds)).isoformat(), "proc": proc,
            "payload": {"QueryName": name, "QueryResults": answers, "QueryStatus": "0"}, **fields}


def target(category, tools=None, expires=None, **host):
    return {"category": category, "tools": tools or ["*"], "expires_at": expires,
            "source": "test", "first_seen": None, "last_seen": None, "confirmed_at": None, **host}


def proxy_row(port, clock=T0, **fields):
    return dict(id=f"conn-{port}", start_utc=(clock + timedelta(seconds=1)).isoformat(),
                utc=(clock + timedelta(seconds=2)).isoformat(), closed=False, type="HTTPS",
                exe=r"C:\Apps\CODEX.EXE", network="tcp", tool="Codex CLI", source_port=port,
                inbound_port=7890, host="allowed.example.com", sniff_host="sniff.example.com",
                destination_ip="192.0.2.20") | fields


def proxy_snapshot(seconds, *connections, clock=T0):
    return dict(utc=(clock + timedelta(seconds=seconds)).isoformat(),
                active_ids=[row["id"] for row in connections])


def write_rows(path, rows, mode="w"):
    with path.open(mode, encoding="utf-8") as stream:
        for row in rows:
            stream.write(json.dumps(row) + "\n")


def alert_set(directory):
    entries = load_json(directory / "alerts-summary.json")["alerts"]
    by_id = {a["alert_id"]: a for a in entries}
    records = JsonlTail(directory / "alerts.jsonl").read()
    return {(r["rule"], r["tool"], r["remote"], r["proc"], r["condition_utc"],
             r["target_category"], r["bytes"], r.get("cumulative_bytes"),
             by_id[r["alert_id"]]["count"], by_id[r["alert_id"]]["window_bytes_total"])
            for r in records}


class TargetsTests(unittest.TestCase):
    def test_exact_suffix_scope_and_candidate_set(self):
        targets = Targets([target("vendor", ["Codex CLI"], host="Api.OpenAI.COM"),
                           target("telemetry", host=".sentry.io")])
        self.assertEqual("vendor", targets.match("Codex CLI", ["other.test", "API.OPENAI.COM."], None, T0).category)
        self.assertEqual("observed_unclassified", targets.match("Other", ["api.openai.com"], None, T0).category)
        for name in ("sentry.io", "err.sentry.io"):
            self.assertEqual("telemetry", targets.match("Other", [name], None, T0).category)
        self.assertEqual("observed_unclassified", targets.match("Other", ["badsentry.io"], None, T0).category)

    def test_cidr_and_expiration(self):
        targets = Targets([target("approved_relay", cidr="192.0.2.0/24", expires=T0.isoformat())])
        ip = parse_ip(IP)
        hit = targets.match("Codex CLI", [], ip, T0 - timedelta(seconds=1))
        self.assertEqual(("approved_relay", "候选命中"), (hit.category, hit.method))
        expired = targets.match("Codex CLI", [], ip, T0)
        self.assertTrue(expired.pending)
        self.assertEqual("observed_unclassified", expired.category)


class DnsTests(unittest.TestCase):
    def test_same_instance_first_then_latest_global(self):
        dns = DnsCandidates(timedelta(seconds=60))
        dns.observe(dns_event("own-a.test", 2, "boot:5:1", "type: 5 cname.test; type: 1 192.0.2.10;2001:db8::1"))
        dns.observe(dns_event("cached.test", 3, "boot:5:2"))
        dns.observe(dns_event("OWN-B.TEST.", 1, "boot:5:1"))
        dns.observe(dns_event("alternate.test", 3, "boot:6:1"))
        dns.observe(dns_event("future.test", 30, "boot:5:2"))
        end = T0 + timedelta(seconds=10)
        self.assertEqual(["own-a.test", "own-b.test"], dns.lookup(parse_ip(IP), "boot:5:1", end))
        self.assertEqual(["cached.test"], dns.lookup(parse_ip(IP), "boot:5:2", end))
        self.assertEqual(["alternate.test", "cached.test"], dns.lookup(parse_ip(IP), "boot:9:1", end))
        self.assertEqual(["own-a.test"], dns.lookup(parse_ip("2001:db8::1"), None, end))

    def test_ttl_non_completion_and_unknown(self):
        dns = DnsCandidates(timedelta(seconds=10))
        dns.observe(dns_event("old.test", 0, "p"))
        dns.observe(dns_event("query-start.test", 3, "p", event_id=3006))
        dns.observe(dns_event("txt.test", 4, "p", "type: 16 192.0.2.10"))
        end = T0 + timedelta(seconds=11)
        self.assertEqual([], dns.lookup(parse_ip(IP), "p", end))
        self.assertEqual([], dns.lookup(parse_ip("192.0.2.11"), "p", T0))
        dns.prune(end)
        self.assertEqual({}, dns.by_ip)


class DetectorTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.summary = stack.enter_context(scratch()) / "alerts-summary.json"
        self.stream = io.StringIO()
        self.alerts = Alerts(self.stream, self.summary)

    def detector(self, targets=(), r3=100, minutes=1, *, sensitive=None, **settings):
        cfg = dict(r2_window_bytes=10, r3_bytes=r3, r3_minutes=minutes, dns_retention_minutes=30)
        cfg.update(settings)
        return Detector(Targets(targets), cfg, ["mihomo.exe"], self.alerts, sensitive)

    def rows(self):
        return [json.loads(line) for line in self.stream.getvalue().splitlines()]

    def send(self, detector, *rows):
        detector.window(utc(rows[0]["window_end"]), rows)
        detector.settle_targets()

    def send_unmatched_proxy(self, detector, amount, offset=0):
        sent = window(amount, offset, remote="127.0.0.1:7890", local_port=51500)
        received = window(0, offset, exe="mihomo.exe", proc="proxy", pid=99,
                          remote="127.0.0.1:51500", local_port=7890, recv_bytes=amount)
        self.send(detector, received, sent)
        self.assertEqual(PROXY_UNKNOWN, detector.details(sent, utc(sent["window_end"]))["target_source"])

    def test_r1_proxy_unknown_threshold_includes_boundary(self):
        detector = self.detector(r2_window_bytes=MIB, r3=20 * MIB,
                                 r1_proxy_unknown_min_bytes=524288)
        self.send_unmatched_proxy(detector, 126382)
        self.send_unmatched_proxy(detector, 524288, 10)
        self.assertEqual([], self.rows())

        self.send_unmatched_proxy(detector, 600000, 20)
        alert, = self.rows()
        self.assertEqual(("R1", PROXY_UNKNOWN, 600000),
                         (alert["rule"], alert["target_source"], alert["bytes"]))

    def test_proxy_unknown_threshold_does_not_filter_direct_unknown_r1(self):
        detector = self.detector(r2_window_bytes=MIB, r3=20 * MIB,
                                 r1_proxy_unknown_min_bytes=524288)
        self.send(detector, window(100))
        alert, = self.rows()
        self.assertEqual(("R1", None, REMOTE, 100),
                         (alert["rule"], alert["target_source"], alert["target"], alert["bytes"]))

    def test_proxy_unknown_threshold_keeps_r2_and_r3_and_late_summary(self):
        detector = self.detector(r2_window_bytes=100000, r3=100000,
                                 r1_proxy_unknown_min_bytes=524288)
        self.send_unmatched_proxy(detector, 126382)
        self.assertCountEqual(["R2", "R3"], [alert["rule"] for alert in self.rows()])

        self.send(detector, window(3, remote="127.0.0.1:7890", local_port=51500, late=True))
        r2, = (entry for entry in load_json(self.summary)["alerts"] if entry["rule"] == "R2")
        self.assertEqual(126385, r2["window_bytes_total"])
        self.assertIn("判定后补记 3 字节", r2["late_bytes_note"])

    def test_proxy_unknown_threshold_keeps_sensitive_file_r5(self):
        detector = self.detector(r2_window_bytes=MIB, r3=20 * MIB,
                                 r1_proxy_unknown_min_bytes=524288,
                                 sensitive=SensitivePaths(load_json(ROOT / "config" / "sensitive.json")))
        file_path = r"C:\work\.env"
        send_time = T0 + timedelta(seconds=2)
        identity = dict(proc="boot:42:1", pid=42, exe="codex.exe", tool="Codex CLI", tracked=True)
        detector.observe_events([
            dict(identity, type="file_read", utc=(T0 + timedelta(seconds=1)).isoformat(), path=file_path),
            dict(identity, type="net", utc=send_time.isoformat(), direction="send", proto="tcp",
                 local="127.0.0.1:51500", remote="127.0.0.1:7890", bytes=126382),
        ])
        self.send_unmatched_proxy(detector, 126382)
        detector.sensitive.settle(T0 + timedelta(seconds=10), final=True)

        alert, = self.rows()
        self.assertEqual(("R5", PROXY_UNKNOWN, 126382, file_path),
                         (alert["rule"], alert["target_source"], alert["bytes"], alert["file_path"]))

    def test_r1_r2_strict_threshold_and_late_delta_across_protocols(self):
        detector = self.detector()
        self.send(detector, window(0))
        self.assertEqual([], self.rows())
        self.send(detector, window(4), window(6, proto="udp"))
        self.assertEqual([("R1", "警告", 10)], [(r["rule"], r["priority"], r["bytes"]) for r in self.rows()])
        larger = window(11, 10, remote="192.0.2.11:443")
        self.send(detector, larger)
        r1, other_r1, r2 = self.rows()
        self.assertTrue(r1["domain_unknown"])
        self.assertEqual(("R2", "高", "观测到发送", 11), (r2["rule"], r2["priority"], r2["evidence"], r2["bytes"]))
        self.assertEqual(utc(r2["window_end"]), utc(r2["condition_utc"]))
        self.assertAlmostEqual((utc(r2["written_utc"]) - utc(r2["condition_utc"])).total_seconds() * 1000,
                               r2["latency_ms"], places=2)
        self.send(detector, dict(larger, sent_bytes=3, late=True))
        self.assertEqual([r1, other_r1, r2], self.rows())
        entries = load_json(self.summary)["alerts"]
        self.assertEqual([(1, 10), (1, 14), (1, 14)], [(a["count"], a["window_bytes_total"]) for a in entries])
        self.assertIn("判定后补记 3 字节", entries[1]["late_bytes_note"])

    def test_r3_all_targets_even_when_approved_and_exact_threshold(self):
        detector = self.detector([target("approved_relay", cidr="192.0.2.0/24")])
        self.send(detector, window(40))
        self.send(detector, window(60, 10, remote="192.0.2.11:443", proc="boot:43:1", pid=43))
        self.assertEqual([], self.rows())
        self.send(detector, window(1, 20))
        alert, = self.rows()
        self.assertEqual(("R3", 101, "approved_relay", "候选命中"),
                         (alert["rule"], alert["cumulative_bytes"], alert["target_category"], alert["target_match"]))
        self.send(detector, window(100, 80, tool="Other", proc="boot:44:1"))
        self.send(detector, window(5, 20, late=True))
        self.assertEqual(1, len(self.rows()))
        self.assertEqual(1, alert["bytes"])
        self.assertEqual(6, load_json(self.summary)["alerts"][0]["window_bytes_total"])

    def test_sliding_expiration_and_late_r3_crossing_in_a_later_window(self):
        detector = self.detector([target("approved_relay", cidr="192.0.2.0/24")])
        self.send(detector, window(80))
        self.send(detector, window(100, 60))  # first window end is exactly at the rolling cutoff
        self.assertEqual([], self.rows())
        self.send(detector, window(1, 50, late=True))
        alert, = self.rows()
        self.assertEqual("R3", alert["rule"])
        self.assertEqual(101, alert["cumulative_bytes"])
        self.assertEqual(utc(window(0, 60)["window_end"]), utc(alert["condition_utc"]))

    def test_health_gap_and_each_loss_source(self):
        detector = self.detector()
        detector.health(window(0))
        for index, issue in enumerate(("etw_events_lost", "queue_dropped", "collector_gap", "etw_buffers_lost")):
            health = window(0, index * 10)
            detector.health({"window_start": health["window_start"], "window_end": health["window_end"], issue: 1})
        alert, = self.rows()
        self.assertEqual(("提示", "采集不完整"), (alert["priority"], alert["evidence"]))
        self.assertEqual(4, load_json(self.summary)["alerts"][0]["count"])

    def test_health_same_window_sums_equal_and_late_deltas(self):
        detector = self.detector()
        row = {name: window(0)[name] for name in ("window_start", "window_end")}
        detector.health(dict(row, etw_events_lost=2, etw_buffers_lost=None, queue_dropped=3))
        detector.health(dict(row, etw_events_lost=2, etw_buffers_lost=5, queue_dropped=3,
                             collector_gap=True))
        detector.health(dict(row, etw_events_lost=7, etw_buffers_lost=5, queue_dropped=11,
                             collector_gap=False, late=True))
        alert, = self.rows()
        entry, = load_json(self.summary)["alerts"]
        self.assertEqual(alert["alert_id"], entry["alert_id"])
        self.assertEqual(1, entry["count"])
        fields = ("etw_events_lost", "etw_buffers_lost", "queue_dropped", "collector_gap")
        self.assertEqual((2, None, 3, False), tuple(alert["health"][name] for name in fields))
        self.assertEqual((11, 10, 17, True), tuple(entry["health"][name] for name in fields))

    def test_dns_after_event_cutoff_only_updates_matching_summary_entries(self):
        detector = self.detector([target("vendor", host="allowed.test")])
        detector.observe_events([dns_event("unlisted.test", 11, "other")])
        self.send(detector, window(11))
        original = self.rows()
        self.assertEqual(["R1", "R2"], [alert["rule"] for alert in original])
        self.assertTrue(all(alert["candidate_domains"] == ["unlisted.test"] for alert in original))
        detector.observe_events([dns_event("allowed.test", 13, "boot:42:1")])
        self.assertEqual(original, self.rows())
        expected = "有迟到的 DNS 记录（allowed.test，vendor），未改判"
        self.assertEqual([expected, expected], [a["late_dns_note"] for a in load_json(self.summary)["alerts"]])

    def test_backdated_dns_after_decision_only_updates_summary(self):
        detector = self.detector([target("vendor", host="allowed.test")])
        self.send(detector, window(8))
        alert, = self.rows()
        detector.observe_events([dns_event("allowed.test", 11, "boot:42:1")])
        self.assertEqual([alert], self.rows())
        entry, = load_json(self.summary)["alerts"]
        self.assertEqual("有迟到的 DNS 记录（allowed.test，vendor），未改判", entry["late_dns_note"])

    def test_proxy_and_noise_do_not_trigger_but_proxy_is_annotated(self):
        detector = self.detector()
        proxy = window(1000, proc="proxy", exe=r"C:\Apps\MIHOMO.EXE")
        noise = window(1000, proc="noise", exe="noise.exe", tracked=False)
        self.send(detector, proxy, noise)
        self.assertEqual([], self.rows())
        self.send(detector, window(3), proxy)
        alert, = self.rows()
        self.assertEqual("可能经本机代理转发", alert["proxy_hint"])
        self.assertEqual(3, alert["bytes"])

    def test_loopback_proxy_matches_exact_port_and_uses_the_target_list(self):
        detector = self.detector([target("vendor", host="allowed.example.com")])
        endpoint = "127.0.0.1:7890"
        detector.observe_events([dns_event("allowed.example.com", 2, "boot:42:1", "127.0.0.1")])
        detector.observe_proxy([proxy_row(51500), proxy_row(51501, host="other.example.com"),
                                proxy_row(51502, host="other.example.com")])
        self.send(detector, window(19, remote=endpoint, local_port=51500),
                  window(6, remote=endpoint, local_port=51501), window(6, remote=endpoint, local_port=51502))
        self.assertEqual([("R1", 12), ("R2", 12)], [(row["rule"], row["bytes"]) for row in self.rows()])
        self.assertTrue(all(row["target"] == "other.example.com" and row["target_source"] == "代理记录"
                            and row["candidate_domains"] == ["other.example.com"] for row in self.rows()))
        self.assertEqual("other.example.com", load_json(self.summary)["alerts"][0]["target"])

    def test_tun_target_uses_sniff_host_then_destination_ip(self):
        detector = self.detector([target("approved_relay", cidr="192.0.2.20/32")])
        detector.observe_proxy([
            proxy_row(51500, type="Tun", network="udp", inbound_port=None, host=""),
            proxy_row(51501, type="Tun", network="udp", inbound_port=None, host="", sniff_host=""),
        ])
        self.send(detector, window(3, remote="198.19.0.2:443", proto="udp", local_port=51500),
                  window(3, remote="198.19.0.3:443", proto="udp", local_port=51501))
        alert, = self.rows()
        self.assertEqual(("sniff.example.com", "代理记录", "R1"),
                         (alert["target"], alert["target_source"], alert["rule"]))

    def test_proxy_matches_same_executable_across_tool_attributions(self):
        detector = self.detector()
        detector.observe_proxy([proxy_row(11662)])
        row = window(3, remote="127.0.0.1:7890", local_port=11662, tool="VS Code（宿主）")
        match = detector.proxy_connections.lookup(row)
        self.assertEqual(("allowed.example.com", "代理记录"), (match.target, match.source))

    def test_unmatched_proxy_is_unknown_even_with_dns_and_plain_loopback_stays_local(self):
        detector = self.detector([target("vendor", host="allowed.example.com")])
        detector.observe_events([dns_event("allowed.example.com", 2, "boot:42:1", "198.18.0.2")])
        detector.observe_proxy([
            proxy_row(51500, T0 - timedelta(seconds=15), type="Tun", closed=True),
            proxy_row(51501, type="Tun", exe="other.exe"),
            proxy_row(51502, type="Tun", network="udp"),
        ])
        self.send(detector, window(3, remote="198.18.0.2:443", local_port=51500),
                  window(3, remote="198.18.0.2:443", local_port=51501),
                  window(3, remote="198.18.0.2:443", local_port=51502),
                  window(3, remote="127.0.0.1:7890", local_port=51503),
                  window(3, remote="127.0.0.1:6000", local_port=51503))
        alert, = self.rows()
        self.assertEqual(("代理目标未知", "代理目标未知", [], True),
                         (alert["target"], alert["target_source"], alert["candidate_domains"], alert["domain_unknown"]))
        self.assertEqual(4, load_json(self.summary)["alerts"][0]["count"])

    def test_short_tun_connection_reusing_port_does_not_match_the_old_host(self):
        detector = self.detector()
        observed = proxy_row(51500, type="Tun", network="udp", host="old.example.com")
        last_seen = (T0 + timedelta(seconds=9.8)).isoformat()
        # 旧连接 9.9 秒关闭，10.1 秒同端口的新 UDP 连接在 10.8 秒轮询前已关闭。
        detector.observe_proxy([
            dict(observed, utc=last_seen, last_seen_utc=last_seen),
            dict(observed, utc=(T0 + timedelta(seconds=10.8)).isoformat(),
                 last_seen_utc=last_seen, closed=True),
        ])
        fields = dict(remote="198.18.0.2:443", proto="udp", local_port=51500)
        self.assertEqual("old.example.com", detector.proxy_connections.lookup(window(3, **fields)).target)
        self.send(detector, window(3, 10, **fields))
        alert, = self.rows()
        self.assertEqual(("代理目标未知", [], "R1"),
                         (alert["target"], alert["candidate_domains"], alert["rule"]))

    def test_same_port_with_two_observed_connections_in_one_window_is_unknown(self):
        detector = self.detector()
        first = proxy_row(51500, host="old.example.com")
        detector.observe_proxy([
            first,
            dict(first, utc=(T0 + timedelta(seconds=4)).isoformat(), closed=True),
            proxy_row(51500, T0 + timedelta(seconds=4), id="reused", host="new.example.com",
                      tool="VS Code（宿主）"),
        ])
        self.send(detector, window(3, remote="127.0.0.1:7890", local_port=51500))
        alert, = self.rows()
        self.assertEqual("代理目标未知", alert["target"])

    def test_failed_poll_does_not_extend_old_connection_and_recovery_extends_present_one(self):
        detector = self.detector()
        old = proxy_row(51500, type="Tun", network="udp", host="old.example.com")
        ongoing = proxy_row(51501, host="ongoing.example.com")
        last_good = proxy_snapshot(9.8, old, ongoing)
        detector.observe_proxy([old, ongoing, last_good])

        # 后续轮询失败，旧连接消失。10–20 秒窗口的同端口流量没有可用的匹配证据。
        reused = window(3, 10, remote="198.18.0.2:443", proto="udp", local_port=51500)
        self.assertEqual("代理目标未知", detector.proxy_connections.lookup(reused).target)

        recovered = proxy_snapshot(20.8, ongoing)
        detector.observe_proxy([
            dict(old, utc=recovered["utc"], last_seen_utc=last_good["utc"], closed=True),
            recovered,
        ])
        self.send(detector, reused, window(3, 10, remote="127.0.0.1:7890", local_port=51501))
        self.assertEqual({("代理目标未知", "代理目标未知"), ("ongoing.example.com", "代理记录")},
                         {(row["target"], row["target_source"]) for row in self.rows()})
        later = window(3, 30, remote="127.0.0.1:7890", local_port=51501)
        self.assertEqual("代理目标未知", detector.proxy_connections.lookup(later).target)

    def test_repeat_updates_summary_and_late_proxy_updates_detail(self):
        detector = self.detector()
        self.send(detector, window(3))
        self.send(detector, window(4, 10))
        self.send(detector, window(2, late=True), window(4, exe="mihomo.exe", proc="proxy", late=True))
        alert, = self.rows()
        entry, = load_json(self.summary)["alerts"]
        self.assertEqual(alert["alert_id"], entry["alert_id"])
        self.assertEqual(2, entry["count"])
        self.assertEqual(utc(window(0, 10)["window_end"]), utc(entry["last_condition_utc"]))
        self.assertEqual("可能经本机代理转发", entry["proxy_hint"])
        self.assertFalse(self.summary.with_suffix(".tmp").exists())


class TailTests(unittest.TestCase):
    def test_summary_read_retries_transient_permission_error(self):
        path = Path("alerts-summary.json")
        blocked = PermissionError("共享冲突")
        with patch.object(Path, "read_text", side_effect=[blocked, '{"alerts": []}']) as read:
            with patch("monitor.time.sleep", return_value=None) as delay:
                self.assertEqual({"alerts": []}, load_alert_summary(path))
            self.assertEqual(2, read.call_count)
            delay.assert_called_once()

        with patch.object(Path, "read_text", side_effect=blocked) as read:
            with patch("monitor.time.sleep", return_value=None):
                with self.assertRaises(PermissionError):
                    load_alert_summary(path)
            self.assertEqual(4, read.call_count)

    def test_follow_rejudges_settled_loopback_only_within_retention(self):
        endpoint = "127.0.0.1:17890"
        sent = window(12, remote=endpoint, local_port=51500)
        received = window(0, exe="MIHOMO.EXE", proc="proxy", pid=99, remote="127.0.0.1:51500",
                          local_port=17890, recv_bytes=12, late=True)
        later = window(90, 10)
        config = dict(r2_window_bytes=10, r3_bytes=100, r3_minutes=1, dns_retention_minutes=30)

        for arrival in (25, 33):
            with self.subTest(arrival=arrival), scratch() as path:
                windows = path / "windows.jsonl"
                summary = path / "summary.json"
                write_rows(windows, [sent])
                stream = io.StringIO()
                targets = Targets([target("approved_relay", cidr=IP + "/32")])
                detector = Detector(targets, config, ["mihomo.exe"], Alerts(stream, summary))

                def alerts():
                    return [json.loads(line) for line in stream.getvalue().splitlines()]

                def advance(clock):
                    self.assertEqual([], alerts())
                    write_rows(windows, [later, dict(received, local_port=17891)], "a")
                    clock.now.return_value = T0 + timedelta(seconds=23)
                    yield
                    self.assertEqual([], alerts())
                    write_rows(windows, [received], "a")
                    clock.now.return_value = T0 + timedelta(seconds=arrival)
                    if arrival == 33:
                        (path / "done").touch()
                    yield
                    self.assertEqual(3, len(alerts()))
                    write_rows(windows, [received], "a")
                    (path / "done").touch()
                    yield

                with patch("monitor.datetime") as clock, patch("detector.datetime", clock):
                    clock.now.return_value = T0 + timedelta(seconds=12)
                    polls = advance(clock)
                    with patch("monitor.time.sleep", side_effect=lambda _: next(polls)):
                        follow(path, detector)

                entries = load_json(summary)["alerts"]
                if arrival == 33:
                    self.assertEqual([], alerts())
                    self.assertEqual([], entries)
                    continue
                self.assertCountEqual([
                    ("R1", sent["window_end"], 12, None, 15000.0),
                    ("R2", sent["window_end"], 12, None, 15000.0),
                    ("R3", later["window_end"], 90, 102, 5000.0),
                ], [(row["rule"], row["condition_utc"], row["bytes"], row.get("cumulative_bytes"), row["latency_ms"])
                    for row in alerts()])
                self.assertCountEqual([("R1", 1, 12), ("R2", 1, 12), ("R3", 1, 90)],
                                      [(entry["rule"], entry["count"], entry["window_bytes_total"])
                                       for entry in entries])
                self.assertEqual([102], detector.histories[sent["tool"]].prefix[-1:])

    def test_follow_custom_listener_from_windows_events_or_both(self):
        endpoint = "127.0.0.1:17890"
        sent = window(120, remote=endpoint, local_port=51500)
        received = window(0, exe="MIHOMO.EXE", proc="proxy", pid=99,
                          remote="127.0.0.1:51500", local_port=17890, recv_bytes=120)
        event = dict(type="net", direction="recv", proto="tcp", exe="MIHOMO.EXE",
                     utc=(T0 + timedelta(seconds=4)).isoformat(), local=endpoint, remote=received["remote"])
        config = dict(r2_window_bytes=10, r3_bytes=100, r3_minutes=1, dns_retention_minutes=30)

        for source in ("windows", "events", "both"):
            with self.subTest(source=source), scratch() as path:
                if source != "windows":
                    write_rows(path / "events.jsonl", [event])
                write_rows(path / "windows.jsonl", [sent])
                stream = io.StringIO()
                detector = Detector(Targets([]), config, ["mihomo.exe"], Alerts(stream, path / "summary.json"))

                def next_poll(_):
                    # 模拟先读到工具发送，下一轮才读到同窗的代理接收。
                    rows = [received] if source != "events" else []
                    rows.extend([window(120, 10, remote=endpoint, local_port=51500),
                                 dict(sent, proto="udp")])
                    write_rows(path / "windows.jsonl", rows, "a")
                    (path / "done").touch()

                with patch("monitor.datetime") as clock, patch("monitor.time.sleep", side_effect=next_poll):
                    clock.now.return_value = T0 + timedelta(seconds=11)
                    follow(path, detector)

                match = detector.proxy_connections.lookup(sent)
                self.assertEqual(("本机代理端点", "代理目标未知"), (match.route, match.target))
                alerts = [json.loads(line) for line in stream.getvalue().splitlines()]
                self.assertCountEqual(
                    [(rule, sent["window_end"], "代理目标未知", 120) for rule in ("R1", "R2", "R3")],
                    [(row["rule"], row["window_end"], row["target_source"], row["bytes"]) for row in alerts])

    def test_follow_rereads_events_and_reads_health_before_settling(self):
        with scratch() as path:
            (path / "done").touch()
            seen = []
            original_read = JsonlTail.read

            def record_read(tail, **options):
                seen.append(tail.path.name)
                yield from original_read(tail, **options)

            cfg = dict(r2_window_bytes=10, r3_bytes=100, r3_minutes=1, dns_retention_minutes=30)
            detector = Detector(Targets([]), cfg, [], Alerts(io.StringIO(), path / "summary.json"))
            with patch.object(JsonlTail, "read", record_read), patch.object(
                detector, "settle_targets", side_effect=lambda _: seen.append("settle")
            ):
                follow(path, detector)
            self.assertEqual(["events.jsonl", "proxy.jsonl", "windows.jsonl", "events.jsonl", "proxy.jsonl",
                              "health.jsonl", "settle"], seen)

    def test_split_utf8_line_with_crlf(self):
        with scratch() as directory:
            path = directory / "windows.jsonl"
            tail = JsonlTail(path)
            self.assertEqual([], list(tail.read()))
            data = '{"tool":"工具"}\r\n'.encode("utf-8")
            split = data.index(b"\xe5") + 1
            path.write_bytes(b'{"first":1}\n' + data[:split])
            self.assertEqual([{"first": 1}], list(tail.read()))
            self.assertEqual([], list(tail.read()))
            with self.assertRaisesRegex(ValueError, "半行"):
                list(tail.read(require_complete=True))
            with path.open("ab") as stream:
                stream.write(data[split:])
            self.assertEqual([{"tool": "工具"}], list(tail.read()))

    def command(self, directory, *args):
        return [sys.executable, str(ROOT / "rules" / "monitor.py"), "--collector-out", str(directory),
                "--targets", str(ROOT / "config" / "targets.json"), "--config", str(ROOT / "config" / "rules.json"),
                "--out", str(directory / "alerts"), *args]

    def test_once_without_done_and_real_dns_payload(self):
        with scratch() as path:
            data = [window(100), window(50, 10, remote="192.0.2.12:443")]
            (path / "windows.jsonl").write_text("".join(json.dumps(row) + "\n" for row in data), encoding="utf-8")
            event = dns_event("api.openai.com", 1, data[0]["proc"], tracked=True, exe="codex.exe")
            (path / "events.jsonl").write_text(json.dumps(event) + "\n", encoding="utf-8")
            subprocess.run(self.command(path, "--once"), check=True, timeout=10)
            alert, = list(JsonlTail(path / "alerts" / "alerts.jsonl").read())
            self.assertEqual("192.0.2.12:443", alert["remote"])
            self.assertEqual([], alert["candidate_domains"])
            self.assertEqual(("R1", "observed_unclassified", True),
                             (alert["rule"], alert["target_category"], alert["domain_unknown"]))

    def test_stopping_between_polls_does_not_match_reused_tun_port(self):
        old = proxy_row(51500, type="Tun", network="udp", host="old.example.com")
        last_good = proxy_snapshot(9.8, old)
        stopped = (T0 + timedelta(seconds=10.7)).isoformat()
        fields = dict(remote="198.18.0.2:443", proto="udp", local_port=51500)
        previous = window(3, **fields)
        # 旧连接 9.9 秒关闭，10.1 秒同端口短 UDP 落进 10–20 秒窗口。
        reused = window(3, 10, **fields)
        config = load_json(ROOT / "config" / "rules.json")
        # 验证旧配置下，两次发送的目标都能从 R1 告警中读到。
        config.pop("r1_proxy_unknown_min_bytes", None)
        terminal = dict(old, utc=stopped, last_seen_utc=last_good["utc"], closed=True, open_at_stop=True)
        records = {
            "legacy": [dict(old, utc=last_good["utc"])],
            "heartbeat": [old, last_good],
            "terminal": [old, last_good, terminal],
        }
        for kind, rows in records.items():
            with self.subTest(kind=kind), scratch() as path:
                write_rows(path / "proxy.jsonl", rows)
                write_rows(path / "windows.jsonl", [previous, reused])
                (path / "stopped.json").write_text(json.dumps(stopped), encoding="utf-8")
                (path / "done").touch()
                stream = io.StringIO()
                detector = Detector(Targets([]), config, [], Alerts(stream, path / "summary.json"))
                follow(path, detector)
                alerts = [json.loads(line) for line in stream.getvalue().splitlines()]
                self.assertEqual([(previous["window_start"], "old.example.com", "代理记录"),
                                  (reused["window_start"], "代理目标未知", "代理目标未知")],
                                 [(row["window_start"], row["target"], row["target_source"]) for row in alerts])

    def test_follow_waits_for_complete_line_and_drains_at_done(self):
        with scratch() as path:
            row = window(100)
            line = json.dumps(row).encode("utf-8")
            (path / "windows.jsonl").write_bytes(line[:20])
            health = {field: row[field] for field in ("window_start", "window_end")}
            (path / "health.jsonl").write_text(json.dumps(health) + "\n", encoding="utf-8")
            proc = subprocess.Popen(self.command(path))
            try:
                summary = path / "alerts" / "alerts-summary.json"
                deadline = time.monotonic() + 5
                while not summary.is_file() and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertEqual([], load_alert_summary(summary)["alerts"])
                self.assertIsNone(proc.poll())
                with (path / "windows.jsonl").open("ab") as stream:
                    stream.write(line[20:] + b"\n")
                    stream.flush()
                    deadline = time.monotonic() + 5
                    entries = load_alert_summary(summary)["alerts"]
                    while not entries and time.monotonic() < deadline:
                        time.sleep(0.02)
                        entries = load_alert_summary(summary)["alerts"]
                    self.assertEqual(1, len(entries))
                    self.assertIsNone(proc.poll())
                    extra = window(2 * MIB)
                    stream.write(json.dumps(extra).encode("utf-8") + b"\n")
                (path / "done").touch()
                self.assertEqual(0, proc.wait(timeout=5))
                entry, = load_alert_summary(summary)["alerts"]
                self.assertEqual(("R1", 100 + 2 * MIB), (entry["rule"], entry["window_bytes_total"]))
                self.assertIn("未补发 R2", entry["late_bytes_note"])
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()

    def test_follow_and_once_match_with_dns_between_window_batches(self):
        with scratch() as path:
            early = window(64 * KIB)
            allowed = window(2 * MIB, remote="192.0.2.11:443", late=True)
            later = window(50, 20, remote="192.0.2.12:443", proc="boot:43:1", pid=43)
            write_rows(path / "windows.jsonl", [early])
            alert_dir = path / "alerts"
            alert_dir.mkdir()
            log = alert_dir / "alerts.jsonl"
            summary = alert_dir / "alerts-summary.json"

            def advance(clock):
                self.assertEqual([], list(JsonlTail(log).read()))
                write_rows(path / "events.jsonl", [dns_event("api.openai.com", 12, allowed["proc"], "192.0.2.11")], "a")
                write_rows(path / "windows.jsonl", [dict(early, sent_bytes=2 * MIB, late=True), allowed], "a")
                clock.now.return_value = T0 + timedelta(seconds=12)
                yield
                self.assertEqual(["R1", "R2"], [row["rule"] for row in JsonlTail(log).read()])
                write_rows(path / "windows.jsonl", [later], "a")
                clock.now.return_value = T0 + timedelta(seconds=30)
                (path / "done").touch()
                yield

            targets = Targets(load_json(ROOT / "config" / "targets.json"))
            config = load_json(ROOT / "config" / "rules.json")
            with log.open("w", encoding="utf-8") as stream:
                detector = Detector(targets, config, [], Alerts(stream, summary))
                with patch("monitor.datetime") as clock:
                    clock.now.return_value = T0 + timedelta(seconds=10)
                    polls = advance(clock)
                    with patch("monitor.time.sleep", side_effect=lambda _: next(polls)):
                        follow(path, detector)

            once = path / "once"
            subprocess.run(self.command(path, "--once", "--out", str(once)), check=True, timeout=10)
            expected = {
                (rule, early["tool"], REMOTE, early["proc"], early["window_end"],
                 "observed_unclassified", 2 * MIB + 64 * KIB, None, 1, 2 * MIB + 64 * KIB)
                for rule in ("R1", "R2")
            }
            expected.add(("R1", later["tool"], later["remote"], later["proc"], later["window_end"],
                          "observed_unclassified", 50, None, 1, 50))
            self.assertEqual(expected, alert_set(once))
            self.assertEqual(expected, alert_set(alert_dir))
            for directory in (alert_dir, once):
                for entry in load_json(directory / "alerts-summary.json")["alerts"]:
                    self.assertNotIn("late_bytes_note", entry)

    def test_follow_rereads_dns_flushed_before_new_window(self):
        with scratch() as path:
            events = path / "events.jsonl"
            windows = path / "windows.jsonl"
            events.touch()
            row = window(2 * MIB)
            event = dns_event("api.openai.com", 12, row["proc"])
            original_read = JsonlTail.read

            def read_then_flush(tail, **options):
                yield from original_read(tail, **options)
                if tail.path == events and not windows.exists():
                    write_rows(events, [event], "a")
                    write_rows(windows, [row], "a")

            stream = io.StringIO()
            summary = path / "alerts-summary.json"
            targets = Targets(load_json(ROOT / "config" / "targets.json"))
            config = load_json(ROOT / "config" / "rules.json")
            detector = Detector(targets, config, [], Alerts(stream, summary))
            with patch.object(JsonlTail, "read", read_then_flush), patch("monitor.datetime") as clock:
                clock.now.return_value = T0 + timedelta(seconds=12)
                with patch("monitor.time.sleep", side_effect=lambda _: (path / "done").touch()):
                    follow(path, detector)

            once = path / "once"
            subprocess.run(self.command(path, "--once", "--out", str(once)), check=True, timeout=10)
            self.assertEqual(set(), alert_set(once))
            self.assertEqual([], [json.loads(line)["rule"] for line in stream.getvalue().splitlines()])
            self.assertEqual(load_json(once / "alerts-summary.json"), load_json(summary))

    def test_follow_waits_for_wall_clock_then_judges_late_only_targets_once(self):
        with scratch() as path:
            known = window(100, remote="192.0.2.11:443")
            first = window(64 * KIB, late=True)
            large = window(2 * MIB, remote="192.0.2.12:443", late=True)
            windows = path / "windows.jsonl"
            write_rows(windows, [known, window(0)])
            write_rows(path / "events.jsonl", [dns_event("future.test", 30, "other", "192.0.2.13")])
            stream = io.StringIO()
            summary = path / "alerts-summary.json"
            config = load_json(ROOT / "config" / "rules.json")
            detector = Detector(Targets([]), config, [], Alerts(stream, summary))

            def alerts():
                return [json.loads(line) for line in stream.getvalue().splitlines()]

            def advance(clock):
                self.assertEqual([], alerts())
                clock.now.return_value = T0 + timedelta(seconds=12)
                yield
                existing, = alerts()
                self.assertEqual(known["remote"], existing["remote"])
                write_rows(windows, [first, large], "a")
                clock.now.return_value = T0 + timedelta(seconds=25)
                yield
                actual = [(row["remote"], row["rule"], row["bytes"], row["condition_utc"], row["latency_ms"])
                          for row in alerts()[1:]]
                self.assertEqual([
                    (REMOTE, "R1", 64 * KIB, first["window_end"], 15000.0),
                    (large["remote"], "R1", 2 * MIB, large["window_end"], 15000.0),
                    (large["remote"], "R2", 2 * MIB, large["window_end"], 15000.0),
                ], actual)
                write_rows(windows, [window(2 * MIB)], "a")
                (path / "done").touch()
                yield

            with patch("monitor.datetime") as clock, patch("detector.datetime", clock):
                clock.now.return_value = T0 + timedelta(seconds=11)
                polls = advance(clock)
                with patch("monitor.time.sleep", side_effect=lambda _: next(polls)):
                    follow(path, detector)
            self.assertEqual(4, len(alerts()))
            entry, = [row for row in load_json(summary)["alerts"] if row["target"] == REMOTE]
            self.assertEqual((1, 2 * MIB + 64 * KIB), (entry["count"], entry["window_bytes_total"]))
            self.assertIn("未补发 R2", entry["late_bytes_note"])


class VerifyTests(unittest.TestCase):
    def phase(self, directory, phase):
        for name in ("alerts", "collector", "truth"):
            (directory / name).mkdir(parents=True)
        config = dict(r2_window_bytes=MIB, r3_bytes=3 * MIB, r3_minutes=10, dns_retention_minutes=30)
        (directory / "rules.json").write_text(json.dumps(config), encoding="utf-8")
        targets = [target("approved_relay", cidr=IP + "/32")] if phase == "allowed" else []
        records, sends, observed = [], [], []
        alert_dir = directory / "alerts"
        with (alert_dir / "alerts.jsonl").open("w", encoding="utf-8") as stream:
            detector = Detector(Targets(targets), config, [], Alerts(stream, alert_dir / "alerts-summary.json"))
            for index, (tag, payload, _) in enumerate(STEPS[phase]):
                tracked_rows = []
                offset = index * 20
                start = T0 + timedelta(seconds=offset + 1)
                end = T0 + timedelta(seconds=offset + 10)
                for role, amount in (("tracked", payload), ("noise", 64 * KIB)):
                    key = f"{tag}-{role}"
                    total = amount + len(f"P1B1 {key}\n".encode("ascii"))
                    pid = 40 + len(records)
                    records.append(dict(tag=tag, role=role, key=key, bytes_sent=total, pid=pid,
                                        process_start_utc=start.isoformat(), start_utc=start.isoformat(),
                                        end_utc=(start + timedelta(seconds=1)).isoformat()))
                    sends.append(dict(tag=tag, role=role, key=key, sender_bytes=total,
                                      receiver_bytes=total, observed_bytes=total))
                    initial = total - 64 if role == "tracked" else total
                    row = window(initial, offset, pid=pid, proc=f"boot:{pid}:1", tool=TOOL,
                                 tracked=role == "tracked", proc_create_utc=start.isoformat())
                    if phase == "unclassified" and index == 0 and role == "tracked":
                        row["late"] = True
                    observed.append(row)
                    if role == "tracked":
                        late = dict(row, sent_bytes=total - initial, late=True)
                        observed.append(late)
                        tracked_rows = [row, late]
                with patch("detector.datetime") as clock:
                    clock.now.return_value = end + timedelta(milliseconds=200)
                    for row in tracked_rows:
                        detector.window(end, [row])
                        detector.settle_targets()
        write_rows(directory / "collector" / "windows.jsonl", observed)
        (directory / "truth" / "truth-synthetic.json").write_text(json.dumps({"sends": records}), encoding="utf-8")
        compared = dict(remote_target=REMOTE, health_windows=5, gap_windows=0, etw_events_lost=0,
                        etw_buffers_lost=0, queue_dropped=0, passed=True, sends=sends)
        (directory / "p1b-report.json").write_text(json.dumps([compared]), encoding="utf-8")
        return alert_dir

    def test_verify_accepts_split_windows_and_checks_totals_and_r3_threshold(self):
        with scratch() as path:
            allowed = self.phase(path / "allowed", "allowed")
            unclassified = self.phase(path / "unclassified", "unclassified")
            log = allowed / "alerts.jsonl"
            summary_path = allowed / "alerts-summary.json"
            r3, = JsonlTail(log).read()
            summary = load_json(summary_path)
            entry, = summary["alerts"]
            self.assertEqual(64, entry["window_bytes_total"] - r3["bytes"])
            truth = load_json(path / "allowed" / "truth" / "truth-synthetic.json")["sends"]
            self.assertEqual(64, sum(s["bytes_sent"] for s in truth if s["role"] == "tracked")
                             - r3["cumulative_bytes"])
            r1, r2 = JsonlTail(unclassified / "alerts.jsonl").read()
            self.assertEqual([64, 64], [item["window_bytes_total"] - alert["bytes"] for item, alert in
                                       zip(load_json(unclassified / "alerts-summary.json")["alerts"], (r1, r2))])
            self.assertEqual(0, verify(path))

            for fields in ({"bytes": 0}, {"bytes": entry["window_bytes_total"] + 1},
                           {"cumulative_bytes": 3 * MIB}):
                with self.subTest(fields=fields):
                    write_rows(log, [dict(r3, **fields)])
                    self.assertEqual(4, verify(path))
            write_rows(log, [r3])
            entry["window_bytes_total"] -= 1
            summary_path.write_text(json.dumps(summary), encoding="utf-8")
            self.assertEqual(4, verify(path))

    def test_latency_column_and_verdict_use_the_same_window_end_difference(self):
        with scratch() as path:
            allowed = self.phase(path / "allowed", "allowed")
            self.phase(path / "unclassified", "unclassified")
            log = allowed / "alerts.jsonl"
            r3, = JsonlTail(log).read()
            end = utc(r3["condition_utc"])
            for elapsed, stored, exit_code in ((10000.0, 10000.0, 0), (10000.001, 10000.001, 4),
                                                (9000.0, 11000.0, 4)):
                with self.subTest(elapsed=elapsed, stored=stored):
                    written = end + timedelta(milliseconds=elapsed)
                    write_rows(log, [dict(r3, latency_ms=stored, written_utc=written.isoformat())])
                    self.assertEqual(exit_code, verify(path))
                    report = (path / "p1b-detect-report.md").read_text(encoding="utf-8")
                    verdict = "通过" if exit_code == 0 else "未通过"
                    self.assertIn(f"| above | R3（警告） | R3（警告，{elapsed} ms，PID {r3['pid']}） | {verdict} |",
                                  report)


if __name__ == "__main__":
    unittest.main()
