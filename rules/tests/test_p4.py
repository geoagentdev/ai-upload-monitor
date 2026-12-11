import io
import ipaddress
import json
import struct
import unittest
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch

from test_monitor import ROOT, dns_event, load_json, scratch, window, write_rows

from baseline import Labels, learn
from daily_report import generate, main as report_main
from detector import Detector
from monitor import main as monitor_main
from sni import parse_client_hello, pktmon_convert, pktmon_start, pktmon_stop, read_pcapng
from storage import Storage, StorageReader, timestamp
from targets import Targets, utc


def vector(data, width):
    return len(data).to_bytes(width, "big") + data


def hello(name=b"files.example.test", *, ech=False, records=False):
    extensions = b""
    if name is not None:
        extensions = b"\0\0" + vector(vector(b"\0" + vector(name, 2), 2), 2)
    if ech:
        extensions += b"\xfe\x0d\0\x01\x01"
    fields = b"\x03\x03" + bytes(32) + b"\0\0\x02\x13\x01\x01\0" + vector(extensions, 2)
    message = b"\x01" + vector(fields, 3)
    parts = (message[:3], message[3:]) if records else (message,)
    return b"".join(b"\x16\x03\x01" + vector(part, 2) for part in parts)


def packet(local, remote, payload, *, port=44000, sequence=100, flags=0x18, ethernet=False):
    local, remote = ipaddress.ip_address(local), ipaddress.ip_address(remote)
    tcp = struct.pack("!HHIIBBHHH", port, 443, sequence, 0, 0x50, flags, 8192, 0, 0) + payload
    if local.version == 4:
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0x4000, 64, 6, 0, local.packed, remote.packed)
        eth_type = b"\x08\x00"
    else:
        # One IPv6 hop-by-hop header between the IPv6 and TCP headers.
        ip = struct.pack("!IHBB16s16s", 6 << 28, len(tcp) + 8, 0, 64, local.packed, remote.packed)
        ip += b"\x06" + bytes(7)
        eth_type = b"\x86\xdd"
    return (bytes(12) + eth_type if ethernet else b"") + ip + tcp


def pcapng(order, links, frames, *, resolution=6):
    def block(kind, data):
        data += bytes((-len(data)) % 4)
        return struct.pack(order + "II", kind, len(data) + 12) + data + struct.pack(order + "I", len(data) + 12)

    section = block(0x0A0D0D0A, struct.pack(order + "IHHq", 0x1A2B3C4D, 1, 0, -1))
    for link in links:
        option = struct.pack(order + "HHB", 9, 1, resolution) + bytes(7)
        section += block(1, struct.pack(order + "HHI", link, 0, 65535) + option)
    for index, micros, frame in frames:
        ticks = micros * 10**resolution // 1_000_000
        header = struct.pack(order + "IIIII", index, ticks >> 32, ticks & 0xFFFFFFFF, len(frame), len(frame))
        section += block(6, header + frame)
    return section


class SniTests(unittest.TestCase):
    def test_tls_client_hello_and_skip_reasons(self):
        self.assertEqual(("named", "files.example.test"), parse_client_hello(hello()))
        self.assertEqual(("named", "files.example.test"), parse_client_hello(hello(records=True)))
        self.assertEqual(("incomplete", None), parse_client_hello(hello()[:-1]))
        self.assertEqual(("ech", None), parse_client_hello(hello(ech=True)))
        self.assertEqual(("no_sni", None), parse_client_hello(hello(None)))
        self.assertEqual(("malformed_tls", None), parse_client_hello(hello(b"<script>")))
        self.assertEqual(("non_tls", None), parse_client_hello(b"GET / HTTP/1.0\r\n"))

    def test_pcapng_ethernet_ipv4_raw_ipv6_and_reassembly(self):
        payload = hello()
        t0 = 1_790_000_000_000_000

        def ipv4(data, **kwargs):
            return packet("192.0.2.1", "192.0.2.10", data, ethernet=True, **kwargs)

        def ipv6(data, **kwargs):
            return packet("2001:db8::1", "2001:db8::10", data, **kwargs)

        frames = [
            (0, t0, ipv4(b"", sequence=99, flags=2)),
            (0, t0 + 40, ipv4(payload[18:], sequence=118)),
            (0, t0 + 20, ipv4(payload[:18])),
            (0, t0 + 41, ipv4(payload[18:], sequence=118)),
            (1, t0 + 45, ipv6(hello(b"v6.example.test"))),
            (1, t0 + 46, ipv6(hello(ech=True), port=44001)),
            (1, t0 + 47, ipv6(b"not TLS payload", port=44002)),
            (1, t0 + 48, ipv6(hello(None), port=44003)),
        ]
        captured = pcapng("<", (1, 101), frames) + pcapng(">", (229,), [
            (0, t0 + 55, ipv6(hello(b"second-section.example.test"), port=44004))
        ], resolution=9)
        stats = Counter()
        rows = list(read_pcapng(io.BytesIO(captured), stats=stats))
        self.assertEqual([("192.0.2.10", "files.example.test"), ("2001:db8::10", "v6.example.test"),
                          ("2001:db8::10", "second-section.example.test")],
                         [(row["remote_ip"], row["sni_host"]) for row in rows])
        self.assertEqual(datetime.fromtimestamp(t0 // 1_000_000, timezone.utc) + timedelta(microseconds=20),
                         utc(rows[0]["utc"]))
        self.assertEqual({"packets": 9, "named": 3, "ech": 1, "non_tls": 1, "no_sni": 1}, stats)
        self.assertEqual(1, len(list(read_pcapng(io.BytesIO(captured), local_ips=["192.0.2.1"]))))
        arp_like_ip = bytearray(packet("198.18.0.1", "192.0.2.10", hello(b"arp.fake.test")))
        arp_like_ip[12:14] = b"\x08\x06"
        mixed = pcapng("<", (1,), [
            (0, t0, b"\xff" * 12 + b"\x08\x06" + b"\x00" * 28),
            (0, t0 + 5, bytes(arp_like_ip)),
            (0, t0 + 10, packet("198.18.0.1", "192.0.2.10", hello(b"tun.example.test"))),
        ])
        mixed_stats = Counter()
        mixed_rows = list(read_pcapng(io.BytesIO(mixed), stats=mixed_stats))
        self.assertEqual([("192.0.2.10", "tun.example.test")], [(r["remote_ip"], r["sni_host"]) for r in mixed_rows])
        self.assertEqual(2, mixed_stats["non_ip"])
        with self.assertRaisesRegex(ValueError, "截断"):
            list(read_pcapng(io.BytesIO(captured[:-1])))

    def test_pktmon_command_arguments(self):
        with patch("sni.subprocess.run") as run:
            pktmon_start("a file.etl")
            pktmon_stop()
            pktmon_convert("a file.etl", "a file.pcapng")
        self.assertEqual([(["pktmon.exe", "start", "--capture", "--comp", "nics", "--pkt-size", "0",
                            "--file-name", "a file.etl"],), (["pktmon.exe", "stop"],),
                          (["pktmon.exe", "etl2pcap", "a file.etl", "--out", "a file.pcapng"],)],
                         [call.args for call in run.call_args_list])
        self.assertTrue(all(call.kwargs["check"] for call in run.call_args_list))

    def test_enrichment_prefers_dns_and_refuses_ambiguous_or_wrong_endpoints(self):
        base = window(10)
        start, end = utc(base["window_start"]), utc(base["window_end"])
        detector = Detector(Targets([]), load_json(ROOT / "config" / "rules.json"), [], Mock())
        clean = dict(type="sni", utc=(start + timedelta(seconds=1)).isoformat(), local_ip="192.0.2.1",
                     local_port=44000, remote_ip="192.0.2.10", remote_port=443, sni_host="files.example.test")
        detector.observe_events([clean])
        self.assertEqual("SNI", detector.details(base, end)["target_source"])
        self.assertTrue(detector.details(dict(base, local_port=44001), end)["domain_unknown"])
        self.assertTrue(detector.details(dict(base, proto="udp"), end)["domain_unknown"])
        detector.observe_events([dict(clean, local_port=44001, sni_host="other.example.test")])
        self.assertTrue(detector.details(base, end)["domain_unknown"])
        raw = dict(type="net", utc=clean["utc"], remote=base["remote"], local="192.0.2.1:44000", proto="tcp",
                   tool=base["tool"], proc=base["proc"], bytes=10, direction="send", tracked=True)
        detector.observe_events([dict(type="netguard_proxy_state", utc=start.isoformat(),
                                      proxy_state={"loopback_endpoints": ["127.0.0.1:7890"]}),
                                 dict(raw, utc=start.isoformat(), remote="127.0.0.1:7890"), raw])
        detector.netguard.settle(end, final=True)
        fact = detector.alerts.write_fact.call_args.args[0]
        self.assertEqual(("R7", "SNI", ["files.example.test"]),
                         (fact["rule"], fact["target_source"], fact["candidate_domains"]))
        self.assertEqual(["files.example.test"], detector.details(raw, utc(raw["utc"]))["candidate_domains"])
        detector.observe_events([dns_event("preferred.example.test", 0, base["proc"])])
        self.assertEqual(["preferred.example.test"], detector.details(dict(base, local_port=44000), end)["candidate_domains"])

    def test_old_windows_can_consume_pcapng_sidecar_and_replay(self):
        with scratch() as folder, patch("storage.DatabaseACL", return_value=Mock()):
            source = folder / "collector"
            source.mkdir()
            now = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=10)
            # Avoid crossing midnight so both comparison samples are on one date.
            if now.hour == 23 and now.minute >= 55:
                now -= timedelta(minutes=5)
            rows = []
            for offset, remote in ((0, "192.0.2.10:443"), (120, "192.0.2.11:443")):
                start = now + timedelta(seconds=offset)
                rows.append(dict(window(500, remote=remote), window_start=start.isoformat(),
                                 window_end=(start + timedelta(seconds=10)).isoformat()))
            write_rows(source / "windows.jsonl", rows)
            db = folder / "monitor.db"
            args = ["--once", "--collector-out", str(source), "--out", str(folder / "alerts"), "--db", str(db),
                    "--config", str(ROOT / "config/rules.json"), "--targets", str(ROOT / "config/targets.json")]
            self.assertEqual(0, monitor_main(args))
            reader = StorageReader(db)
            day = now.date().isoformat()
            self.assertEqual(1, reader.sni_comparison(day)["ratio_after"])
            micros = int(now.timestamp() + 2) * 1_000_000
            capture = pcapng("<", (101,), [(0, micros, packet("192.0.2.1", "192.0.2.10", hello()))])
            write_rows(source / "sni.jsonl", read_pcapng(io.BytesIO(capture)))
            self.assertEqual(0, monitor_main(args))
            actual = reader.query("SELECT candidate_domains_json, target_source FROM net_windows ORDER BY window_start")
            self.assertEqual([dict(candidate_domains_json='["files.example.test"]', target_source="SNI"),
                              dict(candidate_domains_json="[]", target_source=None)], actual)
            result = reader.sni_comparison(day)
            self.assertEqual((2, 1, 0.5), (result["targets"], result["ratio_before"], result["ratio_after"]))
            self.assertEqual(0, monitor_main(args))
            self.assertEqual(result, reader.sni_comparison(day))
            self.assertEqual([dict(n=1)], reader.query("SELECT COUNT(*) AS n FROM input_records WHERE kind='sni'"))


class DatabaseFixture:
    def __init__(self, store):
        self.store = store
        self.offset = 0
        self.batch = store.connection.execute("INSERT INTO ingest_batches VALUES (1, 'fixture', 'run', '', 1, 0)").lastrowid

    def raw(self, row):
        self.offset += 1
        return self.store.record_input(self.batch, 0, "fixture", 0, self.offset, row.get("type", "windows"),
                                       timestamp(row.get("utc") or row["window_start"]), row)

    def window(self, at, sent, *, recv=1, mode="etw", attribution=None, **fields):
        row = dict(window(sent, recv_bytes=recv, **fields), window_start=at.isoformat(),
                   window_end=(at + timedelta(seconds=10)).isoformat())
        key = self.raw(row)
        self.store.record_window(key, row, mode, ["mihomo.exe"])
        if attribution:
            target, source, domains = attribution
            self.store.update_window_target(key, dict(target_source=source, candidate_domains=domains, target=target,
                                                      target_category="observed_unclassified"))

    def alert(self, at, rule, alert_id, **fields):
        detail = dict(alert_id=alert_id, rule=rule, condition_utc=at.isoformat(), written_utc=at.isoformat(),
                      tool="Codex CLI", proc="boot:42:1", priority="警告") | fields
        self.store.upsert_alert(detail)


class BaselineTests(unittest.TestCase):
    def test_p99_minimum_sample_and_independent_day_validation(self):
        train_at = utc("2026-12-09T08:00:00Z")
        validate_at = train_at + timedelta(days=1)
        with scratch() as folder:
            path = folder / "samples.db"
            with Storage(path, acl=Mock()) as store, store.transaction():
                fixture = DatabaseFixture(store)
                for index in range(100):
                    fixture.window(train_at + timedelta(seconds=10 * index), index + 1)
                fixture.window(train_at, 12, proc="other:43:1", tool="Other CLI")
                fixture.window(train_at, 4, proc="background:42:2")
                fixture.alert(train_at + timedelta(seconds=2), "R2", "one")
                fixture.window(validate_at, 50)
                fixture.window(validate_at + timedelta(seconds=10), 600)
                fixture.window(validate_at + timedelta(seconds=30), 1000)
                fixture.window(validate_at + timedelta(seconds=40), 1000)
            records = [
                dict(start_utc=train_at.isoformat(), end_utc=(train_at + timedelta(hours=1)).isoformat(),
                     tool="Codex CLI", instance_id="boot:42:1", work_mode="普通问答", version="v1"),
                dict(start_utc=train_at.isoformat(), end_utc=(train_at + timedelta(hours=1)).isoformat(),
                     tool="Other CLI", work_mode="索引"),
                dict(start_utc=validate_at.isoformat(), end_utc=(validate_at + timedelta(seconds=20)).isoformat(),
                     instance_id="boot:42:1", work_mode="普通问答"),
                dict(start_utc=(validate_at + timedelta(seconds=30)).isoformat(),
                     end_utc=(validate_at + timedelta(seconds=50)).isoformat(), tool="Codex CLI",
                     work_mode="普通问答", case_id="controlled-upload"),
                dict(start_utc=(validate_at + timedelta(seconds=50)).isoformat(),
                     end_utc=(validate_at + timedelta(seconds=60)).isoformat(), tool="Codex CLI",
                     work_mode="普通问答", case_id="no-capture"),
            ]
            labels_path = folder / "labels.json"
            labels_path.write_text(json.dumps(records, ensure_ascii=False), encoding="utf-8-sig")
            labels = Labels.load(labels_path)
            training, validation = train_at.date().isoformat(), validate_at.date().isoformat()
            reader = StorageReader(path)
            outcome = learn(reader, labels, [training], [validation], period_minutes=1)
            group = next(row for row in outcome["groups"] if row["work_mode"] == "普通问答")
            self.assertEqual((100, 50.5, 50, 95, 99, 579),
                             (*[group["window"][key] for key in ("count", "mean", "p50", "p95", "p99")],
                              group["period"]["p99"]))
            self.assertEqual((["v1"], {"R2": 1, "R3": 0}), (group["versions"], group["existing_alerts"]))
            self.assertEqual({("Codex CLI", "普通问答"): {"r2_window_bytes": 99, "r3_bytes": 579}}, outcome["thresholds"])
            self.assertTrue(any("样本不足" in note for row in outcome["groups"] if row["work_mode"] == "索引"
                                for note in row["notes"]))
            self.assertTrue(any(row["work_mode"] == "未标注" for row in outcome["groups"]))
            metrics = outcome["validation"]
            self.assertAlmostEqual(360, metrics["false_alarms_per_active_hour"])
            self.assertEqual((1, 2, ["no-capture"]), (metrics["controlled_case_hits"], metrics["controlled_case_total"],
                                                     metrics["unassessed_cases"]))
            with self.assertRaisesRegex(ValueError, "独立"):
                learn(reader, labels, [training], [training])


class DailyReportTests(unittest.TestCase):
    def test_reports_escape_and_reconcile_read_only_snapshot(self):
        at = utc("2026-12-10T00:00:00Z")
        injection = '</td><script>alert("x")</script>|[click](javascript:alert(1))'
        with scratch() as folder:
            path = folder / "reports.db"
            with Storage(path, acl=Mock()) as store, store.transaction():
                fixture = DatabaseFixture(store)
                fixture.window(at, 100, recv=7, attribution=(injection, None, ["dns.example.test"]))
                fixture.window(at, 20, recv=5, remote="192.0.2.11:443",
                               attribution=("192.0.2.11:443", "SNI", ["sni.example.test"]))
                fixture.window(at, 30, remote="127.0.0.1:7890", attribution=("via-proxy.example.test", "代理记录",
                                                                                 ["via-proxy.example.test"]))
                fixture.window(at, 0, recv=3, remote="192.0.2.12:443")
                fixture.window(at, 9999, tracked=False)
                fixture.window(at, 9999, exe="mihomo.exe")
                fixture.window(at, 9999, mode="estats")
                fixture.window(at + timedelta(days=1), 9999)
                fixture.alert(at, "R2", "a2", title=injection)
                fixture.alert(at, "R7", "a7", title="直连")
                fixture.alert(at, "R6", "a6", bytes=9999, title="配置")
                fixture.alert(at, "content_match", "a9", flow_id="flow-9", sources=[], credentials=[])
                fixture.alert(at - timedelta(seconds=1), "R8", "previous-day")
                event = dict(type="netguard_hosts", utc=at.isoformat(), netguard={"rule_name": injection})
                store.record_event(fixture.raw(event), timestamp(at), event, None, [])
                store.record_health("fixture", "run", {}, dict(utc=at.isoformat(), etw_events_lost=2,
                                    etw_buffers_lost=0, queue_dropped=0, collector_gap=True, reason=injection))
            data_before = path.read_bytes()

            def protect_blank(temporary, *, strict):
                self.assertTrue(strict)
                self.assertEqual(b"", temporary.read_bytes())

            acl = Mock()
            acl.protect.side_effect = protect_blank
            date = at.date().isoformat()
            report, (md_path, html_path) = generate(path, date, folder / "daily", acl=acl)
            self.assertEqual(2, acl.protect.call_count)
            self.assertEqual(data_before, path.read_bytes())
            self.assertTrue(report["reconciled"])
            sections = {title: rows for title, _, rows in report["tables"]}
            self.assertEqual(("合计", 4, 150, 16), sections["按工具流量"][-1])
            self.assertEqual(["50.00%", "25.00%"], [row[-1] for row in sections["域名未知目标比例"]])
            self.assertEqual({"R2", "R7", "R9（内容审计）"}, {row[1] for row in sections["发送与内容告警"]})
            self.assertEqual({"R6", "R7"}, {row[1] for row in sections["配置改动告警"]})
            self.assertTrue(all(calc == sql for key, calc, sql, status in sections["底层对账"]))
            for path_out in (md_path, html_path):
                rendered = path_out.read_text(encoding="utf-8")
                self.assertIn("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;" if path_out == html_path
                              else "&lt;script&gt;alert&#40;&quot;x&quot;&#41;&lt;/script&gt;", rendered)
                self.assertIn("底层对账", rendered)
                self.assertNotIn("<script>", rendered)
                self.assertNotIn("previous-day", rendered)
            self.assertNotIn("[click](javascript:", md_path.read_text(encoding="utf-8"))

            with patch("daily_report.DatabaseACL", return_value=Mock()), \
                    patch("daily_report.byte_totals", return_value=(0, 0, 0)), \
                    redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors:
                code = report_main(["--db", str(path), "--date", date, "--out", str(folder / "bad")])
            self.assertEqual(2, code)
            self.assertIn("不一致", errors.getvalue())
            self.assertIn("错误：不一致", (folder / "bad" / f"daily-{date}.html").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
