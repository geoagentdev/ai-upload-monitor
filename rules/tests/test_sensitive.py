import io
import json
import shutil
import subprocess
import sys
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from test_monitor import REMOTE, ROOT, T0, proxy_row, scratch, target, window, write_rows

from detector import Alerts, Detector
from monitor import JsonlTail, follow, load_json
from sensitive import SensitivePaths
from targets import Targets, parse_ip


ENV = r"C:\work\.env"
PROC = "boot:42:1"


def event(kind, seconds, proc=PROC, clock=T0, **fields):
    row = dict(type=kind, utc=(clock + timedelta(seconds=seconds)).isoformat(), proc=proc,
               tracked=True, pid=int(proc.split(":")[1]), exe="codex.exe", tool="Codex CLI")
    row.update(fields)
    return row


def read(seconds, **fields):
    return event("file_read", seconds, **{"path": ENV, **fields})


def send(seconds, **fields):
    return event("net", seconds, **{"direction": "send", "proto": "tcp", "remote": REMOTE,
                                    "local": "192.0.2.11:51500", "bytes": 1, **fields})


class PathTests(unittest.TestCase):
    def test_current_user_home_override_and_directory_boundaries(self):
        config = load_json(ROOT / "config" / "sensitive.json")
        with patch.object(Path, "home", return_value=Path(r"C:\Users\Current")):
            current = SensitivePaths(config)
            self.assertTrue(current.match(r"c:\users\CURRENT\AppData\Local\Google\Chrome\User Data\Default\Login Data", "Codex CLI"))
            config["user_home"] = r"D:\Profiles\Monitored"
            config["other_project_directories"] = [r"~\other\repo"]
            explicit = SensitivePaths(config)
        self.assertTrue(explicit.match(r"\??\D:\Profiles\Monitored\other\repo\src\file.cs", "Codex CLI"))
        self.assertIsNone(explicit.match(r"D:\Profiles\Monitored\other\repo2\file.cs", "Codex CLI"))
        self.assertIsNone(explicit.match(r"C:\Users\Current\AppData\Local\Google\Chrome\User Data\Default\Login Data", "Codex CLI"))
        self.assertTrue(explicit.match(r"D:\Profiles\Monitored\AppData\Roaming\Mozilla\Firefox\Profiles\profile\logins.json", "Codex CLI"))

    def test_patterns_and_tool_scoped_allow_directories(self):
        paths = SensitivePaths(dict(load_json(ROOT / "config" / "sensitive.json"), user_home=r"C:\Users\dev"))
        for name in (r".ENV.dev", r"secret.PEM", r"ssh.KEY", r"ID_RSA.pub", r"notes.local.MD",
                     r".ssh\known_hosts", r".AWS\credentials"):
            with self.subTest(name=name):
                self.assertTrue(paths.match(r"C:\repo\\" + name, "Codex CLI"))
        for tool, dirs in load_json(ROOT / "config" / "sensitive.json")["tool_allow_directories"].items():
            path = dirs[0].replace("~", r"C:\Users\DEV") + r"\.env"
            self.assertIsNone(paths.match(path, tool))
            self.assertTrue(paths.match(path, "another tool"))
        self.assertTrue(paths.match(r"C:\Users\dev\.codex-backup\.env", "Codex CLI"))


class CorrelationTests(unittest.TestCase):
    def setUp(self):
        directory = scratch()
        self.path = directory.__enter__()
        self.addCleanup(directory.__exit__, None, None, None)
        self.stream = io.StringIO()
        self.summary = self.path / "alerts-summary.json"

    def detector(self, targets=(), **settings):
        config = dict(load_json(ROOT / "config" / "rules.json"), **settings)
        paths = SensitivePaths(load_json(ROOT / "config" / "sensitive.json"))
        return Detector(Targets(targets), config, ["mihomo.exe"], Alerts(self.stream, self.summary), paths)

    def alerts(self):
        return [row for row in map(json.loads, self.stream.getvalue().splitlines()) if row["rule"] == "R5"]

    def test_four_scenarios_and_exact_event_order(self):
        detector = self.detector()
        detector.observe_events([
            event("file_create", 1, path=ENV), send(2),  # Opening is insufficient even if followed by a send.
            read(70, proc="boot:43:1"),
            read(140, proc="boot:44:1", parent_proc="boot:40:1"),
            send(141, proc="boot:45:1", parent_proc="boot:40:1"),
            read(210, proc="boot:46:1"), send(211, proc="boot:46:1"),
            send(220, proc="boot:42:2"), read(221, proc="boot:42:2"),  # Earlier send in the same window.
            send(281.001, proc="boot:42:2"),  # Beyond the inclusive 60 s boundary.
        ])
        detector.sensitive.settle(T0 + timedelta(seconds=282), True)
        alert, = self.alerts()
        self.assertEqual(("boot:46:1", ENV, "与文件读取时间相关", "内容未经核对"),
                         (alert["proc"], alert["file_path"], alert["evidence"], alert["note"]))

    def test_confirmed_descendants_only_and_configured_boundary(self):
        detector = self.detector(r5_seconds=3)
        detector.observe_events([
            event("process_start", 1, proc="boot:66:1", parent_proc=PROC),
            read(2),
            send(5, proc="boot:67:1", parent_proc="boot:66:1"),
            send(5, proc="boot:68:1", parent_proc="boot:66:2"),
            send(5.001, proc="boot:69:1", parent_proc=PROC),
        ])
        detector.sensitive.settle(T0 + timedelta(seconds=6), True)
        alert, = self.alerts()
        self.assertEqual(("boot:67:1", PROC), (alert["proc"], alert["reader_proc"]))

    def test_deduplication_repeated_reads_and_allowed_targets(self):
        remotes = [f"192.0.2.{suffix}:443" for suffix in (10, 11, 12)]
        detector = self.detector([target(category, cidr=f"192.0.2.{suffix}/32")
                                  for suffix, category in zip((10, 11, 12), ("vendor", "approved_relay", "telemetry"))])
        detector.observe_events([
            read(1),
            send(1.1, remote=remotes[0]), send(2, remote=remotes[1]), send(3, remote=remotes[2]),
            read(30, path=r"c:\WORK\.ENV"), send(61),
            send(61.001, remote=remotes[1]),
            read(92), send(93, remote=remotes[2]),
        ])
        detector.sensitive.settle(T0 + timedelta(seconds=95), True)
        self.assertEqual([("高", "vendor", 1), ("高", "approved_relay", 1), ("高", "telemetry", 1)],
                         [(row["priority"], row["target_category"], row["bytes"]) for row in self.alerts()])
        summaries = load_json(self.summary)["alerts"]
        self.assertEqual({remotes[0]: 2, remotes[1]: 1, remotes[2]: 1}, summaries[0]["bytes_by_target"])
        self.assertEqual([1, 30, 92], [int((datetime.fromisoformat(row["first_read_utc"]) - T0).total_seconds())
                                     for row in summaries])

    def test_late_proxy_listener_and_connection_resolve_original_send(self):
        detector = self.detector([target("vendor", host="allowed.example.com")])
        detector.observe_events([read(1), send(2, remote="127.0.0.1:18080"), send(3, remote="127.0.0.1:18081")])
        detector.sensitive.settle(T0 + timedelta(seconds=4), False)
        self.assertEqual([], self.alerts())
        detector.window(T0 + timedelta(seconds=10), [
            window(0, exe="mihomo.exe", remote="127.0.0.1:51500", local_port=18080, recv_bytes=5)])
        detector.observe_proxy([proxy_row(51500, inbound_port=18080)])
        detector.sensitive.settle(T0 + timedelta(seconds=11), False)
        alert, = self.alerts()
        self.assertEqual(("allowed.example.com", "代理记录", "vendor", (T0 + timedelta(seconds=2)).isoformat()),
                         (alert["target"], alert["target_source"], alert["target_category"], alert["condition_utc"]))

    def test_pending_send_limit_drops_oldest_unmatched_send(self):
        with patch("sensitive.MAX_PENDING_SENDS", 2):
            detector = self.detector()
            detector.observe_events([send(2), send(2, proc="boot:43:1"), send(2, proc="boot:44:1")])
            detector.sensitive.settle(T0 + timedelta(seconds=2), False)
            detector.observe_events([read(1), read(1, proc="boot:44:1")])
            detector.sensitive.settle(T0 + timedelta(seconds=3), False)
            detector.sensitive.settle(T0 + timedelta(seconds=4), False)
        alert, = self.alerts()
        self.assertEqual("boot:44:1", alert["proc"])

    def test_prior_proxy_evidence_expires_and_is_scoped_to_r5(self):
        detector = self.detector()
        listener = window(0, exe="mihomo.exe", remote="127.0.0.1:51500", local_port=18080,
                          local_recv_addresses=["127.0.0.1"], recv_bytes=5)
        legacy = window(0, exe="mihomo.exe", remote="127.0.0.1:51500", local_port=18082, recv_bytes=5)
        detector.window(T0 + timedelta(seconds=10), [listener, legacy])
        # 老格式仍可供 P1b 同窗使用，新字段也不改变 P1b 的地址族匹配。
        for port in (18080, 18082):
            same_window = window(1, remote=f"127.0.0.2:{port}", local_port=51500)
            self.assertIsNotNone(detector.proxy_connections.lookup(same_window))
            self.assertEqual(port == 18082,
                             detector.proxy_connections.lookup(same_window, listener_lookback=2) is not None)
        detector.observe_events([read(20), send(21, remote="127.0.0.1:18080"),
                                 send(22, remote="127.0.0.1:18081"), send(31, remote="127.0.0.1:18080"),
                                 read(10, proc="boot:43:1"), send(11, proc="boot:43:1", remote="127.0.0.2:18080"),
                                 read(10, proc="boot:44:1"), send(11, proc="boot:44:1", remote="127.0.0.1:18082")])
        later = window(1, offset=20, remote="127.0.0.1:18080", local_port=51500)
        self.assertIsNone(detector.proxy_connections.lookup(later))
        detector.sensitive.settle(T0 + timedelta(seconds=32), True)
        alert, = self.alerts()
        self.assertEqual((PROC, "127.0.0.1:18080", send(21)["utc"]),
                         (alert["proc"], alert["remote"], alert["condition_utc"]))
        summary, = load_json(self.summary)["alerts"]
        self.assertEqual(1, summary["count"])

    def test_unknown_read_and_loss_are_visible_but_do_not_trigger(self):
        detector = self.detector()
        detector.observe_events([read(1, path=""), read(2, path=str(Path.home() / ".codex" / ".env")), send(3)])
        detector.health(dict(window(0), mode="etw", queue_dropped=1))
        detector.sensitive.settle(T0 + timedelta(seconds=10), True)
        self.assertEqual([], self.alerts())
        self.assertIn("文件证据可能不完整", self.stream.getvalue())
        self.assertEqual({"unknown_file_reads": 1, "unknown_path_label": "未知文件"},
                         load_json(self.summary)["file_evidence"])


class R5ModeTests(unittest.TestCase):
    def test_follow_out_of_order_sends_use_first_event_time_like_once(self):
        config = load_json(ROOT / "config" / "rules.json")
        paths = SensitivePaths(load_json(ROOT / "config" / "sensitive.json"))
        earlier, later = send(2, remote="192.0.2.11:443"), send(3, remote="192.0.2.12:443")
        with scratch() as directory:
            events = directory / "events.jsonl"
            write_rows(events, [later])
            live_stream, replay_stream = io.StringIO(), io.StringIO()
            live_path, replay_path = directory / "live.json", directory / "replay.json"
            live = Detector(Targets([]), config, [], Alerts(live_stream, live_path), paths)
            replay = Detector(Targets([]), config, [], Alerts(replay_stream, replay_path), paths)
            polls = 0

            def after_poll(_):
                nonlocal polls
                polls += 1
                if polls == 1:
                    write_rows(events, [read(1), earlier], mode="a")
                elif polls == 4:
                    live_alert, = map(json.loads, live_stream.getvalue().splitlines())
                    self.assertEqual((earlier["utc"], earlier["remote"]),
                                     (live_alert["condition_utc"], live_alert["target"]))
                    (directory / "done").touch()

            with patch("monitor.datetime") as clock, patch("monitor.time.sleep", side_effect=after_poll):
                clock.now.side_effect = [T0 + timedelta(seconds=seconds) for seconds in (3, 4, 5, 6, 7)]
                follow(directory, live)
            follow(directory, replay, once=True)
            live_alert, = map(json.loads, live_stream.getvalue().splitlines())
            replay_alert, = map(json.loads, replay_stream.getvalue().splitlines())
            fields = ("rule", "condition_utc", "target", "remote")
            self.assertEqual(tuple(replay_alert[key] for key in fields), tuple(live_alert[key] for key in fields))
            summary, = load_json(live_path)["alerts"]
            self.assertEqual({earlier["remote"]: 1, later["remote"]: 1}, summary["bytes_by_target"])

    def test_follow_late_read_within_grace_and_replay_agree(self):
        self.check_late_read(delay=1)

    def test_follow_late_read_after_grace_does_not_backfill(self):
        self.check_late_read(delay=3)

    def check_late_read(self, delay):
        within_grace = delay == 1
        config = load_json(ROOT / "config" / "rules.json")
        paths = SensitivePaths(load_json(ROOT / "config" / "sensitive.json"))
        with scratch() as directory:
            events = directory / "events.jsonl"
            write_rows(events, [send(2)])
            stream = io.StringIO()
            summary_path = directory / "summary.json"
            detector = Detector(Targets([]), config, [], Alerts(stream, summary_path), paths)
            polls = 0

            def after_poll(_):
                nonlocal polls
                polls += 1
                if polls == 1:
                    self.assertEqual("", stream.getvalue())
                    rows = [read(1), send(3)] if within_grace else [read(1)]
                    write_rows(events, rows, mode="a")
                elif polls == 3:
                    self.assertEqual(within_grace, bool(stream.getvalue()))
                    (directory / "done").touch()

            with patch("monitor.datetime") as clock, patch("monitor.time.sleep", side_effect=after_poll):
                clock.now.side_effect = [T0 + timedelta(seconds=seconds) for seconds in (2, 2 + delay, 6, 7)]
                follow(directory, detector)
            alerts = stream.getvalue().splitlines()
            if not within_grace:
                self.assertEqual([], alerts)
                return

            alert, = map(json.loads, alerts)
            self.assertEqual(("R5", send(2)["utc"], read(1)["utc"]),
                             (alert["rule"], alert["condition_utc"], alert["first_read_utc"]))
            summary, = load_json(summary_path)["alerts"]
            self.assertEqual((2, 2), (summary["count"], summary["bytes_total"]))

            replay_stream = io.StringIO()
            replay_path = directory / "replay.json"
            replay_detector = Detector(Targets([]), config, [], Alerts(replay_stream, replay_path), paths)
            follow(directory, replay_detector, once=True)
            replay = json.loads(replay_stream.getvalue())
            for field in ("rule", "proc", "file_path", "first_read_utc", "condition_utc", "note", "bytes"):
                self.assertEqual(alert[field], replay[field])
            replay_summary, = load_json(replay_path)["alerts"]
            self.assertEqual(summary["bytes_by_target"], replay_summary["bytes_by_target"])

    def test_follow_writes_before_done_with_event_time_and_once_agrees(self):
        with scratch() as directory:
            command = [sys.executable, "-B", str(ROOT / "rules" / "monitor.py"), "--collector-out", str(directory),
                       "--targets", str(ROOT / "config" / "targets.json"), "--config", str(ROOT / "config" / "rules.json")]
            live = directory / "live"
            process = subprocess.Popen(command + ["--out", str(live)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                started = time.monotonic()
                while not (live / "alerts-summary.json").is_file() and time.monotonic() - started < 5:
                    time.sleep(0.05)
                self.assertTrue((live / "alerts-summary.json").is_file())
                clock = datetime.now(timezone.utc) - timedelta(milliseconds=10)
                start = clock.replace(second=clock.second // 10 * 10, microsecond=0)
                listener = window(0, exe="mihomo.exe", remote="127.0.0.1:51500", local_port=18080,
                                  local_recv_addresses=["127.0.0.1"], recv_bytes=1,
                                  window_start=(start - timedelta(seconds=20)).isoformat(),
                                  window_end=(start - timedelta(seconds=10)).isoformat())
                write_rows(directory / "windows.jsonl", [listener])
                remotes = {PROC: REMOTE, "boot:43:1": "127.0.0.1:7890", "boot:44:1": "127.0.0.1:18080"}
                write_rows(directory / "events.jsonl", [row for proc, remote in remotes.items() for row in (
                    read(-0.5, clock=clock, proc=proc), send(0, clock=clock, proc=proc, remote=remote))])
                rows = []
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    rows = list(JsonlTail(live / "alerts.jsonl").read())
                    if len(rows) >= len(remotes):
                        break
                    time.sleep(0.05)
                self.assertEqual(len(remotes), len(rows))
                self.assertEqual(remotes, {alert["proc"]: alert["remote"] for alert in rows})
                for alert in rows:
                    with self.subTest(remote=alert["remote"]):
                        self.assertEqual(("R5", clock.isoformat()), (alert["rule"], alert["condition_utc"]))
                        self.assertTrue(0 <= alert["latency_ms"] <= 10000, alert)
                (directory / "done").touch()
                _, error = process.communicate(timeout=5)
                self.assertEqual(0, process.returncode, error.decode(errors="replace"))
            finally:
                if process.poll() is None:
                    process.kill()
                process.communicate(timeout=5)
            offline = directory / "offline"
            subprocess.run(command + ["--out", str(offline), "--once"], check=True, timeout=10)
            replays = {alert["proc"]: alert for alert in JsonlTail(offline / "alerts.jsonl").read()}
            self.assertEqual(remotes.keys(), replays.keys())
            for alert in rows:
                for field in ("rule", "proc", "file_path", "first_read_utc", "condition_utc", "note", "target_source"):
                    self.assertEqual(alert[field], replays[alert["proc"]][field])


class AcceptanceTargetsTests(unittest.TestCase):
    def test_run_p2a_generated_target_loads(self):
        shell = shutil.which("powershell") or shutil.which("pwsh")
        if shell is None:
            self.skipTest("PowerShell is required to evaluate the acceptance script's target definition")
        # Evaluate only the target function. The script entry point starts ETW and needs a real receiver.
        result = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", """
            $ErrorActionPreference = 'Stop'
            [Console]::OutputEncoding = [Text.Encoding]::UTF8
            $path = Join-Path (Get-Location) 'scripts/run-p2a.ps1'
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
            $definition = $ast.Find({param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -eq 'New-P2aTarget'}, $false)
            . ([scriptblock]::Create($definition.Extent.Text))
            ConvertTo-Json -InputObject @(New-P2aTarget '192.0.2.10') -Compress
        """], cwd=ROOT, capture_output=True, check=True, encoding="utf-8-sig", timeout=10)
        records = json.loads(result.stdout)
        entry, = records
        sample = load_json(ROOT / "config" / "targets.json")[0]
        self.assertEqual((sample.keys() - {"host"}) | {"cidr"}, entry.keys())
        self.assertEqual("192.0.2.10/32", entry["cidr"])
        self.assertEqual("approved_relay", Targets(records).match("Codex CLI", [], parse_ip("192.0.2.10"), T0).category)
