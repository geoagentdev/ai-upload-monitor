"""Follow collector JSONL output without requiring administrative privileges."""

import argparse
import json
import os
import sqlite3
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from itertools import groupby
from pathlib import Path

from detector import Alerts, Detector
from sensitive import SensitivePaths
from storage import DEFAULT_RETENTION, Storage, StoredTail, allowed_records, json_text, retention_days, source_path, timestamp
from targets import SniCandidates, Targets, utc


ROOT = Path(__file__).resolve().parent.parent
FOLLOW_INTERVAL = 0.25


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def load_alert_summary(path):
    # Windows 上，读者也可能在写者原子替换汇总的短暂间隙遇到权限冲突。
    for attempt in range(4):
        try:
            return load_json(path)
        except PermissionError:
            if attempt == 3:
                raise
            time.sleep(0.02)


class JsonlTail:
    def __init__(self, path):
        self.path = path
        self.offset = 0

    def read(self, require_complete=False):
        try:
            stream = self.path.open("rb")
        except FileNotFoundError:
            return
        with stream:
            limit = os.fstat(stream.fileno()).st_size
            if limit < self.offset:
                raise ValueError(f"采集文件被截断 {self.path}")
            stream.seek(self.offset)
            while self.offset < limit:
                line = stream.readline(limit - self.offset)
                if not line.endswith(b"\n"):
                    if require_complete:
                        raise ValueError(f"JSONL 结束时仍有半行 {self.path} 字节 {self.offset}")
                    break
                if line.strip():
                    try:
                        row = json.loads(line)
                    except ValueError as exc:
                        raise ValueError(f"JSONL 格式错误 {self.path} 字节 {self.offset}") from exc
                    yield row
                self.offset += len(line)


class AlertFile:
    """An append log whose P2b records can be promoted atomically in place."""

    def __init__(self, path, *, reset=True):
        self.path = path
        if reset:
            self.path.write_text("", encoding="utf-8")

    def write(self, line):
        with self.path.open("a", encoding="utf-8", newline="\n") as stream:
            stream.write(line)

    def flush(self):
        pass  # write closes and flushes before returning

    def replace_alert(self, alert_id, replacement):
        temp = self.path.with_suffix(".tmp")
        with self.path.open(encoding="utf-8") as original, temp.open("w", encoding="utf-8", newline="\n") as revised:
            for line in original:
                if json.loads(line).get("alert_id") == alert_id:
                    line = json.dumps(replacement, ensure_ascii=False) + "\n"
                revised.write(line)
        self.replace_file(temp)

    def restore(self, details):
        temp = self.path.with_suffix(".tmp")
        with temp.open("w", encoding="utf-8", newline="\n") as stream:
            for detail in details:
                stream.write(json.dumps(detail, ensure_ascii=False) + "\n")
        self.replace_file(temp)

    def replace_file(self, temp):
        for attempt in range(4):
            try:
                os.replace(temp, self.path)
                return
            except PermissionError:
                if attempt == 3:
                    raise
                time.sleep(0.02)


PHASES = ("events", "proxy", "windows", "events", "proxy", "health")
INPUT_NAMES = set(PHASES) | {"sni"}


def poll_inputs(phase):
    # The sidecar is replayed in the same stored phase as ordinary events.
    return ("sni", "events") if phase == 0 else (PHASES[phase],)


def evaluate_poll(detector, read, now, final, *, snapshot=False):
    # Discard expired sends before a late row can append to the same key.
    detector.expire_deferred_loopback(now)
    detector.observe_events(read(0))
    detector.observe_proxy(read(1))
    # Keep the existing batch granularity for R3. R1/R2 use every row
    # read before settle_targets, regardless of its collector batch.
    for (end, late), batch in groupby(read(2), lambda row: (utc(row["window_end"]), bool(row.get("late")))):
        if late:
            for row in batch:
                detector.window(end, [row])
        else:
            detector.window(end, batch)
    # The collector flushes events before windows. Catch up between flushes.
    detector.observe_events(read(3))
    detector.observe_proxy(read(4))
    for row in read(5):
        detector.health(row)
    detector.settle_targets(None if final else now)
    if detector.sensitive is not None:
        detector.sensitive.settle(now, final)
    guard = detector.netguard
    if snapshot:
        # A partial --once replay can resume with historical events from the same
        # activity period. Use their clock for the correlation expiry in this poll.
        latest = max((item[0] for item in guard.pending), default=None)
        if latest is not None:
            guard.settle(latest + timedelta(seconds=2), final)
    else:
        guard.settle(now, final)


def follow(source, detector, once=False):
    tails = {name: JsonlTail(source / (name + ".jsonl")) for name in INPUT_NAMES}
    while True:
        done = (source / "done").is_file()
        final = once or done
        def read(phase):
            for name in poll_inputs(phase):
                if name == "sni" and not (source / "sni.jsonl").is_file():
                    continue
                for row in tails[name].read(require_complete=done):
                    if name != "sni" or row.get("type") == "sni":
                        yield row

        evaluate_poll(detector, read, datetime.now(timezone.utc), final)
        if final:
            return
        time.sleep(FOLLOW_INTERVAL)


class SqliteCapture:
    def __init__(self, source, output, store, detector_factory, days):
        self.source = source
        self.source_key = source_path(source)
        self.output = output
        self.store = store
        self.db = store.connection
        self.detector_factory = detector_factory
        self.days = days
        self.tails = {name: StoredTail(source / (name + ".jsonl"), self.db) for name in INPUT_NAMES}
        self.session = None
        self.run = {}
        self.run_signature = None
        self.next_health_check = datetime.min.replace(tzinfo=timezone.utc)

    def refresh_run(self):
        path = self.source / "run.json"
        try:
            info = path.stat()
        except FileNotFoundError:
            return
        signature = (info.st_ino, info.st_size, info.st_mtime_ns)
        if signature != self.run_signature:
            try:
                self.run = load_json(path)
            except (FileNotFoundError, json.JSONDecodeError):
                # The collector writes this small file before it marks itself ready.
                return
            self.run_signature = signature

    def batches(self):
        return self.db.execute("SELECT * FROM ingest_batches WHERE source=? AND session=? ORDER BY id",
                               (self.source_key, self.session))

    def save_batch(self, now, final, snapshot):
        return self.db.execute("""
            INSERT INTO ingest_batches (source, session, poll_utc, final, snapshot) VALUES (?, ?, ?, ?, ?)
            """, (self.source_key, self.session, timestamp(now), final, snapshot)).lastrowid

    def open_session(self, session):
        self.session = session
        namespace = uuid.uuid5(uuid.NAMESPACE_URL, json_text((self.source_key, session)))
        stream = AlertFile(self.output / "alerts.jsonl", reset=False)

        def created_at(alert_id):
            row = self.db.execute("SELECT created_utc FROM alerts WHERE alert_id=?", (alert_id,)).fetchone()
            return utc(row[0]) if row else None

        alerts = Alerts(stream, self.output / "alerts-summary.json", replaying=True, created_at=created_at,
                        make_id=lambda key: uuid.uuid5(namespace, json_text(key)).hex,
                        on_record=lambda detail: self.store.upsert_alert(detail, source=self.source_key, session=session))
        self.detector = self.detector_factory(self.run, alerts)
        # Rebuild the rule context from committed rows, preserving poll ordering and settle deadlines.
        for batch in self.batches():
            phases = [[] for _ in PHASES]
            for row in self.db.execute("SELECT phase, raw_json FROM input_records WHERE batch_id=? ORDER BY phase, id",
                                       (batch["id"],)):
                phases[row["phase"]].append(json.loads(row["raw_json"]))
            self.detector.targets.local = Targets(allowed_records(self.db, batch["poll_utc"])).entries
            evaluate_poll(self.detector, phases.__getitem__, utc(batch["poll_utc"]), bool(batch["final"]),
                          snapshot=bool(batch["snapshot"]))

        stored = self.db.execute("""
            SELECT alert_id, detail_json, summary_json FROM alerts WHERE source=? AND session_id=? ORDER BY rowid
            """, (self.source_key, session))
        # SQLite is authoritative on recovery if the process died during a JSONL write.
        entries = {entry["alert_id"]: entry for entry in alerts.entries}
        alerts.entries[:] = []
        self.saved_summaries = {}
        def restore_details():
            for row in stored:
                detail = json.loads(row["detail_json"])
                summary = json.loads(row["summary_json"]) or Alerts.fact_summary(detail)
                entry = entries.get(row["alert_id"], summary)
                entry.update(summary)
                alerts.entries.append(entry)
                self.saved_summaries[row["alert_id"]] = row["summary_json"]
                yield detail

        stream.restore(restore_details())
        alerts.replaying = False
        alerts.save()
        self.window_context = {}
        latest = self.db.execute("""
            SELECT MAX(w.window_end) FROM net_windows w JOIN input_records i ON i.id=w.record_id
            JOIN ingest_batches b ON b.id=i.batch_id WHERE b.source=? AND b.session=?
            """, (self.source_key, session)).fetchone()[0]
        if latest:
            for row in self.db.execute("""
                SELECT w.record_id, w.raw_json FROM net_windows w JOIN input_records i ON i.id=w.record_id
                JOIN ingest_batches b ON b.id=i.batch_id WHERE b.source=? AND b.session=? AND w.window_end>=?
                """, (self.source_key, session, timestamp(utc(latest) - self.target_lookback()))):
                self.window_context[row["record_id"]] = json.loads(row["raw_json"])

    def target_lookback(self):
        return self.detector.settle + timedelta(seconds=2 * self.run.get("window_seconds", 10))

    def enrich_windows(self, new_windows):
        self.window_context.update(new_windows)
        if not self.window_context:
            return
        cutoff = max(utc(row["window_end"]) for row in self.window_context.values()) - self.target_lookback()
        for record_id, row in self.window_context.items():
            end = utc(row["window_end"])
            detail = self.detector.details(row, end, end + self.detector.settle)
            self.store.update_window_target(record_id, detail)
        self.window_context = {key: row for key, row in self.window_context.items() if utc(row["window_end"]) >= cutoff}

    def settling_state(self):
        # Retain idle polls only when they advance pending decisions or correlation state.
        detector = self.detector
        guard = detector.netguard
        sensitive = detector.sensitive
        return (len(detector.pending_targets), len(detector.deferred_loopback), len(guard.pending), len(guard.routes),
                len(guard.direct), sum(len(items) for rules in guard.recent.values() for items in rules.values()),
                len(sensitive.awaiting_reads) if sensitive else 0, len(sensitive.pending) if sensitive else 0)

    def health_state(self, now, done):
        start = self.run.get("start_utc")
        if not start:
            return
        def state(status, at, reason=None):
            key = json_text((self.source_key, self.session, status, timestamp(at)))
            self.store.record_health(self.source_key, self.session, self.run,
                                     dict(status=status, utc=timestamp(at), reason=reason,
                                          window_seconds=self.run.get("window_seconds", 10)), state_key=key)

        # Keep the original start label even if older sessions are pruned later.
        started = self.db.execute("""
            SELECT 1 FROM health_records WHERE source=? AND session_id=? AND status IN ('started','restarted') LIMIT 1
            """, (self.source_key, self.session)).fetchone()
        if not started:
            previous = self.db.execute("""
                SELECT 1 FROM health_records WHERE source=? AND session_id<>? AND status IN ('started','restarted') LIMIT 1
                """, (self.source_key, self.session)).fetchone()
            state("restarted" if previous else "started", start)
            if self.run.get("mode") == "estats":
                state("disabled", start, "ETW 未启用")
        if done:
            stop = self.source / "stopped.json"
            at = utc(load_json(stop)) if stop.is_file() else datetime.fromtimestamp(
                (self.source / "done").stat().st_mtime, timezone.utc)
            if at >= utc(start):
                state("stopped", at)
            return
        if utc(start) > now:
            return
        beat = self.db.execute("""
            SELECT MAX(utc) FROM health_records WHERE source=? AND session_id=? AND record_id IS NOT NULL AND late=0
            """, (self.source_key, self.session)).fetchone()[0]
        deadline = max(utc(start), utc(beat) if beat else utc(start)) + timedelta(seconds=3 * self.run.get("window_seconds", 10))
        if now > deadline:
            state("interrupted", deadline, "采集心跳超时")

    def poll(self, now, done, final):
        self.detector.targets.local = Targets(allowed_records(self.db, timestamp(now))).entries
        batch = None
        new_windows = {}
        file_records = []
        sni_times = set()
        enrich = False
        snapshot = final and not done

        def read(phase):
            for name in poll_inputs(phase):
                yield from read_tail(phase, name)

        def read_tail(phase, name):
            nonlocal batch, enrich
            tail = self.tails[name]
            for generation, offset, row, raw_json in tail.read(require_complete=done):
                if name == "sni" and row.get("type") != "sni":
                    continue
                kind = row["type"] if name in ("events", "sni") else name
                if kind == "sni":
                    record = SniCandidates.record(row)
                    if record is None:
                        continue
                    peer, entry = record
                if batch is None:
                    batch = self.save_batch(now, final, snapshot)
                at = timestamp(row.get("window_end") or row.get("utc") or now)
                key = self.store.record_input(batch, phase, tail.key, generation, offset, kind, at, row,
                                              raw_json=raw_json)
                if key is None:
                    continue
                if kind == "sni":
                    sni_times.add((timestamp(entry[0]), *peer))
                elif name == "events":
                    sensitive = self.detector.sensitive
                    self.store.record_event(key, at, row, sensitive.paths if sensitive else None, file_records)
                    if len(file_records) >= 512:
                        self.store.record_files(file_records)
                    enrich |= kind == "dns" or (kind == "net" and row.get("direction") == "recv")
                elif name == "windows":
                    self.store.record_window(key, row, self.run.get("mode"), self.detector.proxies)
                    new_windows[key] = row
                elif name == "health":
                    self.store.record_health(self.source_key, self.session, self.run, row, record_id=key)
                else:
                    enrich = True
                yield row

        before = self.settling_state()
        alerts = self.detector.alerts
        revision = alerts.summary_revision
        evaluate_poll(self.detector, read, now, final, snapshot=snapshot)
        if file_records:
            self.store.record_files(file_records)
        if batch is None and self.settling_state() != before:
            self.save_batch(now, final, snapshot)
        for at, ip, port in sni_times:
            for row in self.store.windows_at_peer(self.source_key, self.session, at, ip, port):
                if row["record_id"] not in new_windows:
                    new_windows[row["record_id"]] = json.loads(row["raw_json"])
        if new_windows or enrich:
            self.enrich_windows(new_windows)
        if alerts.summary_revision != revision:
            for summary in alerts.entries:
                key = summary["alert_id"]
                encoded = json_text(summary)
                if self.saved_summaries.get(key) != encoded:
                    self.store.update_alert_summary(summary, now)
                    self.saved_summaries[key] = encoded
        if final or now >= self.next_health_check:
            self.health_state(now, done)
            self.next_health_check = now + timedelta(seconds=1)

    def follow(self, once):
        self.store.prune_older_than(self.days)
        day = None
        while True:
            self.refresh_run()
            session = timestamp(self.run.get("start_utc")) or "legacy"
            if session != self.session:
                with self.store.transaction():
                    self.open_session(session)
                self.next_health_check = datetime.min.replace(tzinfo=timezone.utc)
            done = (self.source / "done").is_file()
            final = once or done
            now = datetime.now(timezone.utc)
            if (final or any(tail.changed() for tail in self.tails.values()) or any(self.settling_state())
                    or (self.run.get("start_utc") and now >= self.next_health_check)):
                with self.store.transaction():
                    self.poll(now, done, final)
            if day != now.date() or final:
                self.store.prune_older_than(self.days, now=now)
                day = now.date()
            if final:
                return
            time.sleep(FOLLOW_INTERVAL)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collector-out", required=True, type=Path)
    parser.add_argument("--targets", required=True, type=Path)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--sensitive", default=ROOT / "config" / "sensitive.json", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true")
    mode.add_argument("--follow", dest="once", action="store_false")
    parser.set_defaults(once=False)
    database = parser.add_mutually_exclusive_group()
    database.add_argument("--db", type=Path, help="SQLite 路径，默认 <out>/monitor.db")
    database.add_argument("--no-db", action="store_true", help="只读取和输出 JSONL")
    parser.add_argument("--retention-days", type=int, help="SQLite 保留天数，默认 30")
    options = parser.parse_args(argv)
    try:
        targets = Targets(load_json(options.targets))
        config = load_json(options.config)
        proxies = load_json(ROOT / "config" / "proxies.json")
        options.out.mkdir(parents=True, exist_ok=True)

        def detector_factory(run, alerts):
            sensitive = SensitivePaths(load_json(options.sensitive)) if run.get("file_events", True) else None
            return Detector(targets, config, proxies, alerts, sensitive, run.get("window_seconds", 10))

        if options.no_db:
            run_path = options.collector_out / "run.json"
            run = load_json(run_path) if run_path.is_file() else {}
            stream = AlertFile(options.out / "alerts.jsonl")
            alerts = Alerts(stream, options.out / "alerts-summary.json", replaying=True)
            detector = detector_factory(run, alerts)
            alerts.replaying = False
            alerts.save()
            follow(options.collector_out, detector, options.once)
        else:
            days = options.retention_days if options.retention_days is not None else config.get("retention_days", DEFAULT_RETENTION)
            days = retention_days(days)
            path = (options.db or options.out / "monitor.db").resolve()
            inputs = [options.collector_out / (name + ".jsonl") for name in INPUT_NAMES]
            outputs = [options.out / name for name in ("alerts.jsonl", "alerts-summary.json")]
            if path in {item.resolve() for item in inputs + outputs}:
                raise ValueError(f"SQLite 路径与 JSONL 输入或告警输出冲突 {path}")
            with Storage(path) as store:
                SqliteCapture(options.collector_out, options.out, store, detector_factory, days).follow(options.once)
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
        print(f"规则端失败 {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
