"""SQLite storage for collector data, alert summaries and dispositions."""

import ctypes
import hashlib
import json
import logging
import ntpath
import os
import sqlite3
import tempfile
from contextlib import closing, contextmanager
from ctypes import wintypes
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

from content_fingerprint import CONTENT_MATCH, sanitize_content_event
from netguard import R6_TYPES, SYSTEM_CREATED, UNKNOWN
from targets import PROXY_RECORD, PROXY_UNKNOWN, SNI, endpoint_port, exe_name, remote_ip, utc


DEFAULT_RETENTION = 30
BUSY_TIMEOUT = 5000
LOG = logging.getLogger(__name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS ingest_offsets (
    path TEXT PRIMARY KEY, offset INTEGER NOT NULL, generation INTEGER NOT NULL,
    file_id TEXT NOT NULL, size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL,
    head_hash TEXT NOT NULL, tail_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ingest_batches (
    id INTEGER PRIMARY KEY, source TEXT NOT NULL, session TEXT NOT NULL,
    poll_utc TEXT NOT NULL, final INTEGER NOT NULL, snapshot INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS batches_session ON ingest_batches (source, session, id);
CREATE TABLE IF NOT EXISTS input_records (
    id INTEGER PRIMARY KEY, path TEXT NOT NULL, generation INTEGER NOT NULL,
    byte_offset INTEGER NOT NULL, batch_id INTEGER NOT NULL REFERENCES ingest_batches(id),
    phase INTEGER NOT NULL, kind TEXT NOT NULL, utc TEXT NOT NULL,
    instance_id TEXT, tool TEXT, raw_json TEXT NOT NULL,
    UNIQUE (path, generation, byte_offset)
);
CREATE INDEX IF NOT EXISTS input_time ON input_records (utc);
CREATE INDEX IF NOT EXISTS input_batch ON input_records (batch_id, phase, id);
CREATE TABLE IF NOT EXISTS processes (
    instance_id TEXT PRIMARY KEY, pid INTEGER, tool TEXT, exe TEXT, exe_path TEXT,
    elevated INTEGER, tracked INTEGER, parent_instance_id TEXT, parent_pid INTEGER,
    start_utc TEXT, exit_utc TEXT, last_seen_utc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS process_time ON processes (last_seen_utc);
CREATE TABLE IF NOT EXISTS net_windows (
    record_id INTEGER PRIMARY KEY REFERENCES input_records(id) ON DELETE CASCADE,
    instance_id TEXT, tool TEXT, mode TEXT, tracked INTEGER NOT NULL, is_proxy INTEGER NOT NULL,
    window_start TEXT NOT NULL, window_end TEXT NOT NULL, direction TEXT NOT NULL,
    protocol TEXT, remote_ip TEXT, remote_port INTEGER, local_port INTEGER,
    candidate_domains_json TEXT NOT NULL DEFAULT '[]', target TEXT, target_source TEXT,
    target_category TEXT, proxy_target TEXT, proxy_target_unknown INTEGER NOT NULL DEFAULT 0,
    sent_bytes INTEGER NOT NULL, recv_bytes INTEGER NOT NULL, late INTEGER NOT NULL,
    raw_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS window_totals ON net_windows (mode, window_start, tool);
CREATE INDEX IF NOT EXISTS window_sni ON net_windows (remote_ip, remote_port, window_start);
CREATE TABLE IF NOT EXISTS file_events (
    record_id INTEGER PRIMARY KEY REFERENCES input_records(id) ON DELETE CASCADE,
    utc TEXT NOT NULL, kind TEXT NOT NULL, instance_id TEXT, tool TEXT,
    path TEXT, read_bytes INTEGER, sensitive INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS netguard_events (
    record_id INTEGER PRIMARY KEY REFERENCES input_records(id) ON DELETE CASCADE,
    utc TEXT NOT NULL, kind TEXT NOT NULL, instance_id TEXT, tool TEXT,
    operation TEXT, object TEXT, before_json TEXT, after_json TEXT, attribution TEXT,
    modifying_application TEXT, modifying_user TEXT,
    system_created INTEGER NOT NULL, attribution_unknown INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS health_records (
    id INTEGER PRIMARY KEY, record_id INTEGER UNIQUE REFERENCES input_records(id) ON DELETE CASCADE,
    source TEXT NOT NULL, session_id TEXT NOT NULL, session_start_utc TEXT,
    etw_session TEXT, boot_id TEXT, mode TEXT, utc TEXT NOT NULL, window_start TEXT,
    status TEXT NOT NULL, reason TEXT, state_key TEXT UNIQUE,
    etw_events_lost INTEGER, etw_buffers_lost INTEGER, queue_dropped INTEGER,
    collector_gap INTEGER, late INTEGER, raw_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS health_time ON health_records (utc);
CREATE INDEX IF NOT EXISTS health_session ON health_records (source, session_id, utc);
CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY, rule TEXT NOT NULL, priority TEXT, evidence TEXT,
    tool TEXT, instance_id TEXT, source TEXT, session_id TEXT,
    summary_json TEXT NOT NULL, detail_json TEXT NOT NULL,
    created_utc TEXT NOT NULL, updated_utc TEXT NOT NULL, condition_utc TEXT NOT NULL,
    activity_utc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS alert_time ON alerts (activity_utc);
CREATE INDEX IF NOT EXISTS alert_session ON alerts (source, session_id);
CREATE INDEX IF NOT EXISTS alert_recent ON alerts (updated_utc);
CREATE TABLE IF NOT EXISTS capture_revision (
    id INTEGER PRIMARY KEY CHECK (id=1), revision INTEGER NOT NULL
);
INSERT OR IGNORE INTO capture_revision VALUES (1, 0);
CREATE TABLE IF NOT EXISTS block_logs (
    event_id TEXT PRIMARY KEY, utc TEXT NOT NULL, action TEXT NOT NULL,
    target TEXT NOT NULL, reason TEXT NOT NULL, rule_name TEXT NOT NULL,
    effective INTEGER NOT NULL CHECK (effective IN (0,1)), expires_at TEXT,
    program TEXT, source_id TEXT, wfp_filters_json TEXT, wfp_audit_json TEXT
);
CREATE INDEX IF NOT EXISTS block_time ON block_logs (utc);
CREATE TABLE IF NOT EXISTS allowed_targets (
    tool TEXT NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('host','cidr')),
    target TEXT NOT NULL, confirmed_at TEXT NOT NULL,
    PRIMARY KEY (tool, kind, target)
);
"""

BLOCK_FIELDS = ("utc", "action", "target", "reason", "rule_name", "effective", "expires_at", "program")
BLOCK_HEADERS = ("UTC", "动作", "目标", "原因", "规则", "生效", "过期 UTC", "程序")


def json_text(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def timestamp(value):
    if isinstance(value, str):
        value = utc(value)
    if value is None:
        return None
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")


def utc_day(day):
    start = datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    if start.date().isoformat() != day:
        raise ValueError("日期须为 YYYY-MM-DD")
    return timestamp(start), timestamp(start + timedelta(days=1))


def retention_days(value):
    if type(value) is not int or value <= 0:
        raise ValueError("SQLite 保留天数必须为正整数")
    return value


class DatabaseACL:
    """Apply a protected DACL containing exactly one explicit user grant."""

    def __init__(self, *, inherit=False):
        self._dacl = None
        self._set_security = None
        self._inherit = inherit

    def _prepare_windows_dacl(self):
        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        pointer = ctypes.c_void_p
        dword = wintypes.DWORD
        get_process = kernel.GetCurrentProcess
        get_process.argtypes = ()
        get_process.restype = wintypes.HANDLE
        open_token = advapi.OpenProcessToken
        open_token.argtypes = (wintypes.HANDLE, dword, ctypes.POINTER(wintypes.HANDLE))
        get_token_info = advapi.GetTokenInformation
        get_token_info.argtypes = (wintypes.HANDLE, ctypes.c_int, pointer, dword, ctypes.POINTER(dword))
        close_handle = kernel.CloseHandle
        close_handle.argtypes = (wintypes.HANDLE,)

        token_query = 0x0008
        token_user = 1
        error_insufficient_buffer = 122
        token = wintypes.HANDLE()
        if not open_token(get_process(), token_query, ctypes.byref(token)):
            raise ctypes.WinError()
        try:
            size = dword()
            get_token_info(token, token_user, None, 0, ctypes.byref(size))
            if ctypes.get_last_error() != error_insufficient_buffer or not size.value:
                raise ctypes.WinError()
            user = ctypes.create_string_buffer(size.value)
            if not get_token_info(token, token_user, user, size, ctypes.byref(size)):
                raise ctypes.WinError()
        finally:
            close_handle(token)

        # The first member of TOKEN_USER is the SID pointer into the returned buffer.
        sid = pointer.from_buffer(user)
        get_sid_length = advapi.GetLengthSid
        get_sid_length.argtypes = (pointer,)
        get_sid_length.restype = dword
        initialize_acl = advapi.InitializeAcl
        initialize_acl.argtypes = (pointer, dword, dword)
        add_allowed_ace = advapi.AddAccessAllowedAceEx
        add_allowed_ace.argtypes = (pointer, dword, dword, dword, pointer)
        acl_revision = 2
        file_all_access = 0x001F01FF
        # The ACL header and the fixed part of ACCESS_ALLOWED_ACE are 8 bytes each.
        dacl = ctypes.create_string_buffer(8 + 8 + get_sid_length(sid))
        if not initialize_acl(dacl, len(dacl), acl_revision):
            raise ctypes.WinError()
        inheritance = 0x03 if self._inherit else 0  # OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
        if not add_allowed_ace(dacl, acl_revision, inheritance, file_all_access, sid):
            raise ctypes.WinError()

        set_security = advapi.SetNamedSecurityInfoW
        set_security.argtypes = (wintypes.LPWSTR, ctypes.c_int, dword, pointer, pointer, pointer, pointer)
        set_security.restype = dword
        self._set_security = set_security
        self._dacl = dacl

    def protect(self, path, *, strict=False):
        try:
            if os.name != "nt":
                path.chmod(0o700 if self._inherit else 0o600)
                return
            if self._dacl is None:
                self._prepare_windows_dacl()
            se_file_object = 1
            dacl_security_information = 0x00000004
            protected_dacl_security_information = 0x80000000
            flags = dacl_security_information | protected_dacl_security_information
            error = self._set_security(str(path), se_file_object, flags, None, None, self._dacl, None)
            if error:
                raise ctypes.WinError(error)
        except (OSError, ValueError) as exc:
            if strict:
                raise
            LOG.warning("SQLite 文件 ACL 设置失败 %s：%s", path, exc)


def write_private_text(path, text, *, acl=None):
    """Protect a blank temporary file before writing, then publish by replacement."""
    path = Path(path)
    acl = DatabaseACL() if acl is None else acl
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".report-", delete=False) as stream:
        temporary = Path(stream.name)
    try:
        acl.protect(temporary, strict=True)
        temporary.write_text(text, encoding="utf-8")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


class Storage:
    def __init__(self, path, *, acl=None, strict_acl=False):
        self.path = Path(path).resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.is_file():
            with self.path.open("rb") as stream:
                header = stream.read(16)
            if header and header != b"SQLite format 3\x00":
                raise ValueError(f"不是 SQLite 数据库 {self.path}")
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600)
        os.close(fd)
        self.acl = DatabaseACL() if acl is None else acl
        self.strict_acl = strict_acl
        self.protect(self.path)
        self.companions = [Path(str(self.path) + suffix) for suffix in ("-wal", "-shm")]
        self.protected = {}
        self.protect_companions()
        self.connection = sqlite3.connect(self.path, timeout=BUSY_TIMEOUT / 1000)
        self.connection.row_factory = sqlite3.Row
        try:
            db = self.connection
            db.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT}")
            if db.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
                raise sqlite3.OperationalError("无法开启 SQLite WAL")
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA secure_delete=ON")
            self.protect_companions()
            db.executescript(SCHEMA)
            # Existing P5a databases have the original ten columns.
            with db:
                db.execute("BEGIN IMMEDIATE")
                fields = {row["name"] for row in db.execute("PRAGMA table_info(block_logs)")}
                for field in ("wfp_filters_json", "wfp_audit_json"):
                    if field not in fields:
                        db.execute(f"ALTER TABLE block_logs ADD COLUMN {field} TEXT")
            self.protect_companions()
            self.version = self.capture_revision()
        except BaseException:
            self.connection.close()
            raise

    def protect(self, path):
        if self.strict_acl:
            self.acl.protect(path, strict=True)
        else:
            self.acl.protect(path)

    def capture_revision(self):
        return self.connection.execute("SELECT revision FROM capture_revision WHERE id=1").fetchone()[0]

    def protect_companions(self):
        for path in self.companions:
            try:
                info = path.stat()
            except FileNotFoundError:
                self.protected.pop(path, None)
                continue
            identity = (info.st_dev, info.st_ino)
            if self.protected.get(path) != identity:
                self.protect(path)
                self.protected[path] = identity

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.connection.close()

    @contextmanager
    def transaction(self):
        with self.connection:
            self.connection.execute("BEGIN IMMEDIATE")
            if self.capture_revision() != self.version:
                raise sqlite3.OperationalError("数据库已由另一连接写入，请只运行一个规则端写入进程")
            self.protect_companions()
            yield
            self.connection.execute("UPDATE capture_revision SET revision=revision+1 WHERE id=1")
        self.version += 1

    def prune_older_than(self, days=DEFAULT_RETENTION, *, now=None):
        now = datetime.now(timezone.utc) if now is None else now
        cutoff = timestamp(now - timedelta(days=retention_days(days)))
        with self.transaction():
            for table, field in (("input_records", "utc"), ("processes", "last_seen_utc"),
                                 ("health_records", "utc"), ("alerts", "activity_utc"), ("block_logs", "utc")):
                self.connection.execute(f"DELETE FROM {table} WHERE {field} < ?", (cutoff,))
            self.connection.execute("""
                DELETE FROM ingest_batches WHERE poll_utc < ? AND NOT EXISTS (
                    SELECT 1 FROM input_records WHERE batch_id = ingest_batches.id
                )
                """, (cutoff,))

    def upsert_alert(self, detail, summary=None, *, source=None, session=None):
        written = timestamp(detail["written_utc"])
        created = timestamp(detail.get("first_written_utc") or written)
        condition = timestamp(detail["condition_utc"])
        activity = timestamp((summary or {}).get("last_condition_utc")) or condition
        self.connection.execute("""
            INSERT INTO alerts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(alert_id) DO UPDATE SET rule=excluded.rule, priority=excluded.priority,
                evidence=excluded.evidence, tool=excluded.tool, instance_id=excluded.instance_id,
                summary_json=CASE WHEN ? THEN excluded.summary_json ELSE alerts.summary_json END,
                detail_json=excluded.detail_json,
                updated_utc=MAX(alerts.updated_utc, excluded.updated_utc),
                condition_utc=excluded.condition_utc, activity_utc=MAX(alerts.activity_utc, excluded.activity_utc)
            """, (detail["alert_id"], detail["rule"], detail.get("priority"), detail.get("evidence"), detail.get("tool"),
                  detail.get("proc"), source, session, json_text(summary or {}), json_text(detail),
                  created, written, condition, activity, summary is not None))

    def update_alert_summary(self, summary, now):
        self.connection.execute("""
            UPDATE alerts SET summary_json=?, updated_utc=MAX(updated_utc, ?), activity_utc=MAX(activity_utc, ?)
            WHERE alert_id=? AND summary_json<>?
            """, (json_text(summary), timestamp(now), timestamp(summary["last_condition_utc"]),
                  summary["alert_id"], json_text(summary)))

    def record_input(self, batch, phase, path, generation, offset, kind, at, row, *, raw_json=None):
        if kind == CONTENT_MATCH or row.get("type") == CONTENT_MATCH:
            row = sanitize_content_event(row)
            raw_json = None
        result = self.connection.execute("""
            INSERT INTO input_records (path, generation, byte_offset, batch_id, phase, kind, utc,
                                       instance_id, tool, raw_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(path, generation, byte_offset) DO NOTHING
            """, (path, generation, offset, batch, phase, kind, at, row.get("proc"), row.get("tool"),
                  json_text(row) if raw_json is None else raw_json))
        return result.lastrowid if result.rowcount else None

    def record_process(self, row, at):
        kind = row.get("type")
        start = timestamp(row.get("proc_create_utc"))
        if start is None:
            key = row["proc"].rsplit(":", 1)[-1]
            # The collector encodes actual .NET ticks, or "?" for a placeholder.
            if key.isdecimal() and len(key) == 18:
                start = timestamp(datetime(1, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=int(key) // 10))
        if start is None and kind == "process_start":
            start = at
        exe = row.get("exe")
        path = row.get("image_path") or (exe if exe and ntpath.dirname(exe) else None)
        self.connection.execute("""
            INSERT INTO processes VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(instance_id) DO UPDATE SET pid=COALESCE(excluded.pid, processes.pid),
                tool=COALESCE(excluded.tool, processes.tool), exe=COALESCE(excluded.exe, processes.exe),
                exe_path=COALESCE(excluded.exe_path, processes.exe_path),
                elevated=COALESCE(excluded.elevated, processes.elevated),
                tracked=MAX(COALESCE(processes.tracked, 0), COALESCE(excluded.tracked, 0)),
                parent_instance_id=COALESCE(excluded.parent_instance_id, processes.parent_instance_id),
                parent_pid=COALESCE(excluded.parent_pid, processes.parent_pid),
                start_utc=COALESCE(processes.start_utc, excluded.start_utc),
                exit_utc=MAX(COALESCE(processes.exit_utc, excluded.exit_utc), COALESCE(excluded.exit_utc, processes.exit_utc)),
                last_seen_utc=MAX(processes.last_seen_utc, excluded.last_seen_utc)
            """, (row["proc"], row.get("pid"), row.get("tool"), exe, path, row.get("elevated"),
                  row.get("tracked"), row.get("parent_proc"), row.get("parent_pid"), start,
                  at if kind == "process_stop" else None, at))

    def record_event(self, record_id, at, row, sensitive, file_records):
        kind = row["type"]
        if row.get("proc") and kind in {"process_start", "process_snapshot", "process_stop"}:
            self.record_process(row, at)
        if kind.startswith("file_"):
            path = row.get("path")
            marked = bool(sensitive and path and sensitive.match(path, row.get("tool")))
            file_records.append((record_id, at, kind, row.get("proc"), row.get("tool"), path, row.get("bytes"), marked))
        if kind in R6_TYPES:
            info = row.get("netguard") or {}
            attribution = info.get("attribution")
            target = (info.get("rule_name") or info.get("rule_id") or info.get("setting") or row.get("path")
                      or info.get("pattern") or info.get("application_path"))
            self.connection.execute("INSERT INTO netguard_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                    (record_id, at, kind, row.get("proc"), row.get("tool"), info.get("operation"),
                                     target, json_text(info.get("before")), json_text(info.get("after")), attribution,
                                     info.get("modifying_application"), info.get("modifying_user"),
                                     attribution == SYSTEM_CREATED, attribution in (None, UNKNOWN)))

    def record_files(self, rows):
        self.connection.executemany("INSERT INTO file_events VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows)
        rows.clear()

    def record_window(self, record_id, row, mode, proxies):
        sent, received = row["sent_bytes"], row.get("recv_bytes", 0)
        direction = "both" if sent and received else "send" if sent else "recv" if received else "none"
        end, remote = timestamp(row["window_end"]), row["remote"]
        ip = remote_ip(remote)
        if row.get("proc"):
            self.record_process(row, end)
        self.connection.execute("""
            INSERT INTO net_windows (record_id, instance_id, tool, mode, tracked, is_proxy, window_start, window_end,
                direction, protocol, remote_ip, remote_port, local_port, target, sent_bytes, recv_bytes, late, raw_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (record_id, row.get("proc"), row.get("tool"), mode, bool(row.get("tracked")),
                  exe_name(row.get("exe")) in proxies, timestamp(row["window_start"]), end, direction, row.get("proto"),
                  str(ip) if ip is not None else None, endpoint_port(remote), row.get("local_port"), remote,
                  sent, received, bool(row.get("late")), json_text(row)))

    def update_window_target(self, record_id, detail):
        source = detail["target_source"]
        self.connection.execute("""
            UPDATE net_windows SET candidate_domains_json=?, target=?, target_source=?, target_category=?,
                proxy_target=?, proxy_target_unknown=? WHERE record_id=?
            """, (json_text(detail["candidate_domains"]), detail["target"], source, detail["target_category"],
                  detail["target"] if source == PROXY_RECORD else None, source == PROXY_UNKNOWN, record_id))

    def windows_at_peer(self, source, session, at, ip, port):
        return self.connection.execute("""
            SELECT w.record_id, w.raw_json FROM net_windows w
            JOIN input_records i ON i.id=w.record_id JOIN ingest_batches b ON b.id=i.batch_id
            WHERE b.source=? AND b.session=? AND w.remote_ip=? AND w.remote_port=?
              AND w.window_start<=? AND w.window_end>? AND LOWER(w.protocol)='tcp'
              AND (w.target_source=? OR (w.target_source IS NULL AND w.candidate_domains_json='[]'))
            """, (source, session, ip, port, at, at, SNI))

    def record_health(self, source, session, run, row, *, record_id=None, state_key=None):
        status = row.get("status") or ("interrupted" if row.get("collector_gap") else "heartbeat")
        if row.get("late") and not row.get("status") and not row.get("collector_gap"):
            status = "update"
        self.connection.execute("""
            INSERT INTO health_records (record_id, source, session_id, session_start_utc, etw_session, boot_id,
                mode, utc, window_start, status, reason, state_key, etw_events_lost, etw_buffers_lost, queue_dropped,
                collector_gap, late, raw_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(state_key) DO NOTHING
            """, (record_id, source, session, timestamp(run.get("start_utc")), run.get("kernel_session_name"),
                  run.get("boot_id"), row.get("mode") or run.get("mode"), timestamp(row.get("utc") or row["window_end"]),
                  timestamp(row.get("window_start")), status, row.get("gap_reason") or row.get("reason"), state_key,
                  row.get("etw_events_lost"), row.get("etw_buffers_lost"), row.get("queue_dropped"),
                  row.get("collector_gap"), bool(row.get("late")), json_text(row)))


def table_exists(db, name):
    return db is not None and db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def block_logs(db, *, start=None, end=None, limit=None):
    if not table_exists(db, "block_logs"):
        return []
    order = "utc DESC, rowid DESC" if limit is not None else "utc, rowid"
    sql = ("SELECT * FROM block_logs WHERE (? IS NULL OR utc>=?) AND (? IS NULL OR utc<?) "
           f"ORDER BY {order} LIMIT ?")
    return [dict(row) for row in db.execute(sql, (start, start, end, end, limit if limit is not None else -1))]


def allowed_records(db, at):
    sql = "SELECT * FROM allowed_targets WHERE confirmed_at<=? ORDER BY tool, kind, target"
    return [dict(category="approved_relay", tools=[row["tool"]], confirmed_at=row["confirmed_at"],
                 expires_at=None, **{row["kind"]: row["target"]}) for row in db.execute(sql, (at,))]


class BlockJournal:
    """A separate writer for dispositions; SQLite is the audit source."""

    def __init__(self, path, *, acl=None):
        self.path = Path(path).resolve()
        self.log_path = self.path.with_name(self.path.name + ".block-actions.jsonl")
        self.acl = DatabaseACL() if acl is None else acl
        with Storage(self.path, acl=self.acl, strict_acl=True):
            pass

    def record(self, action, target, reason, *, effective, rule_name="", expires_at=None,
               program=None, source_id=None, allow=None, when=None, wfp_filters=None, wfp_audit=None):
        row = dict(event_id=uuid4().hex, utc=timestamp(when or datetime.now(timezone.utc)), action=action,
                   target=target, reason=reason, rule_name=rule_name, effective=bool(effective),
                   expires_at=timestamp(expires_at), program=program, source_id=source_id,
                   wfp_filters_json=json_text(wfp_filters) if wfp_filters is not None else None,
                   wfp_audit_json=json_text(wfp_audit) if wfp_audit is not None else None)
        with closing(sqlite3.connect(self.path, timeout=BUSY_TIMEOUT / 1000)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            for suffix in ("-wal", "-shm"):
                path = self.path.with_name(self.path.name + suffix)
                self.acl.protect(path, strict=True)
            db.execute("""INSERT INTO block_logs
                (event_id, utc, action, target, reason, rule_name, effective, expires_at, program, source_id,
                 wfp_filters_json, wfp_audit_json)
                VALUES (:event_id, :utc, :action, :target, :reason, :rule_name, :effective, :expires_at, :program,
                 :source_id, :wfp_filters_json, :wfp_audit_json)""", row)
            if allow is not None:
                db.execute("INSERT OR IGNORE INTO allowed_targets VALUES (?, ?, ?, ?)",
                           (allow["tool"], allow["kind"], allow["target"], row["utc"]))
            with self.log_path.open("ab") as stream:
                self.acl.protect(self.log_path, strict=True)
                stream.write((json_text(dict(type="block_action", **row)) + "\n").encode("utf-8"))
        return row


class StorageReader:
    """Open short-lived read-only snapshots for dashboard and report queries."""

    def __init__(self, path):
        self.path = Path(path).resolve()
        self.uri = self.path.as_uri() + "?mode=ro"

    @contextmanager
    def snapshot(self, *, missing_ok=False):
        try:
            db = sqlite3.connect(self.uri, uri=True, timeout=BUSY_TIMEOUT / 1000)
        except sqlite3.OperationalError:
            if not missing_ok:
                raise
            try:
                self.path.stat()
            except FileNotFoundError:
                yield None
                return
            raise
        with closing(db):
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            yield db

    def query(self, sql, parameters=()):
        with self.snapshot() as db:
            return [dict(row) for row in db.execute(sql, parameters)]

    def block_logs(self, *, limit=100):
        with self.snapshot(missing_ok=True) as db:
            return block_logs(db, limit=limit)

    def sent_by_tool(self, start=None, end=None, *, mode="etw", source=None):
        start, end, source = timestamp(start), timestamp(end), source_path(source) if source is not None else None
        return self.query("""
            SELECT w.tool, SUM(w.sent_bytes) AS sent_bytes FROM net_windows w
            JOIN input_records i ON i.id=w.record_id JOIN ingest_batches b ON b.id=i.batch_id
            WHERE w.tracked=1 AND w.is_proxy=0 AND w.sent_bytes>0 AND COALESCE(w.mode, 'etw')=?
              AND (? IS NULL OR w.window_start>=?) AND (? IS NULL OR w.window_start<?)
              AND (? IS NULL OR b.source=?) GROUP BY w.tool ORDER BY w.tool
            """, (mode, start, start, end, end, source, source))

    def sni_comparison(self, day, *, mode="etw"):
        start, end = utc_day(day)
        rows = self.query("""
            SELECT tool, remote_ip, remote_port, target, target_source, proxy_target, proxy_target_unknown,
                   candidate_domains_json FROM net_windows
            WHERE tracked=1 AND is_proxy=0 AND COALESCE(mode, 'etw')=?
              AND window_start>=? AND window_start<? AND (sent_bytes>0 OR recv_bytes>0)
            """, (mode, start, end))
        return sni_comparison(rows)

    def recent_alerts(self, limit=100, *, configuration_only=False):
        return self.query("""
            SELECT * FROM alerts WHERE (?=0 OR rule IN ('R6', 'R7', 'R8', 'R6+R7'))
            ORDER BY updated_utc DESC, alert_id LIMIT ?
            """, (configuration_only, limit))

    def configuration_alerts(self, limit=100):
        return self.recent_alerts(limit, configuration_only=True)

    def timeline(self, start, end, *, source=None, limit=1000):
        source = source_path(source) if source is not None else None
        return self.query("""
            WITH timeline AS (
                SELECT i.utc, i.kind, b.source, b.session AS session_id, i.instance_id, i.tool, NULL AS status,
                       i.raw_json, i.id AS position
                FROM input_records i JOIN ingest_batches b ON b.id=i.batch_id WHERE i.phase<>5
                UNION ALL
                SELECT utc, 'health', source, session_id, NULL, NULL, status, raw_json, id FROM health_records
            )
            SELECT utc, kind, source, session_id, instance_id, tool, status, raw_json FROM timeline
            WHERE utc>=? AND utc<? AND (? IS NULL OR source=?) ORDER BY utc, kind, position LIMIT ?
            """, (timestamp(start), timestamp(end), source, source, limit))


def source_path(path):
    return os.path.normcase(str(Path(path).resolve()))


def sni_comparison(rows):
    """Compare naming with SNI masked and enabled on the same target population."""
    targets, before, after = set(), set(), set()
    for row in rows:
        endpoint = (row["remote_ip"], row["remote_port"]) if row["remote_ip"] else row["target"]
        destination = row["proxy_target"] or (PROXY_UNKNOWN if row["proxy_target_unknown"] else endpoint)
        key = (row["tool"], destination)
        targets.add(key)
        if json.loads(row["candidate_domains_json"]):
            after.add(key)
            if row["target_source"] != SNI:
                before.add(key)
    total = len(targets)
    unknown_before, unknown_after = total - len(before), total - len(after)
    return dict(targets=total, unknown_before=unknown_before, unknown_after=unknown_after,
                ratio_before=unknown_before / total if total else None,
                ratio_after=unknown_after / total if total else None)


class StoredTail:
    """A byte cursor committed only alongside successfully processed complete rows."""

    SAMPLE = 4096

    def __init__(self, path, connection):
        self.path = path
        self.key = source_path(path)
        self.connection = connection
        self.observed = None

    @staticmethod
    def signature(info):
        return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)

    def changed(self):
        try:
            return self.observed != self.signature(self.path.stat())
        except FileNotFoundError:
            return self.observed is not None

    @classmethod
    def fingerprints(cls, stream, offset):
        stream.seek(0)
        head = stream.read(min(offset, cls.SAMPLE))
        edge = max(0, offset - cls.SAMPLE)
        stream.seek(edge)
        tail = stream.read(offset - edge)
        return tuple(hashlib.sha256(data).hexdigest() for data in (head, tail))

    def read(self, require_complete=False):
        try:
            stream = self.path.open("rb")
        except FileNotFoundError:
            self.observed = None
            return
        with stream:
            info = os.fstat(stream.fileno())
            signature = self.signature(info)
            if not require_complete and self.observed == signature:
                return
            saved = self.connection.execute("SELECT * FROM ingest_offsets WHERE path=?", (self.key,)).fetchone()
            file_id = f"{info.st_dev}:{info.st_ino}"
            generation, offset = (saved["generation"], saved["offset"]) if saved else (0, 0)
            if saved and (file_id != saved["file_id"] or info.st_size < offset or
                          (info.st_mtime_ns != saved["mtime_ns"] and
                           self.fingerprints(stream, offset) != (saved["head_hash"], saved["tail_hash"]))):
                generation += 1
                offset = 0
            stream.seek(offset)
            while offset < info.st_size:
                line = stream.readline(info.st_size - offset)
                if not line.endswith(b"\n"):
                    if require_complete:
                        raise ValueError(f"JSONL 结束时仍有半行 {self.path} 字节 {offset}")
                    break
                encoded = line.strip()
                if encoded:
                    try:
                        if encoded.startswith(b"\xef\xbb\xbf"):
                            encoded = encoded[3:]
                        raw_json = encoded.decode("utf-8")
                        row = json.loads(raw_json)
                    except ValueError as exc:
                        raise ValueError(f"JSONL 格式错误 {self.path} 字节 {offset}") from exc
                    yield generation, offset, row, raw_json
                offset += len(line)
            self.observed = signature
            if saved and (offset, generation, info.st_size, info.st_mtime_ns) == (
                    saved["offset"], saved["generation"], saved["size"], saved["mtime_ns"]):
                return
            head, tail = self.fingerprints(stream, offset)
            self.connection.execute("""
                INSERT INTO ingest_offsets VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(path) DO UPDATE SET offset=excluded.offset, generation=excluded.generation,
                    file_id=excluded.file_id, size=excluded.size, mtime_ns=excluded.mtime_ns,
                    head_hash=excluded.head_hash, tail_hash=excluded.tail_hash
                """, (self.key, offset, generation, file_id, info.st_size, info.st_mtime_ns, head, tail))
