"""Windows path matching and event-time correlation for R5."""

import math
import ntpath
from functools import lru_cache
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatchcase
from pathlib import Path

from targets import PROXY_UNKNOWN, endpoint_port, exe_name, remote_ip, utc


UNKNOWN_FILE = "未知文件"
FILE_EVIDENCE_NOTE = "文件证据可能不完整"
CONTENT_NOTE = "内容未经核对"
UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
READ_SETTLE = timedelta(seconds=2)
MAX_PENDING_SENDS = 20_000


def path_key(path):
    path = path.replace("/", "\\")
    if path.startswith(("\\??\\", "\\\\?\\")):
        path = path[4:]
        if path[:4].casefold() == "unc\\":
            path = "\\\\" + path[4:]
    return ntpath.normpath(path).casefold() if path else ""


def in_directory(path, prefix):
    boundary = prefix.rstrip("\\") + "\\"
    return path == prefix or path.startswith(boundary)


class SensitivePaths:
    def __init__(self, config):
        self.home = path_key(config.get("user_home") or str(Path.home()))

        def directory(path):
            key = self.expand(path)
            if not key or not ntpath.isabs(key):
                raise ValueError(f"敏感路径目录需要绝对路径或以 ~ 开头 {path!r}")
            return key

        self.patterns = tuple(map(self.expand, config.get("patterns", [])))
        self.directory_names = set(map(path_key, config.get("directory_names", [])))
        directories = config.get("directories", []) + config.get("other_project_directories", [])
        self.directories = tuple(map(directory, directories))
        self.allow = {
            tool.casefold(): tuple(map(directory, paths))
            for tool, paths in config.get("tool_allow_directories", {}).items()
        }
        self.match = lru_cache(maxsize=2048)(self.match)

    def expand(self, path):
        path = path_key(path)
        if path == "~":
            return self.home
        if path.startswith("~\\"):
            return path_key(ntpath.join(self.home, path[2:]))
        return path

    def match(self, path, tool):
        key = path_key(path)
        if not key or any(in_directory(key, prefix) for prefix in self.allow.get((tool or "").casefold(), ())):
            return None
        parts = key.split("\\")
        if (any(name in self.directory_names for name in parts[:-1])
                or any(fnmatchcase(key if "\\" in pattern else parts[-1], pattern) for pattern in self.patterns)
                or any(in_directory(key, prefix) for prefix in self.directories)):
            return key
        return None


@dataclass(frozen=True)
class Read:
    timestamp: datetime
    proc: str
    path: str


class SensitiveRule:
    def __init__(self, paths, seconds, window_seconds, detector):
        if type(seconds) not in (int, float) or not math.isfinite(seconds) or seconds <= 0:
            raise ValueError("r5_seconds 必须为正数")
        self.paths = paths
        self.horizon = timedelta(seconds=seconds)
        self.width = timedelta(seconds=window_seconds)
        self.detector = detector
        self.alerts = detector.alerts
        self.parents = {}
        self.reads = defaultdict(lambda: defaultdict(list))
        self.events = []
        self.awaiting_reads = deque()
        self.pending = deque(maxlen=MAX_PENDING_SENDS)
        self.periods = defaultdict(list)
        self.latest = None
        self.unknown = 0

    def observe(self, event):
        if not event.get("tracked") or not event.get("proc") or exe_name(event.get("exe")) in self.detector.proxies:
            return
        parent = event.get("parent_proc")
        if parent:
            self.parents[event["proc"]] = parent
        kind = event["type"]
        if kind == "file_read":
            path = event.get("path")
            if not path:
                self.unknown += 1
            else:
                key = self.paths.match(path, event.get("tool"))
                if key:
                    self.events.append((utc(event["utc"]), event, key))
        elif kind == "net" and event.get("direction") == "send" and (event.get("bytes") or 0) > 0:
            self.events.append((utc(event["utc"]), event, None))

    def related(self, proc, timestamp):
        candidates = {}
        visited = set()
        while proc and proc not in visited:
            visited.add(proc)
            for key, history in self.reads.get(proc, {}).items():
                for read in history:
                    if timestamp - self.horizon <= read.timestamp <= timestamp:
                        old = candidates.get(key)
                        if old is None or read.timestamp < old.timestamp:
                            candidates[key] = read
                        break
            proc = self.parents.get(proc)
        return candidates

    def settle(self, now, final):
        changed = self.unknown != self.alerts.file_evidence.get("unknown_file_reads", 0)
        if changed:
            self.alerts.file_evidence.update(unknown_file_reads=self.unknown, unknown_path_label=UNKNOWN_FILE)
        # 先按上一轮已见的读请求结算到期发送，避免本轮的新读请求越过保留期限。
        ready = list(self.pending)
        while self.awaiting_reads and self.awaiting_reads[0][0] <= now:
            _, timestamp, row = self.awaiting_reads.popleft()
            self.match_send(timestamp, row, ready)

        events = sorted(self.events, key=lambda item: item[0])
        self.events.clear()
        for timestamp, event, key in events:
            self.latest = max(self.latest or timestamp, timestamp)
            if key:
                history = self.reads[event["proc"]][key]
                history.append(Read(timestamp, event["proc"], event["path"]))
                if len(history) > 1 and history[-2].timestamp > timestamp:
                    history.sort(key=lambda read: read.timestamp)

        if final:
            for _, timestamp, row in self.awaiting_reads:
                self.match_send(timestamp, row, ready)
            self.awaiting_reads.clear()
        for timestamp, event, key in events:
            if key:
                continue
            if final:
                self.match_send(timestamp, event, ready)
            else:
                if len(self.awaiting_reads) == MAX_PENDING_SENDS:
                    _, oldest, oldest_event = self.awaiting_reads.popleft()
                    self.match_send(oldest, oldest_event, ready)
                self.awaiting_reads.append((now + READ_SETTLE, timestamp, event))

        self.pending.clear()
        # 较早的发送可能更晚入队。等它自己的读请求宽限期结束后，再写同一实例的首条告警。
        earliest_awaiting = {}
        if ready:
            for _, timestamp, event in self.awaiting_reads:
                proc = event["proc"]
                earliest_awaiting[proc] = min(earliest_awaiting.get(proc, timestamp), timestamp)
        for timestamp, row, candidates in sorted(ready, key=lambda item: item[0]):
            if earliest_awaiting.get(row["proc"], timestamp) < timestamp:
                self.pending.append((timestamp, row, candidates))
                continue
            end = utc(row["window_end"])
            proxy = self.detector.proxy_connections.lookup(row, listener_lookback=2)
            ip = remote_ip(row["remote"])
            if ip is not None and ip.is_loopback and proxy is None:
                if not final and now <= end + self.detector.settle + 2 * self.width:
                    self.pending.append((timestamp, row, candidates))
                continue
            # 让同批及短暂迟到的代理连接记录有机会补回目标。
            if (proxy and proxy.source == PROXY_UNKNOWN and not final
                    and now < timestamp + min(self.detector.settle, timedelta(seconds=2))):
                self.pending.append((timestamp, row, candidates))
                continue
            detail = self.detector.details(row, end, proxy=proxy)
            for key, read in candidates.items():
                self.record(timestamp, row, key, read, detail)
                changed = True
        if changed:
            self.alerts.save()
        self.prune(now)

    def match_send(self, timestamp, event, ready):
        candidates = self.related(event["proc"], timestamp)
        if candidates:
            start = timestamp - ((timestamp - UNIX_EPOCH) % self.width)
            row = dict(event, local_port=endpoint_port(event.get("local", "")),
                       window_start=start.isoformat(), window_end=(start + self.width).isoformat())
            ready.append((timestamp, row, candidates))

    def record(self, timestamp, row, key, read, detail):
        proc = row["proc"]
        periods = self.periods[proc, key]
        for start, summary in reversed(periods):
            if start <= timestamp <= start + self.horizon:
                break
        else:
            start = read.timestamp
            alert_key = ("R5", row.get("tool"), (proc, key, start.isoformat()))
            summary = self.alerts.publish(
                alert_key, (proc, timestamp), "高", row,
                dict(detail, evidence="与文件读取时间相关", name="敏感文件后发送",
                     note=CONTENT_NOTE, bytes=row["bytes"], file_path=read.path,
                     reader_proc=read.proc, first_read_utc=start.isoformat()))
            summary.update(proc=proc, target=detail["target"], file_path=read.path,
                           reader_proc=read.proc, first_read_utc=start.isoformat(),
                           bytes_total=0, bytes_by_target={})
            periods.append((start, summary))
        summary["count"] += 1
        summary["first_condition_utc"] = min(summary["first_condition_utc"], timestamp.isoformat())
        summary["last_condition_utc"] = max(summary["last_condition_utc"], timestamp.isoformat())
        summary["bytes_total"] += row["bytes"]
        totals = summary["bytes_by_target"]
        target = detail["target"]
        totals[target] = totals.get(target, 0) + row["bytes"]

    def prune(self, now):
        if self.latest is None:
            return
        # 保留关联期之外的两个采集窗，给迟到的原始事件和代理补判留余量。
        through = min(now, self.latest)
        if self.pending:
            through = min(through, min(timestamp for timestamp, _, _ in self.pending))
        if self.awaiting_reads:
            through = min(through, min(timestamp for _, timestamp, _ in self.awaiting_reads))
        cutoff = through - self.horizon - 2 * self.width - self.detector.settle
        for proc, files in list(self.reads.items()):
            for key, history in list(files.items()):
                stale = 0
                for read in history:
                    if read.timestamp >= cutoff:
                        break
                    stale += 1
                if stale == len(history):
                    del files[key]
                elif stale:
                    del history[:stale]
            if not files:
                del self.reads[proc]
        for key, periods in list(self.periods.items()):
            kept = [(start, summary) for start, summary in periods if start >= cutoff]
            if kept:
                self.periods[key] = kept
            else:
                del self.periods[key]
