"""Evaluate P1b rules and write the first alert and its running summary."""

import json
import math
import os
import time
import uuid
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

from content_fingerprint import CONTENT_MATCH, sanitize_content_event
from sensitive import FILE_EVIDENCE_NOTE, SensitiveRule
from netguard import NetguardRules
from targets import (ALLOWED, PROXY_RECORD, PROXY_UNKNOWN, SNI, DnsCandidates, ProxyConnections, SniCandidates,
                     endpoint_port, exe_name, remote_ip, utc)


PROXY_HINT = "可能经本机代理转发"
HEALTH_COUNTS = ("etw_events_lost", "etw_buffers_lost", "queue_dropped")


def dump_json(stream, data):
    stream.write(json.dumps(data, ensure_ascii=False) + "\n")


def add_health(total, row):
    for field in HEALTH_COUNTS:
        amount = row.get(field)
        if amount is not None:
            total[field] = (total.get(field) or 0) + amount
        else:
            total.setdefault(field, None)
    total["collector_gap"] = total.get("collector_gap", False) or bool(row.get("collector_gap"))
    for field in ("mode", "gap_reason"):
        if not total.get(field):
            total[field] = row.get(field)


class Alerts:
    def __init__(self, stream, path, *, make_id=None, on_record=None, created_at=None, replaying=False):
        self.stream = stream
        self.path = path
        self.make_id = make_id
        self.on_record = on_record
        self.created_at = created_at
        self.replaying = replaying
        self.fact_occurrences = defaultdict(int)
        self.summary_revision = 0
        self.entries = []
        self.active = {}
        self.occurrences = defaultdict(set)
        self.proxy_index = defaultdict(list)
        self.file_evidence = {}
        self.save()

    def save(self):
        if self.replaying:
            return
        self.summary_revision += 1
        temp = self.path.with_suffix(".tmp")
        with temp.open("w", encoding="utf-8") as stream:
            data = {"alerts": self.entries}
            if self.file_evidence:
                data["file_evidence"] = self.file_evidence
            dump_json(stream, data)
        # Windows 读者短暂持有旧文件时，保留原子替换并让读者有时间关闭。
        for attempt in range(4):
            try:
                os.replace(temp, self.path)
                return
            except PermissionError:
                if attempt == 3:
                    raise
                time.sleep(0.02)

    def proxy_seen(self, end, remote):
        entries = self.proxy_index.pop((end, remote), ())
        for entry in entries:
            entry["proxy_hint"] = PROXY_HINT
        if entries:
            self.save()

    @staticmethod
    def fact_timing(fact, written=None):
        written = datetime.now(timezone.utc) if written is None else written
        return {**fact, "written_utc": written.isoformat(),
                "latency_ms": round((written - utc(fact["condition_utc"])).total_seconds() * 1000, 3)}

    def assign_id(self, identity):
        return self.make_id(identity) if self.make_id else uuid.uuid4().hex

    def initial_timing(self, alert):
        written = self.created_at(alert["alert_id"]) if self.replaying and self.created_at else None
        return self.fact_timing(alert, written)

    def record(self, fact, *, replace=False):
        if self.replaying:
            return
        if replace:
            self.stream.replace_alert(fact["alert_id"], fact)
        else:
            dump_json(self.stream, fact)
            self.stream.flush()
        if self.on_record:
            self.on_record(fact)

    def write_fact(self, fact):
        identity = None
        if self.make_id:
            content = json.dumps(fact, sort_keys=True, ensure_ascii=False)
            self.fact_occurrences[content] += 1
            identity = ("fact", content, self.fact_occurrences[content])
        fact = self.initial_timing({**fact, "alert_id": self.assign_id(identity)})
        self.record(fact)
        self.entries.append(self.fact_summary(fact))
        self.save()
        return fact

    @staticmethod
    def fact_summary(fact):
        return {"alert_id": fact["alert_id"], "rule": fact["rule"], "tool": fact["tool"],
                "target": fact.get("remote"), "count": 1, "window_bytes_total": fact["bytes"],
                "first_condition_utc": fact.get("first_condition_utc", fact["condition_utc"]),
                "last_condition_utc": fact["condition_utc"]}

    def revise_fact(self, alert_id, fact):
        replacement = self.fact_timing({**fact, "alert_id": alert_id})
        self.record(replacement, replace=True)
        for index, entry in enumerate(self.entries):
            if entry["alert_id"] == alert_id:
                self.entries[index] = self.fact_summary(replacement)
                break
        self.save()

    def update(self, rule, priority, row, summary_target, instance, *, summary_health=None, **detail):
        key = (rule, row.get("tool"), summary_target)
        occurrence = (instance, utc(row["window_end"]))
        seen = self.occurrences[key]
        new = occurrence not in seen
        seen.add(occurrence)

        if key not in self.active:
            self.publish(key, occurrence, priority, row, detail)
        first, summary = self.active[key]
        changed = False
        if occurrence == first and summary["window_bytes_total"] != detail["bytes"]:
            summary["window_bytes_total"] = detail["bytes"]
            changed = True
        if new:
            condition = occurrence[1].isoformat()
            summary["count"] += 1
            summary["first_condition_utc"] = min(summary["first_condition_utc"], condition)
            summary["last_condition_utc"] = max(summary["last_condition_utc"], condition)
        if "proxy_hint" in detail:
            changed |= "proxy_hint" not in summary
            summary["proxy_hint"] = detail["proxy_hint"]
        if summary_health is not None:
            summary["health"] = summary_health
        if new or changed or summary_health is not None:
            self.save()
        return summary, occurrence == first

    def publish(self, key, occurrence, priority, row, detail):
        rule, tool, target = key
        remote = row.get("remote")
        end = occurrence[1]
        condition = end.isoformat()
        alert_id = self.assign_id(("aggregate", key))
        alert = {
            "alert_id": alert_id, "rule": rule, "priority": priority,
            "evidence": "采集不完整" if rule == "collector_health" else "观测到发送",
            "tool": tool, "proc": row.get("proc"), "pid": row.get("pid"), "exe": row.get("exe"),
            "remote": remote, "window_start": row["window_start"], "window_end": row["window_end"],
            "condition_utc": condition, **detail,
        }
        self.record(self.initial_timing(alert))
        summary = {
            "alert_id": alert_id, "rule": rule, "tool": tool, "target": target,
            "count": 0, "first_condition_utc": condition, "last_condition_utc": condition,
            "window_bytes_total": detail["bytes"],
        }
        self.entries.append(summary)
        self.active[key] = (occurrence, summary)
        if remote and not detail.get("target_source") and "proxy_hint" not in detail:
            self.proxy_index[end, remote].append(summary)
        return summary


@dataclass
class TargetWindow:
    row: dict
    end: datetime
    decision_bytes: Optional[int] = None
    total_bytes: int = 0
    pending_r3_bytes: int = 0
    alert_summary: dict = field(default_factory=dict)
    entries: list = field(default_factory=list)


class ToolHistory:
    """Window-end ordered totals, with prefix sums so late deltas can repair affected intervals."""

    def __init__(self):
        self.ends = []
        self.prefix = []
        self.rows = {}

    def add(self, end, row, amount, horizon):
        index = bisect_left(self.ends, end)
        if end not in self.rows:
            self.ends.insert(index, end)
            self.prefix.insert(index, self.prefix[index - 1] if index else 0)
            self.rows[end] = row
        for pos in range(index, len(self.prefix)):
            self.prefix[pos] += amount
        after = bisect_left(self.ends, end + horizon, index)
        for pos in range(index, after):
            current = self.ends[pos]
            before = bisect_right(self.ends, current - horizon, 0, pos) - 1
            cumulative = self.prefix[pos] - (self.prefix[before] if before >= 0 else 0)
            window_bytes = self.prefix[pos] - (self.prefix[pos - 1] if pos else 0)
            yield current, self.rows[current], window_bytes, cumulative


class Detector:
    def __init__(self, targets, config, proxies, alerts, sensitive=None, window_seconds=10):
        values = [config[key] for key in ("r2_window_bytes", "r3_bytes", "r3_minutes", "dns_retention_minutes")]
        if any(type(v) not in (int, float) or not math.isfinite(v) or v <= 0 for v in values):
            raise ValueError("规则阈值与保留期限必须为正数")
        settle = config.get("dns_settle_seconds", 2)
        if type(settle) not in (int, float) or not math.isfinite(settle) or settle < 0:
            raise ValueError("dns_settle_seconds 必须为非负数")
        self.settle = timedelta(seconds=settle)
        proxy_unknown_min_bytes = config.get("r1_proxy_unknown_min_bytes", 0)
        if (type(proxy_unknown_min_bytes) not in (int, float)
                or not math.isfinite(proxy_unknown_min_bytes) or proxy_unknown_min_bytes < 0):
            raise ValueError("r1_proxy_unknown_min_bytes 必须为非负数")
        self.r1_proxy_unknown_min_bytes = proxy_unknown_min_bytes
        self.r2_bytes, self.r3_bytes, minutes, retention = values
        self.horizon = timedelta(minutes=minutes)
        self.dns = DnsCandidates(timedelta(minutes=retention))
        self.sni = SniCandidates()
        self.window_duration = timedelta(seconds=window_seconds)
        self.targets = targets
        self.proxy_connections = ProxyConnections(proxies)
        self.proxies = self.proxy_connections.proxies
        self.alerts = alerts
        self.proxy_windows = set()
        self.target_windows = {}
        self.settled_targets = {}
        self.pending_targets = defaultdict(list)
        self.deferred_loopback = {}
        self.dns_alert_windows = defaultdict(list)
        self.histories = defaultdict(ToolHistory)
        self.health_windows = defaultdict(dict)
        self.health_total = {}
        self.netguard = NetguardRules(config, alerts, self.proxies, target_details=self.details)
        self.sensitive = (SensitiveRule(sensitive, config.get("r5_seconds", 60), window_seconds, self)
                          if sensitive is not None else None)

    def health(self, row):
        total = self.health_windows[utc(row["window_end"])]
        add_health(total, row)
        add_health(self.health_total, row)
        if total["collector_gap"] or any((total[field] or 0) > 0 for field in HEALTH_COUNTS):
            file_detail = {}
            if self.sensitive is not None and row.get("mode") == "etw":
                file_detail["file_evidence_note"] = FILE_EVIDENCE_NOTE
                self.health_total.update(file_detail)
            self.alerts.update("collector_health", "提示", row, None, None, bytes=0,
                               candidate_domains=[], domain_unknown=True, target_category=None,
                               health=total.copy(), summary_health=self.health_total.copy(), **file_detail)

    def observe_events(self, events):
        changed = False
        for event in events:
            if event.get("type") == "sni":
                self.sni.observe(event)
                continue
            if event.get("type") == CONTENT_MATCH:
                self.observe_content_match(event)
                continue
            self.netguard.observe(event)
            if self.sensitive is not None:
                self.sensitive.observe(event)
            self.proxy_connections.observe_listener(event)
            observed = self.dns.observe(event)
            if observed:
                timestamp, addresses = observed
                for ip in addresses:
                    for window in self.dns_alert_windows.get(ip, ()):
                        cutoff = window.end + self.settle
                        if window.end - self.dns.retention <= timestamp <= cutoff + self.dns.retention:
                            changed |= self.note_late_dns(window, max(cutoff, timestamp))
        if changed:
            self.alerts.save()

    def observe_content_match(self, event):
        summary = sanitize_content_event(event)
        sources, credentials = summary["sources"], summary["credentials"]
        if not sources and not credentials:
            return
        verified = sources or any(credential["sources"] for credential in credentials)
        self.alerts.write_fact({
            "rule": CONTENT_MATCH, "title": "内容审计命中", "priority": "高" if verified else "警告",
            "evidence": "与工作区版本核对相同" if verified else "疑似短凭据",
            "condition_utc": summary["utc"], "tool": summary["tool"], "proc": summary["proc"],
            "remote": summary["target_host"], "bytes": 0, "flow_id": summary["flow_id"],
            "sources": sources, "credentials": credentials,
            **({"proxy_instance": summary["proxy_instance"]} if "proxy_instance" in summary else {}),
        })

    def observe_proxy(self, rows):
        for row in rows:
            self.proxy_connections.observe(row)

    def note_late_dns(self, window, through):
        if "late_dns_note" in window.entries[0]:
            return False
        detail = self.details(window.row, window.end, through, use_sni=False)
        category = detail["target_category"]
        if category not in ALLOWED:
            return False
        domains = ", ".join(
            name for name in detail["candidate_domains"]
            if self.targets.match(window.row["tool"], [name], None, window.end).category == category
        )
        for entry in window.entries:
            entry["late_dns_note"] = f"有迟到的 DNS 记录（{domains}，{category}），未改判"
        return True

    def update_target_summary(self, window):
        if not window.alert_summary:
            return
        changed = False
        for entry in window.entries:
            if entry["window_bytes_total"] != window.total_bytes:
                entry["window_bytes_total"] = window.total_bytes
                changed = True
        added = window.total_bytes - window.decision_bytes
        note = (f"窗口 {window.end.isoformat()} 进程 {window.row['proc']} 判定后补记 {added} 字节，"
                f"判定字节为 {window.decision_bytes}")
        if window.decision_bytes <= self.r2_bytes < window.total_bytes:
            note += "，补记后超过 R2 阈值，未补发 R2"
        if window.alert_summary.get("late_bytes_note") != note:
            window.alert_summary["late_bytes_note"] = note
            changed = True
        if changed:
            self.alerts.save()

    def expire_deferred_loopback(self, now):
        for key, deadline in list(self.deferred_loopback.items()):
            if now > deadline:
                del self.deferred_loopback[key]
                del self.target_windows[key]

    def settle_targets(self, now=None):
        for key in list(self.deferred_loopback):
            if self.proxy_connections.lookup(self.target_windows[key].row):
                self.pending_targets[key[0]].append(key)
                del self.deferred_loopback[key]
        for end in sorted(self.pending_targets):
            cutoff = end + self.settle
            if now is not None and now < cutoff:
                break
            ready = {}
            tools = defaultdict(list)
            for key in self.pending_targets.pop(end):
                raw = self.target_windows[key]
                row = raw.row
                detail = self.details(row, end, cutoff)
                ip = remote_ip(row["remote"])
                if not detail["target_source"] and ip is not None and ip.is_loopback:
                    # 给首刷后补写的同窗监听证据留出两个采集窗。
                    deadline = cutoff + 2 * (end - utc(row["window_start"]))
                    if now is None or now <= deadline:
                        self.deferred_loopback[key] = deadline
                    else:
                        del self.target_windows[key]
                    continue
                if raw.pending_r3_bytes:
                    tools[row["tool"]].append((raw.pending_r3_bytes, row))
                target = detail["target"]
                instance = row["proc"]
                if detail["target_source"] == PROXY_UNKNOWN:
                    instance = (instance, *key[3:])
                resolved_key = (end, row.get("tool"), instance, target)
                window = self.settled_targets.get(resolved_key)
                if window is None:
                    window = self.settled_targets[resolved_key] = TargetWindow(row, end)
                window.total_bytes += raw.total_bytes
                self.target_windows[key] = window
                ready.setdefault(resolved_key, (window, detail))
            self.update_r3(end, tools)
            for (_, _, instance, target), (window, detail) in ready.items():
                if window.decision_bytes is not None:
                    self.update_target_summary(window)
                    continue
                window.decision_bytes = window.total_bytes
                row = window.row
                if detail["target_category"] in ALLOWED:
                    continue
                rules = []
                if (detail.get("target_source") != PROXY_UNKNOWN
                        or window.decision_bytes > self.r1_proxy_unknown_min_bytes):
                    rules.append(("R1", "警告"))
                if window.decision_bytes > self.r2_bytes:
                    rules.append(("R2", "高"))
                for rule, priority in rules:
                    summary, first = self.alerts.update(rule, priority, row, target, instance,
                                                        bytes=window.decision_bytes, **detail)
                    if first:
                        window.entries.append(summary)
                    if not window.alert_summary:
                        window.alert_summary = summary
                if window.entries and not detail["target_source"]:
                    ip = remote_ip(row["remote"])
                    self.dns_alert_windows[ip].append(window)
                    for timestamp in self.dns.timestamps_after(ip, cutoff):
                        if timestamp > cutoff + self.dns.retention:
                            break
                        if self.note_late_dns(window, timestamp):
                            self.alerts.save()
                            break

    def details(self, row, end, through=None, *, proxy=None, use_sni=True):
        ip = remote_ip(row["remote"])
        start = utc(row["window_start"]) if row.get("window_start") else end - self.window_duration
        if proxy is None:
            proxy_row = row if row.get("window_start") else dict(row, window_start=start.isoformat(),
                                                                 window_end=end.isoformat(),
                                                                 local_port=endpoint_port(row.get("local") or ""))
            proxy = self.proxy_connections.lookup(proxy_row)
        source = proxy.source if proxy else None
        if proxy:
            domains = [proxy.domain] if proxy.domain else []
            ip = proxy.ip
        else:
            domains = self.dns.lookup(ip, row.get("proc"), end, through)
            if use_sni and not domains:
                limit = end if row.get("window_start") else end + timedelta.resolution
                name = self.sni.lookup(row, start, limit)
                if name:
                    domains, source = [name], SNI
        match = self.targets.match(row.get("tool"), domains, ip, end)
        details = {"candidate_domains": domains, "domain_unknown": not domains,
                   "target": proxy.target if proxy else row["remote"], "target_source": source,
                   "target_category": match.category,
                   "target_match": "代理记录命中" if match.method and proxy and proxy.source == PROXY_RECORD else match.method,
                   "target_pending_confirmation": match.pending}
        if not proxy and (end, row["remote"]) in self.proxy_windows:
            details["proxy_hint"] = PROXY_HINT
        return details

    def window(self, end, rows):
        targets = defaultdict(list)
        for row in rows:
            remote = row["remote"]
            if exe_name(row["exe"]) in self.proxies:
                self.proxy_connections.observe_listener_window(row)
                ip = remote_ip(remote)
                if row["sent_bytes"] > 0 and (ip is None or not ip.is_loopback):
                    self.proxy_windows.add((end, remote))
                    self.alerts.proxy_seen(end, remote)
            elif row["tracked"] and row["sent_bytes"] > 0:
                port = row.get("local_port")
                targets[row.get("tool"), row["proc"], remote, port, row["proto"] if port else None].append(row)

        tools = defaultdict(list)
        for raw_key, parts in targets.items():
            tool, _, remote, _, _ = raw_key
            row = parts[0]
            amount = sum(part["sent_bytes"] for part in parts)
            ip = remote_ip(remote)
            key = (end, *raw_key)
            window = self.target_windows.get(key)
            if window is None:
                window = self.target_windows[key] = TargetWindow(row, end)
                self.pending_targets[end].append(key)
            window.total_bytes += amount
            if key not in self.deferred_loopback and (
                ip is None or not ip.is_loopback or self.proxy_connections.lookup(row)
            ):
                tools[tool].append((amount, row))
            elif window.decision_bytes is None:
                # 等同窗的监听证据，确认后在结算时一次计入积存的字节。
                window.pending_r3_bytes += amount
            if window.decision_bytes is not None:
                self.update_target_summary(window)

        self.update_r3(end, tools)

    def update_r3(self, end, tools):
        for tool, amounts in tools.items():
            _, representative = max(amounts, key=lambda item: item[0])
            amount = sum(count for count, _ in amounts)
            for current, row, window_bytes, cumulative in self.histories[tool].add(
                end, representative, amount, self.horizon
            ):
                if cumulative > self.r3_bytes:
                    self.alerts.update("R3", "警告", row, "*", None, bytes=window_bytes,
                                       cumulative_bytes=cumulative, scope="tool_all_targets",
                                       **self.details(row, current))
