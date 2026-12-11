"""Evaluate network protection configuration facts and proxy bypass observations."""

import heapq
import math
from datetime import timedelta
from itertools import count

from targets import FAKE_IP, SNI, endpoint_port, exe_name, parse_ip, remote_ip, utc


R6_TYPES = {"netguard_firewall", "netguard_proxy", "netguard_hosts", "netguard_command", "netguard_route"}
FILE_ACTIVITY = {"file_create", "file_read", "file_read_done"}
ACTIVITY_FIELDS = ("type", "utc", "proc", "pid", "tool", "exe", "parent_proc", "command_line")
SYSTEM_CREATED = "系统代建"
UNKNOWN = "改动者未知"


class NetguardRules:
    def __init__(self, config, alerts, proxies, *, target_details=None):
        self.activity_window = self.interval(config, "r6_activity_seconds", 10)
        self.history_window = self.interval(config, "r7_proxy_minutes", 10, 60)
        self.merge_window = self.interval(config, "r6_r7_merge_seconds", 60)
        self.alerts = alerts
        self.proxies = proxies
        self.target_details = target_details
        self.sequence = count()
        self.pending = []
        self.processes = {}
        self.elevated = set()
        self.activity = {}
        self.routes = []
        self.tun = set()
        self.endpoints = set()
        self.proxy_generation = None
        self.proxy_sends = {}
        self.direct = {}
        self.recent = {"R6": {}, "R7": {}}

    @staticmethod
    def interval(config, key, default, scale=1):
        value = config.get(key, default)
        if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
            raise ValueError(f"{key} 必须为正数")
        return timedelta(seconds=value * scale)

    def observe(self, row):
        kind = row.get("type")
        tracked = row.get("tracked") and row.get("tool") and exe_name(row.get("exe")) not in self.proxies
        if not tracked and kind not in {"netguard_proxy_state", "netguard_route"}:
            return
        if kind == "net" and (row.get("direction") != "send" or (row.get("bytes") or 0) <= 0):
            return
        if not row.get("utc"):
            return
        if kind in FILE_ACTIVITY:
            # R6 uses these records only as nearby process activity. R5 and SQLite still receive the full row.
            row = {field: row[field] for field in ACTIVITY_FIELDS if field in row}
        heapq.heappush(self.pending, (utc(row["utc"]), next(self.sequence), row))
        if len(self.pending) > 50000:
            self.handle(*self.pop())

    def pop(self):
        timestamp, _, row = heapq.heappop(self.pending)
        return timestamp, row

    def settle(self, now, final):
        # Give independent collector sources time to arrive, while staying below the
        # 10-second target with the firewall correlation delay.
        cutoff = now - timedelta(seconds=2)
        while self.pending and (final or self.pending[0][0] <= cutoff):
            self.handle(*self.pop())
        for key, when in list(self.direct.items()):
            if cutoff - when > self.merge_window:
                del self.direct[key]
        for entries in self.recent.values():
            for tool, records in list(entries.items()):
                recent = [record for record in records if cutoff - record[0] <= self.merge_window + timedelta(seconds=8)]
                if recent:
                    entries[tool] = recent
                else:
                    del entries[tool]
        self.routes = [(when, row) for when, row in self.routes if cutoff - when <= self.activity_window]

    def handle(self, when, row):
        kind = row["type"]
        tool = row.get("tool")
        proc = row.get("proc")
        if kind == "netguard_proxy_state":
            state = row.get("proxy_state") or {}
            tun = {ip for addr in state.get("tun_addresses", ()) if (ip := parse_ip(addr)) is not None}
            endpoints = {(remote_ip(value), endpoint_port(value)) for value in state.get("loopback_endpoints", ())}
            generation = state.get("generation")
            if (tun, endpoints, generation) != (self.tun, self.endpoints, self.proxy_generation):
                self.tun, self.endpoints, self.proxy_generation = tun, endpoints, generation
                self.proxy_sends.clear()
            return
        if kind == "netguard_route":
            candidates = [(timestamp, activity) for timestamp, activity in self.activity.values()
                          if abs(when - timestamp) <= self.activity_window]
            if candidates:
                timestamp, activity = max(candidates, key=lambda candidate: candidate[0])
                self.route_alert(max(when, timestamp), row, activity)
            else:
                self.routes.append((when, row))
            return

        if proc and kind in {"process_start", "process_snapshot"}:
            self.processes[proc] = row
            if row.get("elevated") is True and proc not in self.elevated:
                self.elevated.add(proc)
                self.notify("R8", "提示", when, row, "观测到配置事实",
                            {"title": "以管理员权限运行", "elevated": True, "process_chain": self.chain(row)})
        detail = row.get("netguard") or {}
        if proc and detail.get("attribution") not in {SYSTEM_CREATED, UNKNOWN}:
            old = self.activity.get(tool)
            if old is None or when >= old[0]:
                self.activity[tool] = (when, row)
            for route in self.routes[:]:
                route_time, route_row = route
                if abs(when - route_time) <= self.activity_window:
                    self.routes.remove(route)
                    self.route_alert(max(when, route_time), route_row, row)
        if kind in R6_TYPES and detail.get("attribution") in {"跟踪进程", SYSTEM_CREATED}:
            priority = "提示" if detail["attribution"] == SYSTEM_CREATED else "高"
            change = self.change(row)
            if kind == "netguard_command":
                change["note"] = "观测到配置命令启动，执行结果未知"
            self.notify("R6", priority, when, row, "观测到配置改动", change, merge=True)
        elif kind == "net" and proc:
            self.send(when, row)

    def chain(self, row):
        chain = []
        current = row.get("proc")
        seen = set()
        while current and current not in seen:
            seen.add(current)
            process = self.processes.get(current, row if not chain else {})
            item = {"proc": current, "pid": process.get("pid"), "exe": process.get("exe")}
            command = process.get("command_line")
            if not chain and row.get("command_line"):
                command = row["command_line"]
            if command:
                item["command_summary"] = command[:512]
            chain.append(item)
            current = process.get("parent_proc") or (row.get("parent_proc") if len(chain) == 1 else None)
        return list(reversed(chain))

    def change(self, row):
        change = {"title": "改动网络防护配置", "source": row["type"], "event_utc": row["utc"],
                  "configuration": row.get("netguard") or {}}
        for field in ("provider", "event_id"):
            if row.get(field) is not None:
                change[field] = row[field]
        if row.get("path"):
            change["path"] = row["path"]
        if change["configuration"].get("attribution") == "跟踪进程":
            change["process_chain"] = self.chain(row)
        return change

    def route_alert(self, when, row, activity):
        detail = self.change(row)
        detail["nearby_activity"] = {"utc": activity["utc"], "process_chain": self.chain(activity)}
        self.notify("R6", "提示", when, {**row, "tool": activity["tool"]}, "观测到配置改动", detail)

    def send(self, when, row):
        remote = remote_ip(row.get("remote") or "")
        local = remote_ip(row.get("local") or "")
        if remote is None or local is None or local.is_unspecified:
            return
        tool = row["tool"]
        if local in self.tun or (remote, endpoint_port(row.get("remote") or "")) in self.endpoints:
            stamp = self.proxy_sends.get(tool)
            if stamp is None or stamp <= when:
                self.proxy_sends[tool] = when
            return
        warm = self.proxy_sends.get(tool)
        if (not self.tun and not self.endpoints or warm is None or
                not timedelta(0) <= when - warm <= self.history_window or
                remote.is_loopback or remote.is_unspecified or remote.is_multicast or remote in FAKE_IP or
                local.is_loopback):
            return
        key = (tool, row["proc"], row["remote"], local)
        last = self.direct.get(key)
        if last is not None and abs(when - last) <= self.merge_window:
            return
        self.direct[key] = when
        detail = {"title": "绕过代理直连", "event_utc": row["utc"], "local": row["local"],
                  "remote": row["remote"], "proxy_send_utc": warm.isoformat(), "process_chain": self.chain(row)}
        if self.target_details and (row.get("proto") or "").casefold() == "tcp":
            naming = self.target_details(row, when, when)
            if naming["target_source"] == SNI:
                detail.update(naming)
        self.notify("R7", "警告", when, row, "观测到发送", detail, merge=True)

    def notify(self, rule, priority, when, row, evidence, detail, *, merge=False):
        tool = row.get("tool")
        fact = {
            "rule": rule, "priority": priority, "evidence": evidence, "tool": tool, "proc": row.get("proc"),
            "pid": row.get("pid") or None, "exe": row.get("exe"), "remote": row.get("remote"),
            "bytes": row.get("bytes") or 0, "condition_utc": when.isoformat(), **detail,
        }
        if merge:
            other = "R7" if rule == "R6" else "R6"
            candidates = self.recent[other].get(tool, [])
            available = [item for item in candidates if abs(when - item[0]) <= self.merge_window]
            if available:
                match = min(available, key=lambda item: abs(when - item[0]))
                candidates.remove(match)
                other_time, original = match
                facts = {rule: self.alerts.fact_timing(fact), other: original}
                combined = {
                    **facts["R7"], "rule": "R6+R7", "priority": "高", "title": "改动网络防护配置并绕过代理直连",
                    "evidence": "观测到发送", "condition_utc": max(when, other_time).isoformat(),
                    "first_condition_utc": min(fact["condition_utc"], original["condition_utc"]),
                    "first_written_utc": original["written_utc"],
                    "details": {key: {k: v for k, v in item.items() if k != "alert_id"} for key, item in facts.items()},
                }
                self.alerts.revise_fact(original["alert_id"], combined)
                return
        stored = self.alerts.write_fact(fact)
        if merge:
            self.recent[rule].setdefault(tool, []).append((when, stored))
