"""Build P1b real-tool and smoke reports from local collector output."""

import argparse
import json
import ntpath
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from statistics import mean

from detector import HEALTH_COUNTS, PROXY_HINT, add_health
from monitor import ROOT, JsonlTail, load_json
from targets import PROXY_ENDPOINT, PROXY_RECORD, PROXY_UNKNOWN, DnsCandidates, ProxyConnections, Targets, exe_name, remote_ip, utc


PASS, FAIL, SKIP = "通过", "未通过", "未测"
NO_PAIRS, NO_ESTATS = "未能对照", "未做"
UNMATCHED = "无法对应"
NOT_APPLICABLE = "不适用"
PROXY_LONG_LIVED = "不适用（代理长连接）"
LATE_ENABLE = "enabled_after_connection_start"
NO_SAMPLE = "EStats 无对应采样"
START_TOLERANCE = timedelta(seconds=2)  # ProcessTable.DedupeTolerance
# The runner pins the launched process handle through collector flush, so its PID
# cannot be reassigned in the selected windows. This tolerance is for clock error.
LAUNCH_TOLERANCE = timedelta(milliseconds=500)
TICKS_EPOCH = datetime(1, 1, 1, tzinfo=timezone.utc)


def window_start(value, width):
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    return value - (value - epoch) % width


def record_time(record, field):
    value = record.get(field)
    return utc(value) if value else None


def proc_time(proc):
    ticks = proc.rsplit(":", 1)[-1]
    return TICKS_EPOCH + timedelta(microseconds=int(ticks) // 10) if ticks.isdecimal() else None


def process(row):
    return {field: row.get(field) for field in ("proc", "pid", "exe", "tool", "tracked")} | {
        "create_utc": row.get("proc_create_utc"),
    }


def health_report(rows, state, run, stopped, width, start, end, complete):
    windows = defaultdict(dict)
    initial = set()
    proxy_status = []
    for row in rows:
        begin = utc(row["window_start"])
        finish = utc(row["window_end"])
        if finish - begin != width or window_start(begin, width) != begin:
            raise ValueError("健康窗口边界无效")
        if not row.get("late"):
            initial.add(begin)
        if row.get("proxy_status"):
            proxy_status.append(dict(window_start=begin.isoformat(), status=row["proxy_status"],
                                     reason=row.get("proxy_reason")))
        add_health(windows[begin], row)

    missing = []
    first = record_time(run, "start_utc")
    begins = [value for value in (first, start) if value is not None]
    ends = [value for value in (stopped, end) if value is not None]
    if begins and ends:
        current = window_start(min(begins), width)
        last = window_start(max(ends), width)
        while current <= last:
            if current not in initial:
                missing.append(current.isoformat())
            current += width
    gaps, losses, total = [], [], dict.fromkeys(HEALTH_COUNTS)
    for begin, row in sorted(windows.items()):
        stamp = begin.isoformat()
        if row["collector_gap"]:
            gaps.append({"window_start": stamp, "reason": row.get("gap_reason")})
        counts = {field: row.get(field) for field in HEALTH_COUNTS}
        if any(counts.values()):
            losses.append({"window_start": stamp, **counts})
        add_health(total, row)

    clean_stop = (state.get("alive_at_stop") is True and state.get("exit_code") == 0
                  and stopped is not None and complete and (end is None or stopped >= end))
    return {"status": state.get("status", "未启动"), "reason": state.get("reason"),
            "clean_stop": clean_stop, "windows": len(initial), "missing_windows": missing,
            "gap_windows": gaps, "loss_windows": losses, "proxy_status": proxy_status,
            **{field: total[field] for field in HEALTH_COUNTS}}


def health_ok(health, mode):
    loss_field = "etw_events_lost" if mode == "etw" else "queue_dropped"
    return (health["clean_stop"] and health["windows"] > 0 and health[loss_field] == 0
            and not (health["missing_windows"] or health["gap_windows"] or health["loss_windows"]))


def time_matches(left, right, tolerance=START_TOLERANCE):
    return left is not None and right is not None and abs(left - right) <= tolerance


def endpoint_key(endpoint):
    ip = remote_ip(endpoint)
    if ip is None:
        return endpoint
    address, _, port = endpoint.rpartition(":")
    if not address or not port.isdecimal():
        return str(ip)
    return f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"


class Capture:
    def __init__(self, directory, metadata):
        self.directory = directory
        self.width = timedelta(seconds=metadata["window_seconds"])
        self.health = {}
        self.windows = {}
        self.boot_ids = {}
        self.record_untracked = None
        config = ROOT / "config"
        self.proxy_connections = ProxyConnections(load_json(config / "proxies.json"))
        self.proxies = self.proxy_connections.proxies
        for mode in ("etw", "estats"):
            col = directory / mode
            run = self.optional_json(col / "run.json") or {}
            if mode == "etw":
                self.record_untracked = run.get("record_untracked")
            stopped = self.optional_json(col / "stopped.json")
            stopped_at = utc(stopped) if stopped else None
            self.boot_ids[mode] = run.get("boot_id")
            self.windows[mode] = defaultdict(list)
            for row in self.rows(col / "windows.jsonl"):
                self.windows[mode][utc(row["window_start"])].append(row)
                if mode == "etw":
                    self.proxy_connections.observe_listener_window(row)
            self.health[mode] = health_report(
                self.rows(col / "health.jsonl"), metadata["collectors"].get(mode, {}), run,
                stopped_at, self.width,
                record_time(metadata, "capture_start_utc"), record_time(metadata, "capture_end_utc"),
                (col / "done").is_file())

        self.tools = defaultdict(set)
        for rule in load_json(config / "tools.json")["tools"]:
            self.tools[rule["tool"]].update(map(exe_name, rule["exe"]))
        self.tool_exes = set().union(*self.tools.values()) - self.proxies
        for row in self.rows(directory / "etw" / "proxy.jsonl"):
            self.proxy_connections.observe(row)
        self.targets = Targets(load_json(config / "targets.json"))
        rule_config = load_json(config / "rules.json")
        self.settle = timedelta(seconds=rule_config.get("dns_settle_seconds", 2))
        self.dns = DnsCandidates(timedelta(minutes=rule_config["dns_retention_minutes"]))
        self.local_ips = {remote_ip(ip) for ip in metadata.get("local_ips", [])} - {None}
        self.process_events = {}
        for event in self.rows(directory / "etw" / "events.jsonl"):
            self.proxy_connections.observe_listener(event)
            if event["type"] == "dns":
                self.dns.observe(event)
            elif event["type"] == "process_start" and event.get("tracked"):
                self.process_events[event["proc"]] = event

        self.gaps = defaultdict(list)
        for row in self.rows(directory / "estats" / "estats_gaps.jsonl"):
            self.gaps[row["pid"], endpoint_key(row["remote"])].append(row)
        self.alerts = defaultdict(list)
        for row in self.rows(directory / "alerts" / "alerts.jsonl"):
            self.alerts[utc(row["window_start"])].append({field: row.get(field) for field in (
                "rule", "priority", "tool", "remote", "target", "scope", "latency_ms", "condition_utc", "pid", "proc",
            )})

    @staticmethod
    def optional_json(path):
        return load_json(path) if path.is_file() else None

    @staticmethod
    def rows(path):
        return JsonlTail(path).read(require_complete=True)

    def interval_rows(self, windows, start, end):
        if start is None or end is None or end <= start:
            return
        current = window_start(start, self.width)
        while current < end:
            yield from windows.get(current, ())
            current += self.width

    def describe(self, row):
        info = process(row)
        info["exe"] = ntpath.basename(info["exe"] or "")
        event = self.process_events.get(row["proc"], {})
        info["parent_pid"] = event.get("parent_pid")
        info["create_utc"] = info["create_utc"] or event.get("utc")
        return info

    def is_local(self, ip):
        return ip is not None and (ip.is_loopback or ip in self.local_ips)

    def describe_target(self, row):
        remote = row["remote"]
        ip = remote_ip(remote)
        end = utc(row["window_end"])
        proxy = self.proxy_connections.lookup(row)
        if proxy:
            domains = [proxy.domain] if proxy.domain else []
            match = self.targets.match(row.get("tool"), domains, proxy.ip, end)
            return proxy.target, proxy.source, domains, match.category, proxy.route
        domains = self.dns.lookup(ip, row["proc"], end, end + self.settle)
        match = self.targets.match(row.get("tool"), domains, ip, end)
        route = "本机端点（代理未确认）" if self.is_local(ip) else "远端"
        return remote, None, domains, match.category, route

    def aggregate_targets(self, rows):
        totals = {}
        for row in rows:
            target, source, domains, category, route = self.describe_target(row)
            unknown_port = row.get("local_port") if source == PROXY_UNKNOWN else None
            key = (row["proc"], row["proto"], row["remote"], target, source, unknown_port)
            total = totals.get(key)
            if total is None:
                total = totals[key] = dict(self.describe(row), proto=row["proto"], remote=row["remote"],
                                           target=target, target_source=source, local_port=unknown_port,
                                           sent_bytes=0, recv_bytes=0, candidate_domains=set(),
                                           categories=set(), routes=set())
            total["candidate_domains"].update(domains)
            total["categories"].add(category)
            total["routes"].add(route)
            for field in ("sent_bytes", "recv_bytes"):
                total[field] += row[field]
        for total in totals.values():
            for field in ("candidate_domains", "categories", "routes"):
                total[field] = sorted(total[field])
        return list(totals.values())

    def compare(self, targets, processes, tested, start, end):
        endpoints = {}
        for row in targets:
            if row["proto"] == "tcp":
                key = (row["proc"], endpoint_key(row["remote"]))
                total = endpoints.setdefault(key, dict(row, sent_bytes=0, routes=set()))
                total["sent_bytes"] += row["sent_bytes"]
                total["routes"].update(row["routes"])
        targets = list(endpoints.values())
        estimates = defaultdict(dict)
        instances = defaultdict(dict)
        for row in self.interval_rows(self.windows["estats"], start, end):
            if row["proto"] != "tcp" or not row["tracked"]:
                continue
            key = row["pid"], endpoint_key(row["remote"])
            est = estimates[key].setdefault(row["proc"], dict(process(row), sent_bytes=0))
            est["sent_bytes"] += row["sent_bytes"]
            instances[row["pid"]].setdefault(row["proc"], est)

        available = self.health["estats"]["status"] == "已启动"
        same_boot = self.boot_ids["estats"] == self.boot_ids["etw"]
        pairs = {}
        unmatched = {}
        if available and same_boot:
            # Reserve exact instances across all endpoints before considering clock tolerance.
            pairs = {row["proc"]: row["proc"] for row in processes
                     if row["proc"] in instances[row["pid"]]}
            used = set(pairs.values())
            candidates = {}
            for row in processes:
                proc = row["proc"]
                if proc in pairs:
                    continue
                nearby = [est["proc"] for est in instances[row["pid"]].values()
                          if exe_name(est["exe"]) == exe_name(row["exe"])
                          and time_matches(record_time(row, "create_utc"), record_time(est, "create_utc"))]
                candidates[proc] = [key for key in nearby if key not in used]
                if nearby and not candidates[proc]:
                    unmatched[proc] = "EStats 实例已配给其他 ETW 实例"
            claims = Counter(key for keys in candidates.values() for key in keys)
            for proc, keys in candidates.items():
                if len(keys) == 1 and claims[keys[0]] == 1:
                    pairs[proc] = keys[0]
                elif keys:
                    unmatched[proc] = "进程实例匹配不唯一"

            # Compare the union so an EStats-only send cannot disappear from the result.
            observed = {(row["proc"], endpoint_key(row["remote"])) for row in targets if row["proto"] == "tcp"}
            peers = {pairs[row["proc"]]: row for row in processes
                     if row["proc"] in tested and row["proc"] in pairs}
            for (_, endpoint), group in estimates.items():
                for est in group.values():
                    peer = peers.get(est["proc"])
                    if peer and est["sent_bytes"] > 0 and (peer["proc"], endpoint) not in observed:
                        targets.append(dict(peer, proto="tcp", remote=endpoint, sent_bytes=0))
                        observed.add((peer["proc"], endpoint))

        checks = []
        for row in targets:
            if row["proto"] != "tcp":
                continue
            proc = row["proc"]
            created = record_time(row, "create_utc")
            key = row["pid"], endpoint_key(row["remote"])
            est = estimates[key].get(pairs.get(proc))
            reasons = set()
            # Polling can report loss/closure just after the last selected window.
            floor = window_start(start, self.width)
            through = window_start(end - timedelta.resolution, self.width) + self.width
            for gap in self.gaps[key]:
                gap_time = utc(gap["utc"])
                if floor - timedelta(seconds=1) <= gap_time < through + timedelta(seconds=1):
                    if (gap["proc"] == proc or (est and gap["proc"] == est["proc"])
                            or time_matches(created, proc_time(gap["proc"]))):
                        reasons.add(gap["reason"])

            if available and same_boot:
                for mode, health in self.health.items():
                    if any(floor <= utc(mark) < through for mark in health["missing_windows"]):
                        reasons.add(f"{mode} 健康窗口缺失")
                    for field in ("gap_windows", "loss_windows"):
                        if any(floor <= utc(mark["window_start"]) < through for mark in health[field]):
                            reasons.add(f"{mode} 采集缺口或丢失")

            status, relative = NO_PAIRS, None
            es_bytes = est["sent_bytes"] if est and available and same_boot else None
            if not available:
                status = NO_ESTATS
            elif not same_boot:
                reasons.add("开机标识不一致")
            elif proc in unmatched:
                status = UNMATCHED
                reasons.add(unmatched[proc])
            elif LATE_ENABLE in reasons and PROXY_ENDPOINT in row.get("routes", ()):
                status = PROXY_LONG_LIVED
            elif reasons:
                status = "缺测"
            elif es_bytes is not None:
                if es_bytes == row["sent_bytes"] == 0:
                    continue
                diff = abs(row["sent_bytes"] - es_bytes)
                basis = row["sent_bytes"] or es_bytes
                relative = diff / basis
                status = PASS if diff * 100 <= basis else FAIL
            else:
                reasons.add(NO_SAMPLE)
            checks.append({"proc": proc, "pid": row["pid"], "remote": row["remote"],
                           "etw_sent_bytes": row["sent_bytes"], "estats_sent_bytes": es_bytes,
                           "relative_difference": relative, "status": status, "reasons": sorted(reasons)})
        return checks

    def smoke(self, start, end, samples):
        grouped = defaultdict(lambda: {"sent_bytes": 0, "targets": set(), "named": set(),
                                       "recovered": set(), "proxy_unknown": set()})
        for row in self.interval_rows(self.windows["etw"], start, end):
            if not row["tracked"] or row["sent_bytes"] <= 0 or exe_name(row["exe"]) in self.proxies:
                continue
            target, source, domains, _, _ = self.describe_target(row)
            key = (source, target)
            if source == PROXY_UNKNOWN:
                key += (row["remote"], row["proto"], row.get("local_port"))
            group = grouped[row["tool"]]
            group["sent_bytes"] += row["sent_bytes"]
            group["targets"].add(key)
            if domains:
                group["named"].add(key)
            if source == PROXY_RECORD:
                group["recovered"].add(key)
            elif source == PROXY_UNKNOWN:
                group["proxy_unknown"].add(key)
        tools = []
        for name, group in sorted(grouped.items(), key=lambda item: item[0] or ""):
            count = len(group["targets"])
            unknown = len(group["targets"] - group["named"])
            tools.append(dict(tool=name, sent_bytes=group["sent_bytes"], target_count=count,
                              unknown_targets=unknown, unknown_ratio=unknown / count,
                              proxy_recovered=len(group["recovered"]), proxy_unknown=len(group["proxy_unknown"])))
        alerts = Counter((row["rule"], row["tool"] or "—")
                         for row in self.interval_rows(self.alerts, start, end))
        resources = {}
        # samples 可能是只能读一遍的生成器（Capture.rows 逐行产出）；不先转成列表，
        # 第一个采集器的循环就会把它读空，后面的采集器全显示 0 个样本
        samples = list(samples)
        for mode in self.health:
            readings = [row for row in samples if row["mode"] == mode]
            resources[mode] = dict(sample_count=len(readings),
                                   cpu_average=mean(row["cpu_percent"] for row in readings) if readings else None,
                                   cpu_peak=max((row["cpu_percent"] for row in readings), default=None),
                                   memory_peak_bytes=max((row["working_set_bytes"] for row in readings), default=None))
        return {"tools": tools, "alerts": [{"rule": rule, "tool": tool, "count": count}
                                           for (rule, tool), count in sorted(alerts.items())], "resources": resources}

    def section(self, segment):
        fields = ("id", "tool", "kind", "status", "reason", "exit_code", "start_utc", "end_utc", "measure_end_utc")
        result = {field: segment.get(field) for field in fields}
        result["stderr_tail"] = []
        if segment["kind"] == "cli" and result["exit_code"] not in (None, 0):
            # A segment id comes from run.json, including when replaying an older run.
            cli_directory = f"cli-{segment['id']}"
            if ntpath.basename(cli_directory) == cli_directory:
                tail = self.directory / cli_directory / "stderr-tail.txt"
                try:
                    with tail.open(encoding="utf-8-sig", errors="replace") as stream:
                        result["stderr_tail"] = list(deque((line.rstrip("\r\n")[:300] for line in stream), maxlen=3))
                except OSError:
                    pass
        result["forced_descendants"] = [{field: child.get(field) for field in ("pid", "exe")}
                                        for child in segment.get("forced_descendants", [])]
        start = record_time(segment, "start_utc")
        end = record_time(segment, "measure_end_utc") or record_time(segment, "end_utc")
        rows = list(self.interval_rows(self.windows["etw"], start, end))
        process_rows = {row["proc"]: self.describe(row) for row in rows if row["tracked"]}
        launches = [{field: launch.get(field) for field in ("pid", "create_utc", "exe")}
                    for launch in segment.get("launched", [])]
        # A start event is evidence even if only a child of the launcher sends.
        if start is not None and end is not None:
            for event in self.process_events.values():
                if start <= utc(event["utc"]) < end:
                    info = self.describe(event)
                    process_rows.setdefault(event["proc"], info)
        for launch in launches:
            created = record_time(launch, "create_utc")
            matches = [row for row in process_rows.values() if row["pid"] == launch["pid"]
                       and exe_name(row["exe"]) == exe_name(launch["exe"])
                       and time_matches(record_time(row, "create_utc"), created, LAUNCH_TOLERANCE)]
            launch["matched_proc"] = matches[0]["proc"] if len(matches) == 1 else None
            launch["attributed"] = len(matches) == 1 and matches[0]["tool"] == segment["tool"]

        proxy = self.aggregate_targets(row for row in rows if exe_name(row["exe"]) in self.proxies
                                       and not self.is_local(remote_ip(row["remote"])))
        tracked = self.aggregate_targets(row for row in rows if row["tracked"] and exe_name(row["exe"]) not in self.proxies)
        untracked = self.aggregate_targets(row for row in rows if not row["tracked"] and row["sent_bytes"] > 0
                                           and exe_name(row["exe"]) in self.tool_exes)
        for target in proxy:
            target["proxy_hint"] = PROXY_HINT

        if segment["kind"] == "gui":
            attributed = any(row["tool"] == segment["tool"] and row["sent_bytes"] > 0
                             and exe_name(row["exe"]) in self.tools[segment["tool"]] for row in tracked)
            tested = {row["proc"] for row in process_rows.values() if row["tool"] == segment["tool"]}
        else:
            attributed = bool(launches) and all(launch["attributed"] for launch in launches)
            tested = {launch["matched_proc"] for launch in launches if launch["attributed"]}
            # Include descendants when the parent PID is unambiguous in the segment.
            pid_owners = Counter(row["pid"] for row in process_rows.values())
            changed = True
            while changed:
                parents = {process_rows[key]["pid"]: record_time(process_rows[key], "create_utc")
                           for key in tested if pid_owners[process_rows[key]["pid"]] == 1}
                children = set()
                for row in process_rows.values():
                    parent_start = parents.get(row["parent_pid"])
                    child_start = record_time(row, "create_utc")
                    if parent_start and child_start and parent_start < child_start and row["tool"] == segment["tool"]:
                        children.add(row["proc"])
                changed = bool(children - tested)
                tested.update(children)
        measured = segment["status"] in ("ran", "failed")
        checks = []
        if measured and start and end:
            checks = self.compare([row for row in tracked if row["proc"] in tested],
                                  process_rows.values(), tested, start, end)
        statuses = {row["status"] for row in checks}
        byte_result = NO_ESTATS if self.health["estats"]["status"] != "已启动" else NO_PAIRS
        if FAIL in statuses or PASS in statuses:
            byte_result = FAIL if FAIL in statuses else PASS
        # 只有代理长连接组和"EStats 无对应采样"组时整段才算不适用；同段里走 TUN 或直连的缺测组
        # 不能借代理组的名义一起算作不适用，否则会把真实的缺测藏起来（此时整段记"未能对照"）
        elif checks and all(row["status"] == PROXY_LONG_LIVED or NO_SAMPLE in row["reasons"] for row in checks):
            byte_result = NOT_APPLICABLE
        attribution = (PASS if attributed and not untracked else FAIL) if measured else SKIP
        verdict = (FAIL if segment["status"] == "failed" or FAIL in (attribution, byte_result) else PASS) if measured else SKIP
        recovered = {(row["tool"], row["target"]) for row in tracked if row["target_source"] == PROXY_RECORD}
        unknown = {(row["tool"], row["remote"], row["proto"], row["local_port"])
                   for row in tracked if row["target_source"] == PROXY_UNKNOWN}
        return dict(result, attribution=attribution, byte_comparison=byte_result if measured else SKIP, verdict=verdict,
                    launched=launches, processes=list(process_rows.values()), untracked=untracked,
                    targets=tracked, byte_checks=checks, proxies=proxy,
                    proxy_recovered=len(recovered), proxy_unknown=len(unknown),
                    alerts=list(self.interval_rows(self.alerts, start, end)))


def summarize(directory):
    metadata = load_json(directory / "run.json")
    capture = Capture(directory, metadata)
    mode = metadata["mode"]
    result = {"mode": mode, "health": capture.health, "reason": metadata.get("reason"),
              "record_untracked": capture.record_untracked,
              "artifact_errors": metadata.get("artifact_errors", []),
              "capture_start_utc": metadata.get("capture_start_utc"), "capture_end_utc": metadata.get("capture_end_utc")}
    etw_ok = health_ok(capture.health["etw"], "etw")
    if mode == "tools":
        sections = [capture.section(segment) for segment in metadata["segments"]]
        counts = Counter(section["verdict"] for section in sections)
        proxy_groups = sum(check["status"] == PROXY_LONG_LIVED
                           for section in sections for check in section["byte_checks"])
        result.update(sections=sections, counts={status: counts[status] for status in (PASS, FAIL, SKIP)},
                      proxy_long_lived_groups=proxy_groups,
                      verdict=FAIL if counts[FAIL] or not etw_ok or metadata.get("reason") else PASS if counts[PASS] else SKIP)
    else:
        start, end = (record_time(metadata, key) for key in ("capture_start_utc", "capture_end_utc"))
        result["smoke"] = capture.smoke(start, end, Capture.rows(directory / "resources.jsonl"))
        estats = capture.health["estats"]
        estats_ok = estats["status"] == "未启用" or health_ok(estats, "estats")
        duration = timedelta(minutes=metadata["smoke_minutes"])
        result["verdict"] = PASS if etw_ok and estats_ok and start and end and end - start >= duration else FAIL
    return result


def cell(value):
    if value is None:
        return "—"
    return str(value).replace("\r", " ").replace("\n", " ").replace("|", "\\|")


def percent(value):
    return f"{value:.2%}" if value is not None else None


def table(lines, headers, rows):
    rows = list(rows)
    if not rows:
        lines.extend(["暂无记录。", ""])
        return
    lines.extend(["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"])
    lines.extend("| " + " | ".join(map(cell, row)) + " |" for row in rows)
    lines.append("")


def target_table(lines, rows):
    table(lines, ("进程实例", "程序", "远端", "本机端口", "协议", "发送 B", "接收 B", "域名或补回目标", "目标来源", "名单类别", "链路"),
          ((row["proc"], row["exe"], row["remote"], row["local_port"], row["proto"], row["sent_bytes"], row["recv_bytes"],
            row["target"] if row["target_source"] else "、".join(row["candidate_domains"]) or "域名未知",
            PROXY_RECORD if row["target_source"] == PROXY_RECORD else "DNS 候选" if row["candidate_domains"] else None,
            "、".join(row["categories"]),
            "、".join(row["routes"] + ([row["proxy_hint"]] if "proxy_hint" in row else []))) for row in rows))


def markdown(summary):
    lines = ["# P1b 本机实测", "", f"**{summary['mode']} 总判定 {summary['verdict']}**", ""]
    if summary.get("reason"):
        lines.extend([cell(summary["reason"]), ""])
    if summary.get("artifact_errors"):
        lines.extend([*(cell(error) for error in summary["artifact_errors"]), ""])
    if "health" not in summary:
        return "\n".join(lines)
    filtered = summary.get("record_untracked") is False
    if filtered:
        lines.extend(["未记录未跟踪进程的明细。配置名单内的代理进程仅保留 ETW 窗口汇总。归属判定基于已记录的跟踪实例。", ""])
    lines.extend([f"采集 UTC {cell(summary['capture_start_utc'])} 至 {cell(summary['capture_end_utc'])}。", "",
                  "## 采集健康", ""])
    health = summary["health"]
    table(lines, ("模式", "状态", "按预期停止", "窗口数", "缺口窗", "ETW 丢事件", "缓冲丢失", "队列丢弃"),
          ((mode, row["status"], "是" if row["clean_stop"] else "否", row["windows"],
            len(set(row["missing_windows"]) | {gap["window_start"] for gap in row["gap_windows"]}),
            *(row[field] for field in HEALTH_COUNTS)) for mode, row in health.items()))
    for mode, row in health.items():
        if row["reason"]:
            lines.extend([f"{mode} {cell(row['reason'])}", ""])
        for start in row["missing_windows"]:
            lines.append(f"- {mode} {start} 缺少常规健康窗口")
        for gap in row["gap_windows"]:
            lines.append(f"- {mode} {gap['window_start']} 采集缺口 {cell(gap['reason'])}")
        for loss in row["loss_windows"]:
            counts = "/".join(cell(loss[field]) for field in HEALTH_COUNTS)
            lines.append(f"- {mode} {loss['window_start']} 丢事件／缓冲丢失／队列丢弃 {counts}")
        for proxy in row["proxy_status"]:
            lines.append(f"- {mode} {proxy['window_start']} {proxy['status']} {cell(proxy['reason'])}")
        lines.append("")

    if summary["mode"] == "smoke":
        smoke = summary["smoke"]
        lines.extend(["## 工具发送汇总", ""])
        table(lines, ("工具", "发送 B", "目标数", "域名未知目标", "域名未知比例", "经代理补回", "代理目标未知"),
              ((row["tool"], row["sent_bytes"], row["target_count"], row["unknown_targets"], percent(row["unknown_ratio"]),
                row["proxy_recovered"], row["proxy_unknown"])
               for row in smoke["tools"]))
        lines.extend(["## 告警", ""])
        table(lines, ("规则", "工具", "条数"), ((row["rule"], row["tool"], row["count"]) for row in smoke["alerts"]))
        lines.extend(["## 采集器资源", ""])
        table(lines, ("模式", "样本数", "平均 CPU%", "峰值 CPU%", "工作集峰值 B"),
              ((mode, row["sample_count"], row["cpu_average"], row["cpu_peak"], row["memory_peak_bytes"])
               for mode, row in smoke["resources"].items()))
    else:
        lines.extend(["## 工具判定汇总", ""])
        lines.extend([f"总判定仅纳入可比组的字节差异。代理长连接不适用组数 {summary['proxy_long_lived_groups']}。", ""])
        table(lines, ("工具", "归属", "字节对照", "本段判定"),
              ((row["tool"], row["attribution"], row["byte_comparison"], row["verdict"]) for row in summary["sections"]))
        for row in summary["sections"]:
            lines.extend([f"## {row['tool']}", "", f"段 UTC {cell(row['start_utc'])} 至 {cell(row['end_utc'])}。",
                          f"计入窗口的观测截止 UTC {cell(row['measure_end_utc'])}。", ""])
            if row["reason"]:
                lines.extend([cell(row["reason"]), ""])
            if row["stderr_tail"]:
                lines.extend([*(f">     {line}" for line in row["stderr_tail"]), ""])
            lines.extend(["### 脚本启动的进程", ""])
            table(lines, ("程序", "PID", "创建 UTC", "ETW 实例", "归属一致"),
                  ((p["exe"], p["pid"], p["create_utc"], p["matched_proc"], "是" if p["attributed"] else "否")
                   for p in row["launched"]))
            if row["forced_descendants"]:
                lines.extend(["### 被强制终止的后代", ""])
                table(lines, ("PID", "程序"), ((p["pid"], p["exe"]) for p in row["forced_descendants"]))
            lines.extend(["### 已跟踪的进程实例", ""])
            table(lines, ("进程实例", "程序", "工具", "PID", "创建 UTC", "父 PID"),
                  ((p["proc"], p["exe"], p["tool"], p["pid"], p["create_utc"], p["parent_pid"]) for p in row["processes"]))
            lines.extend(["### 工具进程的远端", ""])
            lines.extend([f"经代理补回 {row['proxy_recovered']} 个 / 代理目标未知 {row['proxy_unknown']} 个。", ""])
            target_table(lines, row["targets"])
            if not filtered:
                lines.extend(["### 工具名单内有发送的未跟踪实例", ""])
                target_table(lines, row["untracked"])
            lines.extend(["### EStats 字节对照", "", row["byte_comparison"], ""])
            table(lines, ("ETW 实例", "远端", "ETW 发送 B", "EStats 数据 B", "相对差", "结果", "原因"),
                  ((b["proc"], b["remote"], b["etw_sent_bytes"], b["estats_sent_bytes"], percent(b["relative_difference"]),
                    b["status"], "、".join(b["reasons"])) for b in row["byte_checks"] if b["status"] != UNMATCHED))
            unmatched = [b for b in row["byte_checks"] if b["status"] == UNMATCHED]
            if unmatched:
                lines.extend(["### 无法对应的实例与远端", ""])
                table(lines, ("ETW 实例", "远端", "ETW 发送 B", "原因"),
                      ((b["proc"], b["remote"], b["etw_sent_bytes"], "、".join(b["reasons"])) for b in unmatched))
            lines.extend(["### 同期代理进程出网", ""])
            target_table(lines, row["proxies"])
            lines.extend(["### 本段告警", ""])
            table(lines, ("规则", "优先级", "工具", "目标", "时延 ms", "条件 UTC"),
                  ((a["rule"], a["priority"], a["tool"], "全部目标" if a["scope"] == "tool_all_targets" else a["target"] or a["remote"],
                    a["latency_ms"], a["condition_utc"]) for a in row["alerts"]))
    lines.extend(["本机代理和 TUN 假 IP 使用代理记录归名。同期代理出网按代理进程计数。",
                  "告警仅作观察，误报率按有标签样本评估，见 docs/ARCHITECTURE.md。", ""])
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    directory = parser.parse_args(argv).directory
    directory.mkdir(parents=True, exist_ok=True)
    try:
        summary = summarize(directory)
    except (OSError, ValueError, KeyError, TypeError, OverflowError) as exc:
        summary = {"mode": "P1b", "verdict": FAIL, "reason": f"报告输入无效（{type(exc).__name__}）"}
    outputs = (("p1b-real-summary.json", json.dumps(summary, ensure_ascii=False, indent=2) + "\n"),
               ("p1b-real-report.md", markdown(summary)))
    write_failed = False
    for name, contents in outputs:
        try:
            (directory / name).write_text(contents, encoding="utf-8")
        except OSError:
            write_failed = True
    if write_failed:
        return 4
    return 1 if summary["verdict"] == FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main())
