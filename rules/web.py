"""Serve the committed monitor database on the local IPv4 loopback interface."""

import argparse
import json
import logging
import os
import re
import secrets
import sqlite3
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta, timezone
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import parse_qs, urlsplit

from detector import HEALTH_COUNTS
from blocker import Blocker, DEFAULT_TTL, MAX_TTL, PowerShellBackend, Protection, WfpBackend, controller_lock
from storage import BLOCK_FIELDS, BLOCK_HEADERS, BlockJournal, StorageReader, block_logs, timestamp
from targets import FAKE_IP, PROXY_RECORD, PROXY_UNKNOWN, parse_ip, utc
from content_fingerprint import CONTENT_MATCH, CREDENTIAL_LABELS, describe_source
from ui_alerts import CONFIG_RULES, SEND_RULES, decode_alert, evidence_lines


HOST = "127.0.0.1"
PORT = 8766
DEFAULT_DB = Path(__file__).resolve().parents[1] / "out" / "monitor.db"
LOG = logging.getLogger(__name__)
REQUIRED_TABLES = {"alerts", "net_windows", "netguard_events", "health_records", "ingest_batches", "input_records"}
DISPOSITION_RULES = (*SEND_RULES, CONTENT_MATCH, "R6+R7")
WINDOWS = "tracked=1 AND is_proxy=0 AND COALESCE(mode, 'etw')=?"
TARGET_FIELDS = """
    CASE WHEN proxy_target_unknown=1 THEN '代理目标未知'
         ELSE COALESCE(proxy_target, target, remote_ip) END AS destination,
    proxy_target, proxy_target_unknown, target_source
"""
SAME_SESSION = "h.source=s.source AND h.session_id=s.session_id AND h.etw_session IS s.etw_session"
HEARTBEAT = """h.late=0 AND (h.status='heartbeat' OR
              (h.status='interrupted' AND (h.record_id IS NOT NULL OR h.window_start IS NOT NULL)))"""
LIFECYCLE = {
    "started": "已启动", "restarted": "已重启", "disabled": "未启用", "stopped": "采集器未运行",
    "interrupted": "中断",
}


def add_db_argument(parser):
    parser.add_argument("--db", type=Path, default=DEFAULT_DB, help="SQLite 路径，默认 out/monitor.db")


def port_number(value):
    port = int(value)
    if not 0 <= port <= 65535:
        raise argparse.ArgumentTypeError("端口须在 0 至 65535 之间")
    return port


def rows(db, query, params=()):
    return [dict(row) for row in db.execute(query, params)]


def overview(db, mode):
    targets = rows(db, f"""
        SELECT tool, {TARGET_FIELDS}, SUM(sent_bytes) AS sent_bytes, SUM(recv_bytes) AS recv_bytes
        FROM net_windows WHERE {WINDOWS} AND (sent_bytes>0 OR recv_bytes>0)
        GROUP BY tool, destination, proxy_target, proxy_target_unknown, target_source
        ORDER BY tool, sent_bytes DESC, recv_bytes DESC, destination, target_source
        """, (mode,)) if db else []
    tools = {}
    for target in targets:
        tool = target.pop("tool")
        total = tools.setdefault(tool, dict(tool=tool, sent_bytes=0, recv_bytes=0, targets=[]))
        for field in ("sent_bytes", "recv_bytes"):
            total[field] += target[field]
        total["targets"].append(target)
    return {"mode": mode, "tools": list(tools.values())}


def alerts(db, rules, limit):
    if db is None:
        return []
    placeholders = ",".join("?" for _ in rules)
    return [decode_alert(row) for row in db.execute(f"""
        SELECT * FROM alerts WHERE rule IN ({placeholders})
        ORDER BY activity_utc DESC, alert_id LIMIT ?
        """, (*rules, limit))]


def configuration(db, limit):
    events = rows(db, "SELECT * FROM netguard_events ORDER BY utc DESC, record_id DESC LIMIT ?", (limit,)) if db else []
    for event in events:
        event["observation"] = "观测到配置改动"
        for key in ("before", "after"):
            event[key] = json.loads(event.pop(key + "_json"))
    return {"observation": "观测到配置改动", "alerts": alerts(db, CONFIG_RULES, limit), "netguard_events": events}


def health(db, now):
    if db is None:
        return []
    sessions = rows(db, f"""
        WITH sessions AS (
            SELECT source, session_id, etw_session, MAX(session_start_utc) AS session_start_utc,
                   MAX(boot_id) AS boot_id, MAX(mode) AS mode, MIN(utc) AS first_utc,
                   MAX(CASE WHEN status IN ('started','restarted') THEN status END) AS startup,
                   MAX(CASE WHEN status='stopped' THEN utc END) AS stopped_utc,
                   MAX(CASE WHEN status='interrupted' AND record_id IS NULL AND window_start IS NULL
                            THEN utc END) AS interrupted_utc,
                   MAX(CASE WHEN status='disabled' THEN 1 ELSE 0 END) AS disabled,
                   MAX(CASE WHEN status IN ('started','restarted','interrupted') AND record_id IS NULL
                            THEN json_extract(raw_json, '$.window_seconds') END) AS window_seconds
            FROM health_records GROUP BY source, session_id, etw_session
        )
        SELECT s.*, beat.utc AS heartbeat_utc, beat.window_start, beat.reason, beat.collector_gap,
               beat.etw_events_lost, beat.etw_buffers_lost, beat.queue_dropped
        FROM sessions s LEFT JOIN health_records beat ON beat.id=(
            SELECT h.id FROM health_records h WHERE {SAME_SESSION} AND {HEARTBEAT}
            ORDER BY h.utc DESC, h.id DESC LIMIT 1
        ) ORDER BY s.source, COALESCE(s.session_start_utc, s.first_utc) DESC, s.session_id, s.etw_session
        """)
    next_start = {}
    for session in sessions:
        start = session["session_start_utc"] or session["first_utc"]
        source = session["source"]
        current, successor = next_start.get(source, (start, None))
        if start < current:
            current, successor = start, current
        next_start[source] = current, successor
        session["next_start_utc"] = successor
        beat = session["heartbeat_utc"]
        last_seen = max(start, beat or start)
        window_width = session["window_seconds"]
        if not window_width and beat and session["window_start"]:
            window_width = (utc(beat) - utc(session["window_start"])).total_seconds()
        deadline = utc(last_seen) + timedelta(seconds=3 * (window_width if window_width and window_width > 0 else 10))
        explicit = session["interrupted_utc"]
        explicit = explicit if explicit and (not beat or explicit > beat) else None
        until = min(now, utc(successor)) if successor else now
        if session["stopped_utc"]:
            until = min(until, utc(session["stopped_utc"]))
        session["outage_start_utc"] = explicit or (timestamp(deadline) if until > deadline else None)
        session["heartbeat_interrupted"] = bool(session["outage_start_utc"] and not session["stopped_utc"] and not successor)
        session["collector_running"] = (False if session["stopped_utc"] or successor or session["heartbeat_interrupted"]
                                        else True if beat else None)
        session["state"] = ("心跳中断 / 采集器未运行" if session["heartbeat_interrupted"] else
                            "采集器未运行" if session["collector_running"] is False else
                            "中断" if session["collector_gap"] else "运行中" if beat else "等待心跳")
        session["startup_label"] = LIFECYCLE.get(session["startup"])
        session["etw_enabled"] = not (session["disabled"] or session["mode"] == "estats")
        counters = {}
        for field in HEALTH_COUNTS:
            value = session[field]
            if field.startswith("etw_") and not session["etw_enabled"]:
                label = "未启用"
            elif value is None:
                label = "查询失败" if beat else "暂无观测"
            else:
                label = "确实为 0" if value == 0 else "采集不完整"
            counters[field] = {"value": value, "label": label}
        session["counters"] = counters
    return sessions


def timeline(db, mode, limit, sessions, send_alerts, now):
    if db is None:
        return []
    activity = rows(db, f"""
        SELECT 'send' AS kind, w.window_end AS utc, w.window_start, w.window_end, w.tool, w.instance_id,
               {TARGET_FIELDS}, w.sent_bytes, w.recv_bytes, w.late, b.source, b.session AS session_id
        FROM net_windows w JOIN input_records i ON w.record_id=i.id JOIN ingest_batches b ON i.batch_id=b.id
        WHERE {WINDOWS} AND sent_bytes>0
        ORDER BY w.window_end DESC, w.record_id DESC LIMIT ?
        """, (mode, limit))
    activity.extend(dict(kind="alert", utc=a["activity_utc"], **a) for a in send_alerts)
    gaps = rows(db, f"""
        SELECT 'gap' AS kind, '采集不完整' AS label, s.utc, s.window_start, s.source, s.session_id, s.etw_session,
               s.status, s.reason, s.collector_gap, s.etw_events_lost, s.etw_buffers_lost, s.queue_dropped,
               CASE WHEN s.record_id IS NOT NULL OR s.window_start IS NOT NULL THEN s.utc ELSE (
                   SELECT MIN(h.utc) FROM health_records h WHERE {SAME_SESSION} AND h.utc>s.utc
                   AND (({HEARTBEAT}) OR h.status='stopped')
               ) END AS window_end
        FROM health_records s
        WHERE COALESCE(s.collector_gap,0)<>0 OR s.status IN ('interrupted','stopped')
           OR s.etw_events_lost>0 OR s.etw_buffers_lost>0 OR s.queue_dropped>0
        ORDER BY s.utc DESC, s.id DESC LIMIT ?
        """, (limit,))
    session_map = {(s["source"], s["session_id"], s["etw_session"]): s for s in sessions}
    for gap in gaps:
        session = session_map[gap["source"], gap["session_id"], gap["etw_session"]]
        gap["window_start"] = gap["window_start"] or gap["utc"]
        gap["window_end"] = gap["window_end"] or session["next_start_utc"] or timestamp(now)
        gap["reason"] = gap["reason"] or LIFECYCLE.get(gap["status"]) or "观测到丢失"
    for session in sessions:
        start = session["outage_start_utc"]
        if start and start != session["interrupted_utc"]:
            end = min(filter(None, (session["next_start_utc"], session["stopped_utc"], timestamp(now))))
            gaps.append(dict(kind="gap", label="采集不完整", utc=start, window_start=start, window_end=end,
                             status="interrupted", reason="心跳中断 / 采集器未运行", source=session["source"],
                             session_id=session["session_id"], etw_session=session["etw_session"]))
    activity.extend(sorted(gaps, key=lambda g: g["utc"], reverse=True)[:limit])
    return sorted(activity, key=lambda event: event["utc"], reverse=True)


def view(reader, route, mode, limit, now):
    with reader.snapshot(missing_ok=True) as db:
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")} if db else set()
        data = db if REQUIRED_TABLES <= tables else None
        if route == "/api/overview":
            return overview(data, mode)
        if route == "/api/configuration":
            return configuration(data, limit)
        if route == "/api/alerts":
            return {"alerts": alerts(data, (*SEND_RULES, CONTENT_MATCH), limit)}
        if route == "/api/block-logs":
            return {"block_logs": block_logs(db, limit=limit)}
        sessions = health(data, now)
        if route == "/api/health":
            return {"sessions": sessions}
        send_alerts = alerts(data, (*SEND_RULES, CONTENT_MATCH), limit)
        events = timeline(data, mode, limit, sessions, send_alerts, now)
        if route == "/api/timeline":
            return {"mode": mode, "events": events}
        return {"ready": data is not None, "overview": overview(data, mode), "health": sessions,
                "block_logs": block_logs(db, limit=limit),
                "timeline": events, "configuration": configuration(data, limit)}


def disposition_target(reader, alert_id):
    with reader.snapshot() as db:
        row = db.execute("SELECT * FROM alerts WHERE alert_id=?", (alert_id,)).fetchone()
        if row is None or row["rule"] not in DISPOSITION_RULES:
            raise ValueError("找不到可处置的发送告警")
        alert = decode_alert(row)
        detail = alert["detail"]
        fact = detail.get("details", {}).get("R7", detail)
        tool = alert["tool"]
        if not tool or len(tool) > 256 or tool == "*" or any(ord(char) < 32 for char in tool):
            raise ValueError("告警缺少可核实的工具")
        process = db.execute("SELECT exe_path FROM processes WHERE instance_id=? AND tracked=1",
                             (alert["instance_id"],)).fetchone()
        program = process["exe_path"] if process else None
    endpoint = fact.get("remote") or detail.get("remote") or ""
    try:
        # Parse IP-only and IP:port forms without treating arbitrary names as addresses.
        ip = parse_ip(endpoint)
        if ip is None:
            ip = parse_ip(urlsplit("//" + endpoint).hostname or "")
    except ValueError:
        ip = None
    projected = fact.get("target") or detail.get("target") or endpoint
    direct = (alert["rule"] != CONTENT_MATCH and not fact.get("proxy_hint") and
              not fact.get("proxy_target_unknown") and fact.get("target_source") != PROXY_RECORD
              and projected == endpoint and ip is not None and ip not in FAKE_IP
              and not (ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local))
    if direct:
        return program, str(ip), fact.get("candidate_domains") or (), {
            "tool": tool, "kind": "cidr", "target": f"{ip}/{ip.max_prefixlen}"}
    if fact.get("proxy_hint") or fact.get("proxy_target_unknown"):
        raise ValueError("告警的实际代理目标未知")
    target = urlsplit("//" + projected).hostname or ""
    if re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", target) and not parse_ip(target):
        return None, None, (), {"tool": tool, "kind": "host", "target": target}
    raise ValueError("告警缺少可核实的直连 IP 或代理域名")


def cell(value):
    if value is None:
        return "—"
    if isinstance(value, (dict, list, bool)):
        value = json.dumps(value, ensure_ascii=False)
    return escape(str(value), quote=True)


def table(headers, data):
    contents = "".join("<tr>" + "".join(f"<td>{cell(value)}</td>" for value in row) + "</tr>" for row in data)
    if not contents:
        return '<p class="empty">暂无记录</p>'
    heading = "".join(f'<th scope="col">{cell(title)}</th>' for title in headers)
    return f'<div class="scroll"><table><thead><tr>{heading}</tr></thead><tbody>{contents}</tbody></table></div>'


def evidence_text(alert):
    detail = alert["detail"]
    title = detail.get("title") or detail.get("name")
    lines = [title] if title else []
    lines.extend(f"{label} {value}" for label, value in evidence_lines(alert))
    if alert["rule"] == CONTENT_MATCH:
        lines.append(f'请求 {detail["flow_id"]}')
        if detail.get("proxy_instance"):
            lines.append(f'代理实例 {detail["proxy_instance"]}')
        for source in detail["sources"]:
            lines.append(describe_source(source) + f'，{source["matched_tokens"]} 个 token，{source["matched_chars"]} 字符')
        for credential in detail["credentials"]:
            label = CREDENTIAL_LABELS[credential["rule"]]
            lines.append(f'{label} {credential["masked"]}（{credential["length"]} 字符） · {credential["conclusion"]}')
            lines.extend(describe_source(source) for source in credential["sources"])
    return "\n".join(lines)


def destination(row):
    label = row["destination"] or "目标未知"
    if row["proxy_target_unknown"]:
        return PROXY_UNKNOWN
    if row["proxy_target"]:
        return f"{label}（mihomo 补回）"
    return label


def timeline_row(event):
    kind = event["kind"]
    if kind == "send":
        description = f"{event['tool'] or '工具未知'} / {event['instance_id'] or '实例未知'} → {destination(event)}\n"
        description += f"发送 {event['sent_bytes']} B，接收 {event['recv_bytes']} B"
        if event["late"]:
            description += "（迟到增量）"
        return (f"{event['window_start']}\n{event['window_end']}", "发送活动", description)
    if kind == "gap":
        counts = "，".join(f"{label} {event[key]}" for key, label in COUNTER_LABELS.items()
                          if event.get(key) is not None)
        description = "\n".join(value for value in (event["reason"], event["etw_session"] or event["session_id"], counts) if value)
        return (f"{event['window_start']}\n{event['window_end']}", event["label"], description)
    return (event["utc"], f"{event['rule']} · {event['priority'] or '未知'}", evidence_text(event))


COUNTER_LABELS = dict(etw_events_lost="ETW 丢事件", etw_buffers_lost="ETW 缓冲丢失", queue_dropped="队列丢弃")


def health_row(session):
    counters = [f"{item['value']}（{item['label']}）" if item["value"] is not None else item["label"]
                for item in session["counters"].values()]
    state = session["state"] + ("\nETW 未启用" if not session["etw_enabled"] else "")
    if session["reason"]:
        state += "\n" + session["reason"]
    identity = "\n".join((session["etw_session"] or "会话名未知", session["session_id"], session["source"]))
    return (identity, session["session_start_utc"], session["startup_label"], session["heartbeat_utc"], state, *counters)


def action_form(token, actions, alert_id="", *, preview=""):
    if not token:
        return ""
    buttons = "".join(f'<button name="action" value="{action}">{label}</button>' for action, label in actions)
    return (f'<form method="post" action="/api/disposition">'
            f'<input type="hidden" name="csrf" value="{cell(token)}">'
            f'<input type="hidden" name="alert_id" value="{cell(alert_id)}">{cell(preview)} {buttons}</form>')


def html_page(data, limit, *, token=None):
    overview_data = data["overview"]
    tools = overview_data["tools"]
    totals = table(("工具", "发送字节", "接收字节"), ((t["tool"], t["sent_bytes"], t["recv_bytes"]) for t in tools))
    targets = table(("工具", "目标", "归因", "发送字节", "接收字节"),
                    ((t["tool"], destination(d), d["target_source"], d["sent_bytes"], d["recv_bytes"])
                     for t in tools for d in t["targets"]))
    health_table = table(("ETW 会话 / 启动 ID / 来源", "启动时间", "启动状态", "最近心跳", "采集状态", *COUNTER_LABELS.values()),
                         map(health_row, data["health"]))
    events = table(("时间 / 时段", "类型", "详情"), map(timeline_row, data["timeline"]))
    dispositions = table(BLOCK_HEADERS, (tuple(row[key] for key in BLOCK_FIELDS) for row in data["block_logs"]))
    rollback = action_form(token, (("rollback_all", "一键撤销全部阻断规则"),))
    alert_cards = "".join(
        f'<details><summary>{cell(alert["rule"])} · {cell(alert["tool"])} · {cell(alert["activity_utc"])}</summary>'
        f'<p class="meta">{cell(evidence_text(alert))}</p>' +
        action_form(token, choices, alert["alert_id"], preview=preview) + "</details>"
        for alert, choices, preview in data.get("actionable", ())
    )
    config_alerts = table(("时间", "规则", "优先级", "详情"),
                          ((a["activity_utc"], a["rule"], a["priority"], evidence_text(a))
                           for a in data["configuration"]["alerts"]))
    config_events = table(("时间", "类型", "工具 / 实例", "操作", "对象", "改动前", "改动后", "归属"),
                          ((e["utc"], e["kind"], " / ".join(filter(None, (e["tool"], e["instance_id"]))),
                            e["operation"], e["object"], e["before"], e["after"], e["attribution"])
                           for e in data["configuration"]["netguard_events"]))
    mode = overview_data["mode"]
    mode_links = " · ".join(f'<a href="/?mode={m}&amp;limit={limit}">{label}</a>' if m != mode else f"<strong>{label}</strong>"
                            for m, label in (("etw", "ETW"), ("estats", "EStats 降级采集")))
    status = "" if data["ready"] else '<p class="empty">等待规则端创建 SQLite 数据库。</p>'
    return f"""<!doctype html>
<html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI 外传监测</title><style>
*{{box-sizing:border-box}} body{{margin:0;background:#f3f5f7;color:#172a38;font:15px/1.55 system-ui,"Microsoft YaHei",sans-serif}}
header{{background:#172a38;color:white;padding:1.6rem max(1rem,calc((100vw - 1200px)/2))}}
h1,h2,h3,p{{margin:0 0 .65rem}} h1{{font-size:1.8rem}} h2{{font-size:1.35rem}} h3{{font-size:1rem}}
nav{{display:flex;gap:1.2rem;flex-wrap:wrap}} a{{color:#00645e}} header a{{color:#a9e8df}}
main{{margin:auto;max-width:1232px;padding:1rem}} section{{background:white;border:1px solid #dce3e8;border-radius:8px;padding:1rem;margin-bottom:1rem}}
.scroll{{overflow:auto;margin-bottom:.85rem}} table{{width:100%;border-collapse:collapse;text-align:left;font-variant-numeric:tabular-nums}}
th,td{{padding:.45rem .65rem;border-bottom:1px solid #e1e7eb;vertical-align:top;white-space:pre-line;overflow-wrap:anywhere}}
th{{background:#eaf2f2}} .empty{{color:#475869}} .meta{{color:#475869;white-space:pre-line}}
tr:hover td{{background:#f5f8f9}} form,details{{margin:.5rem 0}} button{{margin:.25rem;font:inherit}}
</style><header><h1>AI 外传监测</h1><nav aria-label="视图"><a href="#overview">工具收发</a>
<a href="#timeline">时间线</a><a href="#configuration">配置改动</a>
<a href="#dispositions">拦截与处置</a><a href="#health">采集健康</a></nav>{rollback}</header>
<main>{status}<p class="meta">时间使用 UTC。刷新页面读取最新已提交记录。</p>
<section id="overview"><h2>按工具汇总</h2><p>采集模式 {mode_links}</p>{totals}<h3>目标分布</h3>{targets}</section>
<section id="timeline"><h2>发送与采集时间线</h2>{events}{alert_cards}</section>
<section id="configuration"><h2>配置改动与提示</h2><p>观测到配置改动</p>{config_alerts}
<h3>配置事件</h3>{config_events}</section>
<section id="dispositions"><h2>拦截与处置日志</h2>{dispositions}</section>
<section id="health"><h2>采集健康</h2>{health_table}</section></main></html>"""


ROUTES = {"/", "/api/overview", "/api/alerts", "/api/configuration", "/api/health", "/api/timeline",
          "/api/block-logs"}


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(10)
        super().setup()

    def respond(self, code, value, *, html=False):
        body = (value if html else json.dumps(value, ensure_ascii=False)).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ("text/html" if html else "application/json") + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; "
                         "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        self.end_headers()
        self.wfile.write(body)

    def host_valid(self):
        expected_host = f"{HOST}:{self.server.server_port}"
        hosts = ([expected_host], [HOST]) if self.server.server_port == 80 else ([expected_host],)
        return self.headers.get_all("Host") in hosts

    def do_GET(self):
        if not self.host_valid():
            self.respond(403, {"error": "请使用 127.0.0.1 访问"})
            return
        try:
            path = urlsplit(self.path)
            query = parse_qs(path.query, max_num_fields=10)
            mode = query.get("mode", ["etw"])[0]
            limit = int(query.get("limit", ["50"])[0])
            if mode not in ("etw", "estats") or not 1 <= limit <= 500:
                raise ValueError
        except ValueError:
            self.respond(400, {"error": "mode 须为 etw 或 estats，limit 须在 1 至 500 之间"})
            return
        if path.path not in ROUTES:
            self.respond(404, {"error": "页面不存在"})
            return
        try:
            data = view(self.server.reader, path.path, mode, limit, datetime.now(timezone.utc))
            if path.path == "/" and self.server.blocker:
                actionable = []
                for entry in data["timeline"]:
                    if entry["kind"] != "alert":
                        continue
                    try:
                        program, remote, _, target = disposition_target(self.server.reader, entry["alert_id"])
                    except ValueError:
                        continue
                    choices = [("allow_target", "放行并加入名单")]
                    preview = f'{target["tool"]} · {target["target"]}'
                    if program and remote:
                        preview += f" · {program} · {self.server.ttl} 秒"
                        choices.insert(0, ("block_target", "拦这个目标"))
                    actionable.append((entry, choices, preview))
                data["actionable"] = actionable
            result = html_page(data, limit, token=self.server.csrf if self.server.blocker else None) if path.path == "/" else data
        except (sqlite3.Error, ValueError):
            LOG.exception("读取监测数据失败")
            self.respond(503, {"error": "暂时无法读取监测数据库"})
            return
        self.respond(200, result, html=path.path == "/")

    def do_POST(self):
        try:
            lengths = self.headers.get_all("Content-Length") or []
            if (self.headers.get("Transfer-Encoding") or len(lengths) != 1 or
                    not lengths[0].isascii() or not lengths[0].isdecimal() or
                    not 0 < int(lengths[0]) <= 4096 or
                    self.headers.get_content_type() != "application/x-www-form-urlencoded"):
                raise ValueError
            size = int(lengths[0])
            body = self.rfile.read(size)
            if len(body) != size:
                raise ValueError
        except (ValueError, OSError):
            self.respond(400, {"error": "处置表单格式无效"})
            return
        if (not self.host_valid() or self.headers.get_all("Origin") != [self.server.url.rstrip("/")]
                or self.headers.get("Sec-Fetch-Site", "same-origin") != "same-origin"):
            self.respond(403, {"error": "处置请求须来自本机网页同源页面"})
            return
        if self.path != "/api/disposition":
            self.respond(404, {"error": "页面不存在"})
            return
        try:
            form = parse_qs(body.decode("ascii"), max_num_fields=3, strict_parsing=True,
                            errors="strict", keep_blank_values=True)
            if set(form) != {"csrf", "action", "alert_id"} or any(len(values) != 1 for values in form.values()):
                raise ValueError
            token, action, alert_id = (form[key][0] for key in ("csrf", "action", "alert_id"))
        except ValueError:
            self.respond(400, {"error": "处置表单格式无效"})
            return
        if not token.isascii() or not secrets.compare_digest(token, self.server.csrf):
            self.respond(403, {"error": "处置令牌无效，请刷新网页"})
            return
        if action not in ("block_target", "allow_target", "rollback_all") or (
                alert_id != "" if action == "rollback_all" else not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", alert_id)):
            self.respond(400, {"error": "无效的处置动作或告警 ID"})
            return
        blocker = self.server.blocker
        if blocker is None:
            self.respond(409, {"error": "本网页未启用防火墙处置"})
            return
        try:
            if action == "rollback_all":
                affected = blocker.rollback_all()
            else:
                program, remote, domains, entry = disposition_target(self.server.reader, alert_id)
                if action == "block_target":
                    if not (program and remote):
                        raise ValueError("防火墙处置需要告警关联的程序路径和直连 IP")
                    affected = len(blocker.install([(program, remote, domains)], self.server.ttl, source_id=alert_id))
                else:
                    affected = blocker.allow(program, remote, entry, source_id=alert_id)
        except ValueError as exc:
            self.respond(409, {"error": str(exc)})
            return
        except (OSError, sqlite3.Error) as exc:
            LOG.exception("处置失败")
            self.respond(503, {"error": str(exc)})
            return
        if "text/html" in self.headers.get("Accept", ""):
            self.send_response(303)
            self.send_header("Location", "/#dispositions")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
        else:
            self.respond(200, {"action": action, "affected_rules": affected})

    def log_message(self, format, *args):
        LOG.debug(format, *args)


class WebServer(ThreadingHTTPServer):
    allow_reuse_address = False

    def __init__(self, db, host=HOST, port=PORT, *, blocker=None, ttl=DEFAULT_TTL):
        if host != HOST:
            raise ValueError("网页只允许绑定 127.0.0.1")
        self.reader = StorageReader(db)
        self.blocker, self.ttl = blocker, ttl
        self.csrf = secrets.token_urlsafe(32)
        super().__init__((host, port), Handler)

    @property
    def url(self):
        port = f":{self.server_port}" if self.server_port != 80 else ""
        return f"http://{HOST}{port}/"


@contextmanager
def background_web(db, port, **options):
    with WebServer(db, port=port, **options) as server:
        thread = Thread(target=server.serve_forever, name="monitor-web", daemon=True)
        thread.start()
        try:
            yield server.url
        finally:
            server.shutdown()
            thread.join()


def main(argv=None):
    parser = argparse.ArgumentParser(description="在 127.0.0.1 上查看采集记录")
    add_db_argument(parser)
    parser.add_argument("--host", default=HOST, choices=(HOST,))
    parser.add_argument("--port", type=port_number, default=PORT)
    backends = parser.add_mutually_exclusive_group()
    backends.add_argument("--enable-firewall", action="store_true")
    backends.add_argument("--wfp-blocker", type=Path, metavar="EXE")
    parser.add_argument("--protect-program", action="append", default=[])
    parser.add_argument("--protect-pid", action="append", type=int, default=[])
    parser.add_argument("--protect-host", action="append", default=[])
    parser.add_argument("--protect-ip", action="append", default=[])
    parser.add_argument("--block-ttl", type=int, default=DEFAULT_TTL)
    args = parser.parse_args(argv)
    if not 1 <= args.block_ttl <= MAX_TTL:
        parser.error(f"--block-ttl 须在 1 至 {MAX_TTL} 秒之间")
    if (args.enable_firewall or args.wfp_blocker) and not (args.protect_program or args.protect_pid):
        parser.error("启用防火墙处置时须指定受保护主会话的 --protect-program 或 --protect-pid")
    try:
        with ExitStack() as stack:
            blocker = None
            if args.enable_firewall or args.wfp_blocker:
                if os.name != "nt":
                    raise ValueError("Windows 防火墙处置仅支持 Windows")
                stack.enter_context(controller_lock())
                hosts = ["api.anthropic.com", "platform.claude.com", *args.protect_host]
                protection = Protection(programs=args.protect_program, pids=args.protect_pid, hosts=hosts,
                                        addresses=args.protect_ip)
                if args.wfp_blocker and not args.wfp_blocker.is_file():
                    raise ValueError(f"WfpBlocker 程序不存在：{args.wfp_blocker}")
                backend = WfpBackend(args.wfp_blocker) if args.wfp_blocker else PowerShellBackend()
                journal = BlockJournal(args.db)
                blocker = stack.enter_context(Blocker(backend, protection, log=journal.record))
                if backend.names():
                    blocker.rollback_all("启动时清理遗留规则")
            server = stack.enter_context(WebServer(args.db, args.host, args.port, blocker=blocker, ttl=args.block_ttl))
            print(server.url, flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError, sqlite3.Error) as exc:
        parser.exit(1, f"网页启动失败：{exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
