"""Generate matching Markdown and HTML reports from a read-only SQLite snapshot."""

import argparse
import json
import sqlite3
import sys
from collections import Counter, defaultdict
from html import escape
from pathlib import Path

from content_fingerprint import CONTENT_MATCH
from detector import HEALTH_COUNTS
from storage import (BLOCK_FIELDS, BLOCK_HEADERS, DatabaseACL, StorageReader, block_logs, sni_comparison,
                     table_exists, utc_day, write_private_text)
from targets import PROXY_UNKNOWN
from ui_alerts import CONFIG_RULES, SEND_RULES, decode_alert, evidence_lines
from web import DEFAULT_DB, LIFECYCLE, WINDOWS, evidence_text


SEND = (*SEND_RULES, "R9", CONTENT_MATCH, "R6+R7")
HEALTH_FIELDS = (*HEALTH_COUNTS, "collector_gap")
HEALTH_LABELS = ("ETW 丢事件", "ETW 丢缓冲区", "队列丢事件", "采集缺口记录")
HEALTH_STATES = dict(LIFECYCLE, heartbeat="心跳", update="补记")


def byte_totals(rows):
    return tuple(sum(row[index] for row in rows) for index in range(3))


def aggregate_bytes(groups, key, row):
    counts = groups[key]
    counts[0] += 1
    counts[1] += row["sent_bytes"]
    counts[2] += row["recv_bytes"]


def percent(ratio):
    return "样本为空" if ratio is None else f"{ratio:.2%}"


def read_report(reader, day, *, mode="etw"):
    bounds = utc_day(day)
    args = (mode, *bounds)
    tables, audit = [], []

    def check(label, calculated, queried):
        audit.append((label, calculated, queried, "一致" if calculated == queried else "错误：不一致"))

    with reader.snapshot() as db:
        where = f"{WINDOWS} AND window_start>=? AND window_start<? AND (sent_bytes>0 OR recv_bytes>0)"
        network = [dict(row) for row in db.execute(f"""
            SELECT tool, target, target_source, candidate_domains_json, remote_ip, remote_port,
                   proxy_target, proxy_target_unknown, sent_bytes, recv_bytes
            FROM net_windows WHERE {where}
            """, args)]
        tools, targets, sources = (defaultdict(lambda: [0, 0, 0]) for _ in range(3))
        for row in network:
            domains = tuple(json.loads(row["candidate_domains_json"]))
            source = row["target_source"] or ("DNS" if domains else "域名未知")
            target = PROXY_UNKNOWN if row["proxy_target_unknown"] else row["proxy_target"] or row["target"] or row["remote_ip"]
            aggregate_bytes(tools, row["tool"], row)
            aggregate_bytes(targets, (row["tool"] or "工具未知", target or "目标未知", source, domains), row)
            aggregate_bytes(sources, source, row)

        measure = ("窗口记录数", "发送 B", "接收 B")
        tool_rows = [(tool or "工具未知", *values) for tool, values in sorted(tools.items(), key=lambda x: x[0] or "")]
        raw_by_tool = {row[0]: tuple(row)[1:] for row in db.execute(f"""
            SELECT tool, COUNT(*), SUM(sent_bytes), SUM(recv_bytes) FROM net_windows WHERE {where} GROUP BY tool
            """, args)}
        for tool in sorted(tools.keys() | raw_by_tool.keys(), key=lambda item: item or ""):
            check(f"工具 {tool or '工具未知'}（记录 / 发送 / 接收）",
                  tuple(tools.get(tool, (0, 0, 0))), raw_by_tool.get(tool, (0, 0, 0)))
        raw_total = tuple(db.execute(f"""
            SELECT COUNT(*), COALESCE(SUM(sent_bytes),0), COALESCE(SUM(recv_bytes),0)
            FROM net_windows WHERE {where}
            """, args).fetchone())
        totals = byte_totals(tools.values())
        for i, name in enumerate(measure):
            check(name, totals[i], raw_total[i])
        check("目标分布（记录 / 发送 / 接收）", byte_totals(targets.values()), raw_total)
        check("归名来源（记录 / 发送 / 接收）", byte_totals(sources.values()), raw_total)
        raw_by_source = {row[0]: tuple(row)[1:] for row in db.execute(f"""
            SELECT COALESCE(NULLIF(target_source, ''), CASE WHEN json_array_length(candidate_domains_json)>0
                                                           THEN 'DNS' ELSE '域名未知' END) AS naming,
                   COUNT(*), SUM(sent_bytes), SUM(recv_bytes) FROM net_windows WHERE {where} GROUP BY naming
            """, args)}
        for source in sorted(sources.keys() | raw_by_source.keys()):
            check(f"来源 {source}（记录 / 发送 / 接收）",
                  tuple(sources.get(source, (0, 0, 0))), raw_by_source.get(source, (0, 0, 0)))

        tables.append(("按工具流量", ("工具", *measure), [*tool_rows, ("合计", *totals)]))
        tables.append(("目标分布", ("工具", "目标", "来源", "候选域名", *measure),
                       [(*key[:3], ", ".join(key[3]), *value) for key, value in sorted(targets.items())]))
        tables.append(("归名来源", ("来源", *measure), [(source, *values) for source, values in sorted(sources.items())]))
        comparison = sni_comparison(network)
        tables.append(("域名未知目标比例", ("SNI", "目标数", "域名未知数", "域名未知比例"), [
            (label, comparison["targets"], comparison[f"unknown_{key}"], percent(comparison[f"ratio_{key}"]))
            for key, label in (("before", "启用前"), ("after", "启用后"))
        ]))

        counts = Counter()
        send_alerts, config_alerts = [], []
        alert_filter = "activity_utc>=? AND activity_utc<?"
        for row in db.execute(f"SELECT * FROM alerts WHERE {alert_filter} ORDER BY activity_utc, alert_id", bounds):
            rule = row["rule"]
            if rule not in SEND and rule not in CONFIG_RULES:
                continue
            counts[rule] += 1
            alert = decode_alert(row)
            name = "R9（内容审计）" if rule == CONTENT_MATCH else rule
            prefix = (row["activity_utc"], name, row["tool"], row["priority"], row["alert_id"])
            if rule in SEND:
                # The merged alert stores R7 evidence independently of the configuration fact.
                send = alert
                if rule == "R6+R7" and alert["detail"].get("details", {}).get("R7"):
                    send = dict(alert, detail=alert["detail"]["details"]["R7"])
                send_alerts.append((*prefix, evidence_text(send)))
            if rule in CONFIG_RULES:
                config = alert
                if rule == "R6+R7" and alert["detail"].get("details", {}).get("R6"):
                    config = dict(alert, detail=alert["detail"]["details"]["R6"])
                title = config["detail"].get("title")
                lines = [title] if title else []
                lines.extend(f"{label} {value}" for label, value in evidence_lines(config)
                             if label not in ("时间窗", "事件字节", "累计字节"))
                config_alerts.append((*prefix, "\n".join(lines)))
        sql_alerts = dict(db.execute(f"SELECT rule, COUNT(*) FROM alerts WHERE {alert_filter} GROUP BY rule", bounds))
        check("发送／内容告警", len(send_alerts), sum(sql_alerts.get(rule, 0) for rule in SEND))
        check("配置改动告警", len(config_alerts), sum(sql_alerts.get(rule, 0) for rule in CONFIG_RULES))
        for rule in sorted(set(SEND) | set(CONFIG_RULES)):
            check(f"告警 {rule}", counts[rule], sql_alerts.get(rule, 0))
        alert_headers = ("最近活动 UTC", "规则", "工具", "优先级", "告警 ID", "证据")
        tables.append(("发送与内容告警", alert_headers, send_alerts))
        tables.append(("配置改动告警", alert_headers, config_alerts))

        events = [tuple(row) for row in db.execute("""
            SELECT utc, kind, tool, instance_id, operation, object, attribution FROM netguard_events
            WHERE utc>=? AND utc<? ORDER BY utc, record_id
            """, bounds)]
        raw_events = db.execute("SELECT COUNT(*) FROM netguard_events WHERE utc>=? AND utc<?", bounds).fetchone()[0]
        check("底层配置事件数", len(events), raw_events)
        tables.append(("底层配置事件", ("UTC", "类型", "工具", "进程实例", "操作", "对象", "归属"), events))

        dispositions = block_logs(db, start=bounds[0], end=bounds[1])
        tables.append(("拦截与处置日志", BLOCK_HEADERS,
                       [tuple(row[field] for field in BLOCK_FIELDS) for row in dispositions]))
        actual_actions = Counter(row["action"] for row in dispositions)
        sql_actions = dict(db.execute(
            "SELECT action, COUNT(*) FROM block_logs WHERE utc>=? AND utc<? GROUP BY action", bounds
        )) if table_exists(db, "block_logs") else {}
        check("拦截与处置记录数", len(dispositions), sum(sql_actions.values()))
        for action in sorted(actual_actions.keys() | sql_actions.keys()):
            check(f"处置 {action}", actual_actions[action], sql_actions.get(action, 0))

        health_groups = defaultdict(list)
        for row in db.execute("SELECT * FROM health_records WHERE utc>=? AND utc<? ORDER BY utc, id", bounds):
            health_groups[row["source"], row["session_id"], row["etw_session"] or ""].append(row)
        health_rows = []
        health_totals = Counter()
        for (source, session, etw), records in sorted(health_groups.items()):
            states = Counter(HEALTH_STATES.get(r["status"], r["status"]) for r in records)
            reasons = list(dict.fromkeys(r["reason"] for r in records if r["reason"]))
            measures = []
            for field in HEALTH_FIELDS:
                values = [r[field] for r in records if r[field] is not None]
                total = sum(values)
                health_totals[field] += total
                measured = any(r["record_id"] is not None or r["status"] in ("heartbeat", "update") for r in records)
                if field.startswith("etw_") and any(r["mode"] == "estats" or r["status"] == "disabled" for r in records):
                    label = "未启用"
                elif values:
                    label = total
                    if field in HEALTH_COUNTS and any(r["record_id"] is not None and r[field] is None for r in records):
                        label = f"{total}（部分查询失败）"
                else:
                    label = "查询失败" if measured and field in HEALTH_COUNTS else "暂无观测"
                measures.append(label)
            health_rows.append((source, session, etw, records[-1]["utc"], len(records),
                                "；".join(f"{name} ×{count}" for name, count in states.items()),
                                "；".join(reasons), *measures))
        totals_sql = ", ".join(f"COALESCE(SUM({field}),0)" for field in HEALTH_FIELDS)
        raw_health = db.execute(f"SELECT COUNT(*), {totals_sql} FROM health_records WHERE utc>=? AND utc<?",
                                bounds).fetchone()
        check("健康记录数", sum(map(len, health_groups.values())), raw_health[0])
        for field, label, expected in zip(HEALTH_FIELDS, HEALTH_LABELS, tuple(raw_health)[1:]):
            check(label, health_totals[field], expected)
        tables.append(("采集健康", ("来源", "采集启动", "ETW 会话", "最后观测 UTC", "记录数", "状态", "原因",
                                 *HEALTH_LABELS), health_rows))

    tables.append(("底层对账", ("对账项", "日报汇总", "SQLite 查询", "结果"), audit))
    notes = (
        f"日期按 UTC，网络按窗口起点统计，采集模式 {mode}。",
        "网络统计覆盖有收发的受跟踪工具窗口。归名比例按工具与目标去重，有任一候选域名即视为已归名。",
        "告警按最近活动日期统计。R7 和 R6+R7 在两类告警中可交叉查阅。网络字节来自 net_windows。",
    )
    return dict(title=f"AI 工具外发监测日报 {day}", notes=notes, tables=tables,
                reconciled=all(row[-1] == "一致" for row in audit))


def safe_text(value):
    return " ↵ ".join(str(value if value is not None else "").splitlines())


def markdown_text(value):
    escaped = escape(safe_text(value), quote=True)
    return escaped.translate({ord(char): f"&#{ord(char)};" for char in "`*_[]()!|\\~$"})


def render_markdown(report):
    lines = [f'# {markdown_text(report["title"])}', ""]
    lines.extend(markdown_text(note) + "\n" for note in report["notes"])
    for title, headers, rows in report["tables"]:
        lines.extend((f"## {markdown_text(title)}", ""))
        if not rows:
            lines.extend(("暂无记录。", ""))
            continue
        for row in (headers, ("---",) * len(headers), *rows):
            lines.append("| " + " | ".join(markdown_text(value) for value in row) + " |")
        lines.append("")
    return "\n".join(lines)


def render_html(report):
    title = escape(report["title"], quote=True)
    parts = ['<!doctype html><html lang="zh-CN"><meta charset="utf-8">', f"<title>{title}</title>",
             '<meta name="viewport" content="width=device-width, initial-scale=1">',
             "<style>body{font:16px system-ui;margin:2rem;color:#202531}table{border-collapse:collapse}"
             "th,td{border:1px solid #cad2da;padding:.4rem;text-align:left}th{background:#edf2f7}"
             ".scroll{overflow:auto}</style>", f"<h1>{title}</h1>"]
    parts.extend(f"<p>{escape(note, quote=True)}</p>" for note in report["notes"])
    for name, headers, rows in report["tables"]:
        parts.append(f"<h2>{escape(name, quote=True)}</h2>")
        if not rows:
            parts.append("<p>暂无记录。</p>")
            continue
        parts.append('<div class="scroll"><table><thead><tr>')
        parts.extend(f'<th scope="col">{escape(header, quote=True)}</th>' for header in headers)
        parts.append("</tr></thead><tbody>")
        for row in rows:
            cells = "".join(f"<td>{escape(safe_text(value), quote=True)}</td>" for value in row)
            parts.append(f"<tr>{cells}</tr>")
        parts.append("</tbody></table></div>")
    parts.append("</html>")
    return "\n".join(parts) + "\n"


def generate(db, day, output, *, mode="etw", acl=None):
    report = read_report(StorageReader(db), day, mode=mode)
    output = Path(output)
    files = [output / f"daily-{day}.{suffix}" for suffix in ("md", "html")]
    if Path(db).resolve() in {path.resolve() for path in files}:
        raise ValueError("日报输出路径与数据库冲突")
    output.mkdir(parents=True, exist_ok=True)
    acl = DatabaseACL() if acl is None else acl
    for path, render in zip(files, (render_markdown, render_html)):
        write_private_text(path, render(report), acl=acl)
    return report, files


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    parser.add_argument("--date", required=True)
    parser.add_argument("--out", type=Path, default=DEFAULT_DB.parent / "reports")
    parser.add_argument("--mode", choices=("etw", "estats"), default="etw")
    options = parser.parse_args(argv)
    try:
        report, files = generate(options.db, options.date, options.out, mode=options.mode)
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"日报生成失败 {exc}", file=sys.stderr)
        return 1
    print("\n".join(str(path) for path in files))
    if not report["reconciled"]:
        print("底层对账不一致，请查看日报错误项", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
