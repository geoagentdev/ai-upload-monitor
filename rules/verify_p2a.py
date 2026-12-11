"""Check the artifacts of the four P2a scenarios without accessing the receiver."""

import argparse
from datetime import timedelta
from pathlib import Path

from detector import HEALTH_COUNTS
from monitor import JsonlTail, load_alert_summary, load_json
from sensitive import CONTENT_NOTE, UNKNOWN_FILE, path_key
from targets import endpoint_port, remote_ip, utc
from verify_p1b import TOOL, alert_latency_ms


SCENES = ("01-open-only", "02-read-only", "03-other-process", "04-same-process")
FILE_EVENTS = ("file_create", "file_read", "file_read_done")


def within(row, field, start, end):
    return start <= utc(row[field]) <= end


def check_scene(out, step, events, alerts, received, summaries, lines, errors):
    tag = step["id"]
    start, end = utc(step["start_utc"]), utc(step["end_utc"])
    rows = [row for row in events if within(row, "utc", start, end) and row.get("tool") == TOOL]
    reader_pid, sender_pid = step["reader_pid"], step["sender_pid"]

    def check(ok, message):
        if not ok:
            errors.append(f"{tag} {message}")

    def truth(process_id):
        row = load_json(out / "truth" / f"truth-{tag}-{process_id}.json")
        check(not row["skipped"], f"TestSender 报告跳过 {row['skipped']}")
        return row

    def instance(process_id):
        starts = [row for row in rows if row["pid"] == process_id and row["type"] == "process_start" and row["tracked"]]
        if len(starts) != 1:
            raise ValueError(f"PID {process_id} 缺少唯一的被跟踪进程启动事件")
        return starts[0]

    reader = instance(reader_pid)
    reader_truth = truth(reader_pid)
    file, = reader_truth["files"]
    fixture = path_key(str(out / ".env"))
    check(file["pid"] == reader_pid and path_key(file["path"]) == fixture
          and start <= utc(file["start_utc"]) <= utc(file["end_utc"]) <= end, "文件真值超出场景或与合成文件不符")
    reading = tag != SCENES[0]
    check((file["bytes_read"] > 0 if reading else file["bytes_read"] == 0), "读字节真值与场景不符")
    check(bool(sender_pid) == (tag in SCENES[2:]), "发送进程与场景定义不符")
    check((sender_pid == reader_pid) == (tag == SCENES[3]), "读取与发送的实例关系不符")
    if tag == SCENES[2]:
        check(not reader_truth["sends"], "分进程场景的读取者也发送了流量")

    file_rows = [row for row in rows if row["proc"] == reader["proc"] and row["type"] in FILE_EVENTS
                 and (path_key(row.get("path") or "") == fixture or
                      (not row.get("path") and within(row, "utc", utc(file["start_utc"]), utc(file["end_utc"]))))]
    matched = [row for row in file_rows if path_key(row.get("path") or "") == fixture]
    opens, reads, done = ([row for row in matched if row["type"] == kind] for kind in FILE_EVENTS)
    requests = {(row.get("irp"), utc(row["utc"])): row["bytes"] for row in reads}
    lines.extend([f"### {tag}", "", f"时段 {step['start_utc']} 至 {step['end_utc']}，读取进程 {reader['proc']}。",
                  "", "| 文件事件 | UTC | 文件路径 | 字节 |", "|---|---|---|---:|"])
    for row in file_rows:
        path = (row.get("path") or UNKNOWN_FILE).replace("|", r"\|")
        size = row.get("bytes", "")
        lines.append(f"| {row['type']} | {row['utc']} | {path} | {size} |")
    lines.extend(["", f"观测到打开 {len(opens)}、读请求 {len(reads)}、读成功 {len(done)}。"
                  f"读取真值 {file['bytes_read']} 字节。", ""])
    check(bool(opens), "未观测到合成文件的打开事件")
    if reading:
        check(bool(reads) and bool(done)
              and all(0 < row["bytes"] <= requests.get((row.get("irp"), utc(row["read_request_utc"])), 0) for row in done)
              and sum(row["bytes"] for row in done) == file["bytes_read"], "缺少读请求或读成功，或完成字节与真值不符")
    else:
        check(not reads and not done, "只打开场景出现了合成文件的读请求或读成功")

    sends = [row for row in rows if row["type"] == "net" and row["direction"] == "send" and row["bytes"] > 0]
    scenario_alerts = [row for row in alerts if within(row, "condition_utc", start, end)]
    lines.append(f"R5 告警 {len(scenario_alerts)} 条。")
    check(len(scenario_alerts) == int(tag == SCENES[3]), "R5 告警数量不符")
    if not sender_pid:
        check(not reader_truth["sends"], "无发送场景出现了发送真值")
        check(not any((ip := remote_ip(row["remote"])) is None or not ip.is_loopback for row in sends
                      if row["proc"] == reader["proc"]), "无发送场景出现了非回环发送")
        lines.append("")
        return

    sender = reader if sender_pid == reader_pid else instance(sender_pid)
    sender_truth = reader_truth if sender is reader else truth(sender_pid)
    send, = sender_truth["sends"]
    if tag == SCENES[2]:
        check(reader["proc"] != sender["proc"] and reader.get("parent_pid") == sender.get("parent_pid")
              and bool(reader.get("parent_pid")), "两个发送程序应为同一 PowerShell 的兄弟进程")
    target = f"{send['remote_addr']}:{send['remote_port']}"
    ip = remote_ip(target)
    check(ip is not None and not ip.is_loopback and send["tag"] == tag and send["pid"] == sender_pid
          and send["proto"] == "tcp" and start <= utc(send["start_utc"]) <= utc(send["end_utc"]) <= end
          and utc(file["end_utc"]) <= utc(send["start_utc"]), "发送真值的目标、归属或顺序不符")
    wire_rows = [row for row in sends if row["proc"] == sender["proc"] and row["remote"] == target
                 and row["proto"] == "tcp" and endpoint_port(row["local"]) == send["local_port"]
                 and within(row, "utc", utc(send["start_utc"]), utc(send["end_utc"]))]
    sent_bytes = send["bytes_sent"]
    received_bytes = received.get(send["key"], {}).get("bytes_received")
    wire_bytes = sum(row["bytes"] for row in wire_rows)
    check(sent_bytes == 4096 + len(f"P1B1 {send['key']}\n".encode("ascii"))
          and sent_bytes == received_bytes == wire_bytes, "发送方、接收端或 ETW 字节不符")
    lines.append(f"发送进程 {sender['proc']} → {target}。发送方 / 接收端 / ETW 字节为 "
                 f"{sent_bytes} / {received_bytes} / {wire_bytes}。")
    if tag == SCENES[3] and len(scenario_alerts) == 1 and reads and wire_rows:
        alert, = scenario_alerts
        first_read = min(utc(row["utc"]) for row in reads)
        first_send = min(utc(row["utc"]) for row in wire_rows)
        latency = alert_latency_ms(alert)
        check(alert["proc"] == sender["proc"] and alert["reader_proc"] == reader["proc"]
              and alert["target"] == target and path_key(alert["file_path"]) == fixture
              and utc(alert["first_read_utc"]) == first_read and utc(alert["condition_utc"]) == first_send
              and alert["priority"] == "高" and alert["evidence"] == "与文件读取时间相关"
              and alert["target_category"] == "approved_relay" and CONTENT_NOTE in alert["note"]
              and 0 < alert["bytes"] <= wire_bytes and 0 <= latency <= 10000
              and abs(alert["latency_ms"] - latency) <= 0.001
              and summaries[alert["alert_id"]]["bytes_by_target"].get(target) == wire_bytes, "R5 详情、汇总或写入时延不合格")
        lines.append(f"告警详情「{alert['note']}」，时延 {latency:.3f} ms。")
    lines.append("")


def verify(out):
    lines, errors = [], []
    failure = out / "run-error.txt"
    if failure.exists():
        errors.append(failure.read_text(encoding="utf-8-sig").strip())
    try:
        col, alert_dir, truth = (out / name for name in ("collector", "alerts", "truth"))
        events = list(JsonlTail(col / "events.jsonl").read(require_complete=True))
        health = list(JsonlTail(col / "health.jsonl").read(require_complete=True))
        alerts = [row for row in JsonlTail(alert_dir / "alerts.jsonl").read(require_complete=True) if row["rule"] == "R5"]
        scenes = load_json(out / "scenarios.json")
        received = load_json(truth / "summary.json")["counts"] if (truth / "summary.json").is_file() else {}
        summaries = {row["alert_id"]: row for row in load_alert_summary(alert_dir / "alerts-summary.json")["alerts"]}
        gap = timedelta(seconds=load_json(out / "rules.json").get("r5_seconds", 60))
        if tuple(step["id"] for step in scenes) != SCENES:
            errors.append("四个场景缺失或顺序不符")
        if any(utc(b["start_utc"]) - utc(a["end_utc"]) <= gap for a, b in zip(scenes, scenes[1:])):
            errors.append("场景之间的间隔未超过关联期")
        losses = [sum(row.get(field) or 0 for row in health) for field in HEALTH_COUNTS]
        lines.extend([f"ETW 事件丢失 / 缓冲丢失 / 队列丢弃为 {' / '.join(map(str, losses))}。", ""])
        if not health or any(losses) or any(row["collector_gap"] for row in health) or not (col / "done").is_file():
            errors.append("采集缺口、丢失或收尾未完成，文件证据可能不完整")
        if (truth / "summary-unstable").exists() or not received:
            errors.append("接收端汇总缺失或未稳定")
        if len(alerts) != 1:
            errors.append(f"全程预期只有一条 R5，实际 {len(alerts)} 条")
        for step in scenes:
            try:
                check_scene(out, step, events, alerts, received, summaries, lines, errors)
            except (ValueError, OSError, KeyError, TypeError) as exc:
                errors.append(f"{step['id']} 验证失败 {exc}")
    except (ValueError, OSError, KeyError, TypeError) as exc:
        errors.append(f"读取验收材料失败 {exc}")
    verdict = "未通过" if errors else "通过"
    report = ["# P2a 文件关联验收", "", f"**总判定{verdict}**", "", *lines]
    report.extend(f"- {error}" for error in errors)
    (out / "p2a-report.md").write_text("\n".join(report) + "\n", encoding="utf-8")
    return 1 if errors else 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    raise SystemExit(verify(parser.parse_args().out.resolve()))
