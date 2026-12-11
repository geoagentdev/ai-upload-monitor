"""Generate the P1b detection report from the acceptance run's local artifacts."""

import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path

from monitor import JsonlTail, load_alert_summary, load_json
from targets import utc


KIB = 1024
MIB = 1024 * KIB
STEPS = {
    "allowed": (("small", 64 * KIB, None), ("below", MIB, None), ("above", 7 * MIB // 2, "R3")),
    "unclassified": (("small", 64 * KIB, "R1"), ("above", 2 * MIB, "R2")),
}
PRIORITIES = {"R1": "警告", "R2": "高", "R3": "警告"}
TOOL = "cmd:--role tracked"


def window_end(start):
    seconds = int(start.timestamp())
    return datetime.fromtimestamp(seconds - seconds % 10 + 10, timezone.utc)


def check_send(send, rows, payload, tracked, target, end):
    if send["bytes_sent"] != payload + len(f'P1B1 {send["key"]}\n'.encode("ascii")):
        raise ValueError(f"{send['key']} 的载荷字节不符")
    if utc(send["end_utc"]) > end:
        raise ValueError(f"{send['key']} 的发送区间跨窗")
    started = utc(send["process_start_utc"])
    observed = [row for row in rows if row["pid"] == send["pid"] and row["remote"] == target
                and row["proto"] == "tcp" and row["sent_bytes"] > 0 and row["proc_create_utc"]
                and abs(utc(row["proc_create_utc"]) - started) <= timedelta(seconds=2)]
    procs = {row["proc"] for row in observed}
    if (len(procs) != 1 or any(utc(row["window_end"]) != end or row["tracked"] != tracked for row in observed)
            or sum(row["sent_bytes"] for row in observed) != send["bytes_sent"]):
        raise ValueError(f"{send['key']} 的 ETW 窗口、归属或发送字节不符")
    return procs.pop()


def alert_latency_ms(alert):
    elapsed = utc(alert["written_utc"]) - utc(alert["condition_utc"])
    return round(elapsed.total_seconds() * 1000, 3)


def check_alert(alert, summary, rule, phase, tracked, proc, target, end, r3_threshold):
    category = "approved_relay" if phase == "allowed" else "observed_unclassified"
    latency = alert_latency_ms(alert)
    return (alert["rule"] == rule and alert["priority"] == PRIORITIES[rule]
            and alert["evidence"] == "观测到发送" and alert["tool"] == TOOL
            and alert["pid"] == tracked["pid"] and alert["proc"] == proc
            and alert["remote"] == target and alert["target_category"] == category
            and utc(alert["condition_utc"]) == end and utc(alert["window_end"]) == end
            and 0 < alert["bytes"] <= tracked["bytes_sent"]
            and summary["window_bytes_total"] == tracked["bytes_sent"]
            and (rule != "R3" or (alert["target_match"] == "候选命中"
                                 and alert["cumulative_bytes"] > r3_threshold))
            and 0 <= latency <= 10000 and alert["latency_ms"] == latency)


def check_phase(directory, phase, report, failures):
    compared, = load_json(directory / "p1b-report.json")
    target = compared["remote_target"]
    report.append(f"目标 `{target}`。协议、地址族与方向为 TCP / IPv4 / 发送。")
    health = (f"采集健康 {compared['health_windows']} 窗，缺口 {compared['gap_windows']} 窗，"
              f"ETW 丢事件 {compared['etw_events_lost']}，"
              f"ETW 缓冲丢失 {compared['etw_buffers_lost'] if compared['etw_buffers_lost'] is not None else '未知'}，"
              f"队列丢弃 {compared['queue_dropped']}。")
    report.extend(["", health, ""])
    if not compared["passed"] or compared["gap_windows"] or not compared["health_windows"]:
        failures.extend(compared["failures"] or ["采集健康检查失败"])

    report.extend([
        "| 场景 / 角色 | 场景 ID | 发送方字节 | 接收方字节 | ETW 发送字节 |",
        "|---|---|---:|---:|---:|",
    ])
    for send in sorted(compared["sends"], key=lambda item: (item["tag"], item["role"])):
        report.append(f"| {send['tag']} / {send['role']} | `{send.get('key')}` | {send['sender_bytes']} | "
                      f"{send['receiver_bytes']} | {send['observed_bytes']} |")
    report.extend(["", "| 场景 | 预期告警 | 实际告警与时延 | 判定 |", "|---|---|---|---|"])

    truth = {(send["tag"], send["role"]): send for path in (directory / "truth").glob("truth-*.json")
             for send in load_json(path)["sends"]}
    rows = list(JsonlTail(directory / "collector" / "windows.jsonl").read(require_complete=True))
    alert_path = directory / "alerts" / "alerts.jsonl"
    if not alert_path.is_file():
        raise ValueError("缺少 alerts.jsonl")
    alerts = list(JsonlTail(alert_path).read(require_complete=True))
    summary = load_alert_summary(directory / "alerts" / "alerts-summary.json")["alerts"]
    by_id = {item["alert_id"]: item for item in summary}
    r3_threshold = load_json(directory / "rules.json")["r3_bytes"] if phase == "allowed" else None
    accounted = set()
    previous_end = None
    for tag, payload, rule in STEPS[phase]:
        expected = f"{rule}（{PRIORITIES[rule]}）" if rule else "无"
        actual = "未测到"
        try:
            tracked, noise = (truth[tag, role] for role in ("tracked", "noise"))
            start = utc(tracked["start_utc"])
            end = window_end(start)
            if previous_end is not None and end - previous_end < timedelta(seconds=20):
                raise ValueError("相邻发送之间缺少一个完整空窗")
            previous_end = end
            if max(start, utc(noise["start_utc"])) >= min(utc(tracked["end_utc"]), utc(noise["end_utc"])):
                raise ValueError("无关发送与被跟踪发送没有重叠")
            proc = check_send(tracked, rows, payload, True, target, end)
            check_send(noise, rows, 64 * KIB, False, target, end)
            matches = [(i, a) for i, a in enumerate(alerts) if utc(a["condition_utc"]) == end]
            accounted.update(i for i, _ in matches)
            actual = "、".join(f"{a['rule']}（{a['priority']}，{alert_latency_ms(a)} ms，PID {a['pid']}）"
                              for _, a in matches) or "无"
            ok = len(matches) == int(rule is not None)
            if ok and rule:
                alert = matches[0][1]
                ok = check_alert(alert, by_id[alert["alert_id"]], rule, phase,
                                 tracked, proc, target, end, r3_threshold)
            if not ok:
                failures.append(f"{tag} 的告警规则、次数、归属或时延不符")
        except (ValueError, KeyError, TypeError) as exc:
            failures.append(f"{tag} 核对失败 {exc}")
            ok = False
        report.append(f"| {tag} | {expected} | {actual} | {'通过' if ok else '未通过'} |")
    for i, alert in enumerate(alerts):
        if i not in accounted:
            failures.append(f"场景之外的告警 {alert['rule']} / PID {alert['pid']} / {alert['condition_utc']}")

    counts = {item["rule"]: (item["count"], item["target"], item["tool"]) for item in summary}
    expected_counts = {"R3": (1, "*", TOOL)} if phase == "allowed" else {"R1": (2, target, TOOL), "R2": (1, target, TOOL)}
    if len(summary) != len(expected_counts) or counts != expected_counts:
        failures.append(f"重复告警汇总不符 {counts}")
    return sum(send["sender_bytes"] for send in compared["sends"]), target


def verify(out):
    report = ["# P1b 检测验收", "", ""]
    problems = []
    total = 0
    targets = []
    error_path = out / "run-error.txt"
    if error_path.is_file():
        problems.append(error_path.read_text(encoding="utf-8-sig").strip())
    for phase in STEPS:
        report.extend(["", f"## {'场景① 允许名单' if phase == 'allowed' else '场景② 未分类名单'}", ""])
        failures = []
        path = out / f"{phase}-error.txt"
        if path.is_file():
            failures.append(path.read_text(encoding="utf-8-sig").strip())
        try:
            amount, target = check_phase(out / phase, phase, report, failures)
            total += amount
            targets.append(target)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            failures.append(f"验收材料不完整 {exc}")
        if failures:
            report.extend(["", *(f"- {failure}" for failure in failures)])
        problems.extend(f"{phase} {failure}" for failure in failures)
    if len(targets) == 2 and targets[0] != targets[1]:
        problems.append("名单前后目标不一致")
        report.extend(["", "名单前后目标不一致。"])
    within_budget = 0 < total <= 15_000_000
    report.extend(["", f"发送方已对账合计 {total} 字节，预算上限 15,000,000 字节。"])
    if error_path.is_file():
        report.extend(["", "启动错误 " + error_path.read_text(encoding="utf-8-sig").strip()])
    passed = within_budget and not problems
    report[2] = f"**总判定{'通过' if passed else '未通过'}**"
    (out / "p1b-detect-report.md").write_text("\n".join(report) + "\n", encoding="utf-8")
    return 0 if passed else 4


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    raise SystemExit(verify(parser.parse_args().out))
