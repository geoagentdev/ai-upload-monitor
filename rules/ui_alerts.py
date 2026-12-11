"""Read and present the evidence already attached to a stored alert."""

import json

from netguard import SYSTEM_CREATED


SEND_RULES = ("R1", "R2", "R3", "R4", "R5", "R7")
CONFIG_RULES = ("R6", "R7", "R8", "R6+R7")
POPUP_PRIORITIES = ("警告", "高")


def decode_alert(row):
    alert = dict(row)
    for key in ("detail", "summary"):
        alert[key] = json.loads(alert.pop(key + "_json"))
    return alert


def alert_facts(alert):
    detail = alert["detail"]
    return detail.get("details") or {alert["rule"]: detail}


def system_created(alert):
    return any((fact.get("configuration") or {}).get("attribution") == SYSTEM_CREATED
               for fact in alert_facts(alert).values())


def evidence_lines(alert):
    detail = alert["detail"]
    summary = alert["summary"]
    facts = alert_facts(alert)
    instances = []
    files = []
    objects = []
    amounts = []
    strengths = []
    for fact in facts.values():
        chain = fact.get("process_chain") or fact.get("nearby_activity", {}).get("process_chain", [])
        proc = fact.get("proc") or (chain[-1].get("proc") if chain else None)
        if proc:
            instances.append(proc)
        if fact.get("file_path"):
            path = fact["file_path"]
            if fact.get("reader_proc") and fact["reader_proc"] != proc:
                path += f"（读取实例 {fact['reader_proc']}）"
            files.append(path)
        config = fact.get("configuration") or {}
        obj = (config.get("rule_name") or config.get("rule_id") or config.get("setting") or fact.get("path")
               or config.get("pattern") or config.get("application_path"))
        if config:
            objects.append(" ".join(value for value in (config.get("operation"), obj or fact.get("source")) if value))
        target = fact.get("target") or fact.get("remote")
        if target:
            objects.append(f"{target}（代理目标未知）" if fact.get("target_source") == "代理目标未知" else target)
        if fact.get("window_start") and fact.get("window_end") and fact.get("bytes") is not None:
            start, end = fact["window_start"], fact["window_end"]
            amounts.append(("时间窗", f"{start} 至 {end} · {fact['bytes']} B"))
        elif fact.get("bytes") and not config:
            amounts.append(("事件字节", f"{fact['bytes']} B"))
        if fact.get("cumulative_bytes") is not None:
            amounts.append(("累计字节", f"{fact['cumulative_bytes']} B"))
        if fact.get("evidence"):
            strengths.append(fact["evidence"])
    if not instances and alert.get("instance_id"):
        instances.append(alert["instance_id"])
    if not files and summary.get("file_path"):
        files.append(summary["file_path"])
    tool = alert.get("tool") or detail.get("exe") or "工具未知"
    lines = [("工具／进程", " / ".join([tool, *dict.fromkeys(instances)]))]
    if files:
        lines.append(("读过的文件", "；".join(dict.fromkeys(files))))
    if objects:
        lines.append(("目标／改动对象", "；".join(dict.fromkeys(objects))))
    lines.extend(dict.fromkeys(amounts))
    lines.append(("证据强度", "；".join(dict.fromkeys(strengths)) or alert.get("evidence") or "未知"))
    return lines
