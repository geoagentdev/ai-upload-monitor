"""Summarize synchronized process samples and Collector health.jsonl."""

import argparse
import json
import math
from pathlib import Path
import sys


PROCESSES = ("collector", "monitor", "web")
GROUPS = {"collector": ("collector",), "python": ("monitor", "web"), "total": PROCESSES}
COUNTERS = ("etw_events_lost", "etw_buffers_lost", "queue_dropped")
MB = 1024 ** 2


def nonnegative_number(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def resource_summary(evidence):
    cores = evidence["logical_cpu_count"]
    samples = evidence["samples"]
    if type(cores) is not int or cores < 1 or len(samples) < 2:
        raise ValueError("至少需要两个采样点及有效的逻辑核数")
    timestamps = [sample["elapsed_seconds"] for sample in samples]
    intervals = [end - start for start, end in zip(timestamps, timestamps[1:])]
    if not all(nonnegative_number(t) for t in timestamps) or min(intervals) <= 0:
        raise ValueError("采样时间必须严格递增")
    for sample in samples:
        for process in PROCESSES:
            values = sample["processes"][process]
            if not all(nonnegative_number(values[field]) for field in
                       ("cpu_seconds", "working_set_bytes", "private_bytes")):
                raise ValueError(f"{process} 资源计数无效")
    duration = timestamps[-1] - timestamps[0]
    result = {}
    for group, members in GROUPS.items():
        cpu = [sum(sample["processes"][name]["cpu_seconds"] for name in members) for sample in samples]
        deltas = [end - start for start, end in zip(cpu, cpu[1:])]
        if min(deltas) < 0:
            raise ValueError(f"{group} 的累计 CPU 时间下降")
        stats = dict(cpu_average_pct=sum(deltas) / duration / cores * 100,
                     cpu_peak_pct=max(delta / dt / cores * 100 for delta, dt in zip(deltas, intervals)))
        for field, metric in (("working_set_bytes", "working_set"), ("private_bytes", "private")):
            values = [sum(sample["processes"][name][field] for name in members) / MB for sample in samples]
            stats[f"{metric}_average_mb"] = sum(values) / len(values)
            stats[f"{metric}_peak_mb"] = max(values)
        result[group] = stats
    return dict(logical_cpu_count=cores, sample_count=len(samples), duration_seconds=duration, groups=result)


def read_health(path):
    totals = dict.fromkeys(COUNTERS, 0)
    windows, gaps, netguard = set(), set(), set()
    observed = {field: set() for field in COUNTERS}
    with path.open(encoding="utf-8-sig") as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            row = json.loads(line)
            if not isinstance(row, dict) or row.get("mode") != "etw" or not row.get("window_start"):
                raise ValueError(f"第 {number} 行缺少 ETW 健康窗口信息")
            window = row["window_start"]
            if not row.get("late"):
                windows.add(window)
            for field in COUNTERS:
                value = row[field]
                if value is None:
                    continue
                if type(value) is not int or value < 0:
                    raise ValueError(f"第 {number} 行 {field} 无效")
                totals[field] += value
                observed[field].add(window)
            if row["collector_gap"]:
                gaps.add(window)
            if row.get("netguard_status"):
                netguard.add(row["netguard_status"])
    ordered = sorted(windows)
    missing = {field: len(windows - observed[field]) for field in COUNTERS}
    # A boundary window can be shorter than the collector's loss polling interval.
    missing_interior = set(ordered[1:-1]) - observed["etw_buffers_lost"]
    complete = (bool(windows) and not missing["etw_events_lost"] and not missing["queue_dropped"]
                and bool(windows & observed["etw_buffers_lost"]) and not missing_interior)
    return dict(**totals, collector_gap=len(gaps), window_count=len(windows),
                unobserved_windows=missing, complete=complete, netguard_status=sorted(netguard))


def summarize(samples_path, health_path, cpu_limit, memory_limit, max_loss):
    errors = []
    resources = health = None
    try:
        evidence = json.loads(samples_path.read_text(encoding="utf-8-sig"))
        errors.extend(evidence.get("run_errors", []))
        resources = resource_summary(evidence)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        errors.append(f"资源采样无效（{exc}）")
    try:
        health = read_health(health_path)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        errors.append(f"健康记录无效（{exc}）")

    if resources is not None:
        total = resources["groups"]["total"]
        for metric, label, limit in (
            ("cpu_average_pct", "总平均 CPU (%)", cpu_limit),
            ("working_set_peak_mb", "总工作集峰值 (MB)", memory_limit),
            ("private_peak_mb", "总私有内存峰值 (MB)", memory_limit),
        ):
            if total[metric] >= limit:
                errors.append(f"{label} {total[metric]:.6g}，要求 < {limit:g}")
    if health is not None:
        if not health["complete"]:
            errors.append("ETW 或队列丢失计数覆盖不足")
        errors.extend(f"P2b 监视源异常（{status}）" for status in health["netguard_status"])
        for field in (*COUNTERS, "collector_gap"):
            if health[field] > max_loss:
                errors.append(f"{field} 为 {health[field]}，要求 ≤ {max_loss}")
    return dict(passed=not errors, errors=errors, resources=resources, health=health,
                thresholds=dict(cpu_pct=cpu_limit, memory_mb=memory_limit, max_loss=max_loss))


def markdown(summary):
    limits = summary["thresholds"]
    result = "通过" if summary["passed"] else "未通过"
    lines = ["# P2e IDE 负载性能报告", "", f"**结果 {result}**", "",
             f"总平均 CPU < {limits['cpu_pct']:g}%，总工作集和私有内存峰值各 < {limits['memory_mb']:g} MB，"
             f"四项丢失和缺口计数各 ≤ {limits['max_loss']}。", ""]
    lines.extend(f"- {error}" for error in summary["errors"])
    resources = summary["resources"]
    if resources is not None:
        lines += ["", "## 进程资源", "",
                  f"{resources['logical_cpu_count']} 个逻辑核，{resources['sample_count']} 个采样点，"
                  f"采样跨度 {resources['duration_seconds']:.3f} 秒。", "",
                  "CPU % = 进程 CPU 时间增量 / 墙钟时间 / 逻辑核数 × 100%。"
                  "内存以 1 MB = 1,048,576 B 换算，总峰值取同一采样点或区间的和。", "",
                  "| 进程组 | 平均 CPU % | 峰值 CPU % | 平均工作集 MB | 峰值工作集 MB | 平均私有 MB | 峰值私有 MB |",
                  "| --- | ---: | ---: | ---: | ---: | ---: | ---: |"]
        for group, label in (("collector", "C# 采集器"), ("python", "Python（monitor.py + web.py）"),
                             ("total", "总计")):
            values = " | ".join(f"{value:.3f}" for value in resources["groups"][group].values())
            lines.append(f"| {label} | {values} |")
    health = summary["health"]
    if health is not None:
        lines += ["", "## 采集丢失与缺口", "",
                  f"健康日志含 {health['window_count']} 个常规窗口，计数包含迟到补记。", "",
                  "| 指标 | 合计 | 未取到计数的常规窗口 |", "| --- | ---: | ---: |"]
        for field in COUNTERS:
            lines.append(f"| `{field}` | {health[field]} | {health['unobserved_windows'][field]} |")
        lines.append(f"| `collector_gap` | {health['collector_gap']} | — |")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=Path, required=True)
    parser.add_argument("--health", type=Path, required=True)
    parser.add_argument("--markdown", type=Path, help="default: stdout")
    parser.add_argument("--json", type=Path, help="default: perf-summary.json alongside the samples")
    parser.add_argument("--cpu-limit", type=float, default=2)
    parser.add_argument("--memory-limit", type=float, default=150)
    parser.add_argument("--max-loss", type=int, default=0, help="maximum for each loss/gap counter")
    args = parser.parse_args(argv)
    if not all(nonnegative_number(x) and x > 0 for x in (args.cpu_limit, args.memory_limit)) or args.max_loss < 0:
        parser.error("CPU and memory limits must be finite and positive, and max-loss must be nonnegative")
    json_path = args.json or args.samples.with_name("perf-summary.json")
    paths = [args.samples, args.health, json_path]
    if args.markdown is not None:
        paths.append(args.markdown)
    if len({path.resolve() for path in paths}) != len(paths):
        parser.error("input and output paths must be distinct")
    summary = summarize(args.samples, args.health, args.cpu_limit, args.memory_limit, args.max_loss)
    report = markdown(summary)
    try:
        json_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        if args.markdown is not None:
            args.markdown.write_text(report, encoding="utf-8")
        else:
            print(report, end="")
    except OSError as exc:
        parser.exit(2, f"Could not write performance report: {exc}\n")
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
