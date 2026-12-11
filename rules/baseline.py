"""Learn send thresholds from tagged SQLite windows and validate on other UTC dates."""

import argparse
import json
import math
import sqlite3
import sys
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from statistics import mean

from storage import StorageReader, utc_day
from targets import ALLOWED, utc


WORK_MODES = ("普通问答", "大上下文", "索引", "更新", "后台任务")
UNLABELED = "未标注"
ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class Label:
    start: str
    end: str
    mode: str
    tool: str | None = None
    instance: str | None = None
    version: str | None = None
    case_id: str | None = None


class Labels:
    def __init__(self, records=()):
        self.by_selector = defaultdict(list)
        for row in records:
            start, end = (utc(row[key]).isoformat(timespec="microseconds") for key in ("start_utc", "end_utc"))
            if start >= end or row["work_mode"] not in WORK_MODES:
                raise ValueError("标签起止时间或工作方式无效")
            for key in ("tool", "instance_id", "version", "case_id"):
                if key in row and (not isinstance(row[key], str) or not row[key].strip()):
                    raise ValueError(f"标签 {key} 须为非空字符串")
            label = Label(start, end, row["work_mode"], row.get("tool"), row.get("instance_id"),
                          row.get("version"), row.get("case_id"))
            self.by_selector[label.instance, label.tool].append(label)
        for labels in self.by_selector.values():
            labels.sort(key=lambda label: label.start)
            if any(left.end > right.start for left, right in zip(labels, labels[1:])):
                raise ValueError("同一进程／工具选择条件的标签时段重叠")

    @classmethod
    def load(cls, path):
        with Path(path).open(encoding="utf-8-sig") as stream:
            records = json.load(stream)
        if not isinstance(records, list):
            raise ValueError("标签 JSON 须为数组")
        return cls(records)

    def match(self, at, instance, tool):
        for selector in ((instance, tool), (instance, None), (None, tool), (None, None)):
            for label in self.by_selector.get(selector, ()):
                if label.start <= at < label.end:
                    return label
        return Label("", "", UNLABELED)

    def controlled_cases(self, dates):
        ranges = [utc_day(day) for day in dates]
        return {label.case_id for labels in self.by_selector.values() for label in labels
                if label.case_id and any(label.start < end and label.end > start for start, end in ranges)}


def read_samples(db, dates, labels, mode):
    windows = []
    alerts = Counter()
    for day in dates:
        start, end = utc_day(day)
        for row in db.execute("""
            SELECT window_start, window_end, tool, instance_id, target, target_category, remote_ip, remote_port,
                   local_port, proxy_target_unknown, sent_bytes
            FROM net_windows WHERE COALESCE(mode, 'etw')=? AND tracked=1 AND is_proxy=0
              AND window_start>=? AND window_start<? AND (sent_bytes>0 OR recv_bytes>0)
            """, (mode, start, end)):
            data = dict(row)
            label = labels.match(row["window_start"], row["instance_id"], row["tool"])
            data.update(label=label, start=utc(row["window_start"]), end=min(utc(row["window_end"]), utc(end)),
                        group=(row["tool"] or "工具未知", label.mode))
            windows.append(data)
        for row in db.execute("""
            SELECT condition_utc, instance_id, tool, rule FROM alerts
            WHERE condition_utc>=? AND condition_utc<? AND rule IN ('R2', 'R3')
            """, (start, end)):
            label = labels.match(row["condition_utc"], row["instance_id"], row["tool"])
            alerts[row["tool"] or "工具未知", label.mode, row["rule"]] += 1
    return windows, alerts


def sending_samples(windows, period):
    """Aggregate target windows and trailing tool periods, keeping each case isolated."""
    target_windows = defaultdict(int)
    eligible = set()
    tool_windows = defaultdict(Counter)
    for row in windows:
        if row["sent_bytes"] <= 0:
            continue
        group, case, start, end = row["group"], row["label"].case_id, row["start"], row["end"]
        scope = group, case, start.date()
        target = (row["target"] or (row["remote_ip"], row["remote_port"]),
                  row["local_port"] if row["proxy_target_unknown"] else None)
        key = scope, end, row["instance_id"], target
        target_windows[key] += row["sent_bytes"]
        if row["target_category"] not in ALLOWED:
            eligible.add(key)
        tool_windows[scope][end] += row["sent_bytes"]
    for key, amount in target_windows.items():
        group, case, _ = key[0]
        yield group, case, "window", amount, key in eligible
    for (group, case, _), totals in tool_windows.items():
        history = deque()
        running = 0
        for end, amount in sorted(totals.items()):
            while history and history[0][0] <= end - period:
                running -= history.popleft()[1]
            history.append((end, amount))
            running += amount
            yield group, case, "period", running, True


def distribution(values, quantile):
    values = sorted(values)
    if not values:
        return dict(count=0, mean=None, p50=None, p95=None, p99=None, quantile_value=None)

    def percentile(p):
        return values[math.ceil(p * len(values)) - 1]

    return dict(count=len(values), mean=mean(values), p50=percentile(.50), p95=percentile(.95),
                p99=percentile(.99), quantile_value=percentile(quantile))


def train(windows, alerts, period, *, quantile, min_samples):
    samples = defaultdict(lambda: defaultdict(list))
    versions = defaultdict(set)
    for row in windows:
        if not row["label"].case_id:
            samples[row["group"]]
            if row["label"].version:
                versions[row["group"]].add(row["label"].version)
    for group, case, kind, amount, _ in sending_samples(windows, period):
        if case is None:
            samples[group][kind].append(amount)
    thresholds, groups = {}, []
    for (tool, mode), values in sorted(samples.items()):
        suggestions = {}
        notes = []
        item = dict(tool=tool, work_mode=mode, versions=sorted(versions[tool, mode]),
                    existing_alerts={rule: alerts[tool, mode, rule] for rule in ("R2", "R3")})
        for kind in ("window", "period"):
            stats = item[kind] = distribution(values[kind], quantile)
            if stats["count"] < min_samples:
                notes.append(f"{kind} 样本不足（{stats['count']}/{min_samples}）")
            elif mode != UNLABELED:
                key = "r2_window_bytes" if kind == "window" else "r3_bytes"
                suggestions[key] = max(1, stats["quantile_value"])
        if mode == UNLABELED:
            notes.append("未标注样本只作统计")
        if suggestions:
            thresholds[tool, mode] = suggestions
        groups.append(dict(item, suggestions=suggestions, notes=notes))
    return thresholds, groups


def active_hours(intervals):
    seconds = 0
    covered = None
    for start, end in sorted(intervals):
        begin = start if covered is None else max(start, covered)
        if end > begin:
            seconds += (end - begin).total_seconds()
            covered = end
    return seconds / 3600


def validate(windows, thresholds, period, expected_cases):
    eligible = [row for row in windows if row["group"] in thresholds and not row["label"].case_id]
    hours = active_hours((row["start"], row["end"]) for row in eligible)
    false_alarms = Counter()
    assessed, hits = set(), set()
    for group, case, kind, amount, applicable in sending_samples(windows, period):
        key = "r2_window_bytes" if kind == "window" else "r3_bytes"
        limit = thresholds.get(group, {}).get(key)
        if limit is None or not applicable:
            continue
        if case:
            assessed.add(case)
            if amount > limit:
                hits.add(case)
        elif amount > limit:
            false_alarms[kind] += 1
    count = sum(false_alarms.values())
    return dict(active_hours=hours, false_alarms=count, false_alarms_by_rule={"R2": false_alarms["window"],
                                                                           "R3": false_alarms["period"]},
                false_alarms_per_active_hour=count / hours if hours else None,
                scored_normal_windows=len(eligible),
                unscored_normal_windows=sum(not row["label"].case_id for row in windows) - len(eligible),
                controlled_case_hits=len(hits), controlled_case_total=len(expected_cases), hit_cases=sorted(hits),
                missed_cases=sorted(assessed - hits), unassessed_cases=sorted(expected_cases - assessed))


def learn(reader, labels, train_dates, validation_dates=(), *, quantile=.99, min_samples=100, period_minutes=10,
          mode="etw"):
    if not 0 < quantile <= 1 or type(min_samples) is not int or min_samples < 1:
        raise ValueError("分位数须在 (0, 1]，最小样本数须为正整数")
    if not math.isfinite(period_minutes) or period_minutes <= 0:
        raise ValueError("累计周期须为正数")
    train_dates, validation_dates = sorted(set(train_dates)), sorted(set(validation_dates))
    if not train_dates or set(train_dates).intersection(validation_dates):
        raise ValueError("训练日期不能为空，且须与验证日期独立")
    period = timedelta(minutes=period_minutes)
    with reader.snapshot() as db:
        training, alerts = read_samples(db, train_dates, labels, mode)
        thresholds, groups = train(training, alerts, period, quantile=quantile, min_samples=min_samples)
        result = dict(train_dates=train_dates, validation_dates=validation_dates, mode=mode,
                      quantile=quantile, min_samples=min_samples, period_minutes=period_minutes,
                      thresholds=thresholds, groups=groups)
        if validation_dates:
            windows, alerts = read_samples(db, validation_dates, labels, mode)
            result["validation"] = validate(windows, thresholds, period, labels.controlled_cases(validation_dates))
            result["validation"]["stored_r2_r3_alerts"] = sum(alerts.values())
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=ROOT / "out" / "monitor.db")
    parser.add_argument("--labels", type=Path)
    parser.add_argument("--train-date", action="append", required=True)
    parser.add_argument("--validation-date", action="append", default=[])
    parser.add_argument("--quantile", type=float, default=.99)
    parser.add_argument("--min-samples", type=int, default=100)
    parser.add_argument("--period-minutes", type=float)
    parser.add_argument("--mode", choices=("etw", "estats"), default="etw")
    args = parser.parse_args(argv)
    try:
        period = args.period_minutes
        if period is None:
            with (ROOT / "config" / "rules.json").open(encoding="utf-8-sig") as stream:
                period = json.load(stream)["r3_minutes"]
        labels = Labels.load(args.labels) if args.labels else Labels()
        result = learn(StorageReader(args.db), labels, args.train_date, args.validation_date,
                       quantile=args.quantile, min_samples=args.min_samples, period_minutes=period, mode=args.mode)
        result["thresholds"] = [dict(tool=tool, work_mode=mode, **thresholds)
                                for (tool, mode), thresholds in result["thresholds"].items()]
        print(json.dumps(result, ensure_ascii=False, indent=2))
    except (OSError, ValueError, KeyError, TypeError, OverflowError, sqlite3.Error) as exc:
        print(f"基线分析失败 {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
