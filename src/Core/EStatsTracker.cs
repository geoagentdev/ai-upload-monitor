using System.Net.Sockets;

namespace AiUploadMonitor.Core;

/// <summary>一条 TCP 连接：所属进程实例 + 本地端点 + 远端端点。</summary>
public readonly record struct ConnKey(string Proc, int Pid, string Local, string Remote, AddressFamily Family);

/// <summary>一次采样拿到的累计计数。FreshlyEnabled 表示这次采样前刚刚打开统计。</summary>
public readonly record struct EStatsSample(ConnKey Key, ulong DataBytesOut, ulong DataBytesIn, bool FreshlyEnabled);

public sealed record EStatsDelta(ConnKey Key, DateTime Utc, long SentDelta, long RecvDelta);

public sealed record EStatsGap(ConnKey Key, DateTime Utc, string Reason, long? LastSentBytes);

/// <summary>
/// 降级模式（只看 TCP）：EStats 给的是"打开统计以来的累计字节"，这里把相邻两次采样相减得到增量。
/// 下面几种情况拿不到准确字节，一律记成"缺测"，不当作 0：
/// - 统计是在连接建立之后才打开的：打开之前发了多少不知道；
/// - 两次采样之间连接关掉了：最后一次采样之后发的不知道；
/// - 连接还在 TCP 表里，但读统计失败：保留最近一次成功读取的累计值；
/// - TCP 表查询失败：该地址族的连接状态未知，保留最近一次成功读取的累计值；
/// - 计数器变小了（连接被重用或统计被重置）。
/// </summary>
public sealed class EStatsTracker(HealthTracker? health = null)
{
    public const string EnabledAfterStart = "enabled_after_connection_start";
    public const string FirstSeenAlreadyEnabled = "first_seen_already_enabled";
    public const string ClosedBetweenSamples = "closed_between_samples";
    public const string CounterReset = "counter_reset";
    public const string ReadFailed = "read_failed";
    public const string TableQueryFailed = "table_query_failed";

    private readonly HashSet<ConnKey> _known = new();
    private readonly HashSet<ConnKey> _enabled = new();
    private Dictionary<ConnKey, (ulong Out, ulong In)> _prev = new();

    public (List<EStatsDelta> Deltas, List<EStatsGap> Gaps) Poll<T>(DateTime utc,
        IReadOnlyDictionary<ConnKey, T> connections, Func<T, uint> enable, Func<T, (ulong Out, ulong In)?> read,
        IReadOnlyDictionary<AddressFamily, uint>? tableErrors = null)
    {
        if (tableErrors is not null)
        {
            foreach (var (family, error) in tableErrors)
            {
                var name = family == AddressFamily.InterNetworkV6 ? "IPv6" : "IPv4";
                health?.MarkGap(utc, utc.AddTicks(1), $"TCP 表查询失败：{name}，错误码 {error}");
            }
        }

        bool TableFailed(ConnKey key) => tableErrors?.ContainsKey(key.Family) == true;
        bool ConfirmedAbsent(ConnKey key) => !TableFailed(key) && !connections.ContainsKey(key);
        _enabled.RemoveWhere(ConfirmedAbsent);
        _known.RemoveWhere(ConfirmedAbsent);
        _known.UnionWith(connections.Keys);
        var samples = new List<EStatsSample>();
        var pollGaps = new List<EStatsGap>();
        foreach (var key in _known.Where(TableFailed))
            pollGaps.Add(new EStatsGap(key, utc, TableQueryFailed, _prev.TryGetValue(key, out var last) ? (long)last.Out : null));

        foreach (var (key, connection) in connections)
        {
            if (TableFailed(key)) continue;
            if (!_enabled.Contains(key))
            {
                var error = enable(connection);
                if (error != 0)
                {
                    pollGaps.Add(new EStatsGap(key, utc, $"enable_failed:{error}", null));
                    continue;
                }
                _enabled.Add(key);
            }

            var hasBaseline = _prev.TryGetValue(key, out var previous);
            if (read(connection) is { } counters)
                samples.Add(new EStatsSample(key, counters.Out, counters.In, !hasBaseline));
            else
                pollGaps.Add(new EStatsGap(key, utc, ReadFailed, hasBaseline ? (long)previous.Out : null));
        }

        var (deltas, gaps) = Sample(utc, samples, _enabled);
        gaps.AddRange(pollGaps);
        return (deltas, gaps);
    }

    public (List<EStatsDelta> Deltas, List<EStatsGap> Gaps) Sample(DateTime utc, IEnumerable<EStatsSample> samples) =>
        Sample(utc, samples, null);

    private (List<EStatsDelta> Deltas, List<EStatsGap> Gaps) Sample(DateTime utc, IEnumerable<EStatsSample> samples,
        IReadOnlySet<ConnKey>? enabled)
    {
        var deltas = new List<EStatsDelta>();
        var gaps = new List<EStatsGap>();
        var cur = new Dictionary<ConnKey, (ulong Out, ulong In)>();

        foreach (var s in samples)
        {
            cur[s.Key] = (s.DataBytesOut, s.DataBytesIn);
            if (!_prev.TryGetValue(s.Key, out var p))
            {
                // 第一次见到这条连接：以当前值为起点，之前的部分说不清，记缺测
                gaps.Add(new EStatsGap(s.Key, utc, s.FreshlyEnabled ? EnabledAfterStart : FirstSeenAlreadyEnabled, null));
                continue;
            }
            if (s.DataBytesOut < p.Out || s.DataBytesIn < p.In)
            {
                gaps.Add(new EStatsGap(s.Key, utc, CounterReset, (long)p.Out));
                continue;
            }
            var dOut = (long)(s.DataBytesOut - p.Out);
            var dIn = (long)(s.DataBytesIn - p.In);
            if (dOut != 0 || dIn != 0) deltas.Add(new EStatsDelta(s.Key, utc, dOut, dIn));
        }

        foreach (var (key, p) in _prev)
        {
            if (cur.ContainsKey(key)) continue;
            if (enabled?.Contains(key) == true)
                cur[key] = p;
            else
                gaps.Add(new EStatsGap(key, utc, ClosedBetweenSamples, (long)p.Out));
        }

        _prev = cur;
        return (deltas, gaps);
    }
}
