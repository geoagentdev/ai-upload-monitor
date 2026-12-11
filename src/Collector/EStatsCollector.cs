using System.Diagnostics;
using System.Net.Sockets;
using AiUploadMonitor.Core;

namespace AiUploadMonitor.Collector;

/// <summary>
/// 降级模式：不用 ETW，每秒轮询一次进程列表和 TCP 连接表，用 EStats 读每条连接的累计字节。
/// 只覆盖 TCP；两次轮询之间生灭的进程和连接可能完全看不到。
/// 字节增量记到采样时刻所在的窗口（实际发生在上一次采样到这一次之间）。
/// </summary>
internal sealed class EStatsCollector
{
    private readonly Pipeline _p;
    private readonly EStatsTracker _tracker;
    private readonly List<string> _notes = new();
    private Dictionary<int, DateTime?> _prevPids = new();

    public EStatsCollector(Pipeline p)
    {
        _p = p;
        _tracker = new EStatsTracker(p.Health);
    }

    public int Run(CancellationToken ct)
    {
        PollProcesses(DateTime.UtcNow);
        _p.WriteRunInfo(null, _notes);
        _p.Touch("ready");
        Console.WriteLine($"[collector] 降级模式（TCP 表 + EStats）采集中，输出：{_p.O.Out}");

        var sw = Stopwatch.StartNew();
        while (!ct.IsCancellationRequested)
        {
            var now = DateTime.UtcNow;
            PollProcesses(now);
            PollConnections(now);
            _p.FlushDue(now);
            _p.Table.Prune(now - TimeSpan.FromMinutes(10));

            if (_p.ControlExists("stop")) break;
            if (_p.O.DurationSeconds > 0 && sw.Elapsed.TotalSeconds >= _p.O.DurationSeconds) break;
            ct.WaitHandle.WaitOne(1000);
        }

        var end = DateTime.UtcNow;
        PollConnections(end);
        _p.FlushAll(end);
        _p.Touch("done");
        Console.WriteLine("[collector] 已停止");
        return 0;
    }

    /// <summary>对比前后两次进程快照：新出现的记启动，消失的记退出。</summary>
    private void PollProcesses(DateTime now)
    {
        var snap = Native.SnapshotProcesses(includeElevation: false);
        var cur = new Dictionary<int, DateTime?>();
        foreach (var p in snap)
        {
            cur[p.Pid] = p.CreateUtc;
            var isNew = !_prevPids.TryGetValue(p.Pid, out var prevCreate) || prevCreate != p.CreateUtc;
            if (isNew && p.CreateUtc is DateTime c)
                _p.ApplySnapshot([p with { Elevated = Native.Identity(p.Pid, c, p.Exe).Elevated }]);
        }
        foreach (var pid in _prevPids.Keys.Where(k => !cur.ContainsKey(k)))
            _p.OnProcessStop(pid, now);
        _prevPids = cur;
    }

    private void PollConnections(DateTime now)
    {
        var (tcpRows, tableErrors) = Native.TcpConnections();
        foreach (var (family, error) in tableErrors)
            Console.Error.WriteLine($"[collector] {now:O} TCP 表查询失败（{family}，Win32 错误码 {error}）");
        PollConnections(now, tcpRows, tableErrors, Native.EnableEStats, Native.ReadEStats);
    }

    internal void PollConnections(DateTime now, IEnumerable<Native.TcpConn> tcpRows,
        IReadOnlyDictionary<AddressFamily, uint> tableErrors, Func<Native.TcpConn, uint> enable,
        Func<Native.TcpConn, (ulong Out, ulong In)?> read)
    {
        var connections = new Dictionary<ConnKey, (Native.TcpConn Connection, ProcInstance Instance)>();
        foreach (var c in tcpRows)
        {
            var inst = _p.Table.FindAlive(c.Pid, now);
            // 受控验收恢复按跟踪标记采样的旧口径，默认跳过名单内的代理。
            if (inst is null || !_p.RecordsTrackedDetails(inst.Tracked, inst.Exe)) continue;

            var key = new ConnKey(inst.Key, c.Pid, Endpoint.Format(c.Local, c.LocalPort), Endpoint.Format(c.Remote, c.RemotePort), c.Local.AddressFamily);
            connections[key] = (c, inst);
        }

        var (deltas, gaps) = _tracker.Poll(now, connections,
            c => enable(c.Connection), c => read(c.Connection), tableErrors);
        foreach (var d in deltas)
            _p.Agg.Add(d.Utc, connections[d.Key].Instance, "tcp", d.Key.Remote, d.SentDelta, d.RecvDelta, Endpoint.Port(d.Key.Local));
        foreach (var g in gaps)
            _p.WriteGap(new EStatsGapRow(g.Utc, g.Key.Proc, g.Key.Pid, "tcp", g.Key.Local, g.Key.Remote, g.Reason, g.LastSentBytes));
    }
}
