using System.Diagnostics;
using System.Net.Sockets;
using System.Text.Json;
using AiUploadMonitor.Core;

namespace AiUploadMonitor.Tests;

public class ProcessTableTests
{
    private static readonly DateTime T0 = new(2026, 12, 2, 8, 0, 0, DateTimeKind.Utc);
    private static ToolRules Rules(params ToolRule[] r) => new(r);

    [Fact]
    public void PID重用时按事件时间找到当时的实例()
    {
        var t = new ProcessTable("b1", Rules());
        var a = t.OnStart(100, 1, T0, "a.exe", null, ProcessStartSource.Event);
        t.OnStop(100, T0.AddSeconds(10));
        var b = t.OnStart(100, 1, T0.AddSeconds(20), "b.exe", null, ProcessStartSource.Event);

        Assert.NotEqual(a.Key, b.Key);
        Assert.Same(a, t.Resolve(100, T0.AddSeconds(5)));
        Assert.Same(b, t.Resolve(100, T0.AddSeconds(25)));
        // 退出后 2 秒宽限期内的晚到事件仍归给旧实例
        Assert.Same(a, t.Resolve(100, T0.AddSeconds(11)));
    }

    [Fact]
    public void 实例标识由开机标识PID创建时间组成()
    {
        var t = new ProcessTable("boot7", Rules());
        var a = t.OnStart(42, 1, T0, "a.exe", null, ProcessStartSource.Event);
        Assert.Equal($"boot7:42:{T0.Ticks}", a.Key);
    }

    [Fact]
    public void 订阅与枚举重复看到同一进程时去重()
    {
        var t = new ProcessTable("b", Rules());
        var a = t.OnStart(7, 1, T0, "a.exe", null, ProcessStartSource.Snapshot);
        var eventUtc = T0.AddMilliseconds(300);
        var dup = t.OnStart(7, 1, eventUtc, "a.exe", "a.exe --x", ProcessStartSource.Event);
        Assert.Same(a, dup);
        Assert.Same(a, t.OnStart(7, 1, eventUtc, "a.exe", "a.exe --x", ProcessStartSource.Event));
        Assert.Equal("a.exe --x", a.CommandLine);
        Assert.Equal(1, t.Count);
    }

    [Theory]
    [InlineData(ProcessStartSource.Event, false)]
    [InlineData(ProcessStartSource.Event, true)]
    [InlineData(ProcessStartSource.Snapshot, false)]
    public void 同名实例在没有退出事件时一秒内复用PID仍产生新键(ProcessStartSource source, bool firstSeenInSnapshot)
    {
        var t = new ProcessTable("b", Rules());
        if (firstSeenInSnapshot)
            t.OnStart(7, 1, T0.AddMilliseconds(-100), "a.exe", null, ProcessStartSource.Snapshot);
        var old = t.OnStart(7, 1, T0, "a.exe", null, source);
        var restart = T0.AddMilliseconds(900);
        var current = t.OnStart(7, 1, restart, "a.exe", null, source);

        Assert.NotEqual(old.Key, current.Key);
        Assert.Equal(restart, old.ExitUtc);
        Assert.Same(old, t.Resolve(7, restart.AddMilliseconds(-100)));
        Assert.Same(current, t.Resolve(7, restart));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(750)]
    public void PID在退出后一秒内被同名进程重用时按事件时间分开归属(int delayMs)
    {
        var table = new ProcessTable("b", Rules());
        var exited = T0.AddMilliseconds(500);
        var old = table.OnStart(7, 1, T0, "a.exe", null, ProcessStartSource.Event);
        table.OnStop(7, exited);
        var restart = exited.AddMilliseconds(delayMs);
        var current = table.OnStart(7, 1, restart, "a.exe", null, ProcessStartSource.Event);

        Assert.NotEqual(old.Key, current.Key);
        Assert.Same(old, table.Resolve(7, restart.AddMilliseconds(-100)));
        Assert.Same(current, table.Resolve(7, restart));
        Assert.Same(current, table.Resolve(7, restart.AddMilliseconds(100)));
    }

    [Fact]
    public void PID相同但程序名不同时不去重()
    {
        var table = new ProcessTable("b", Rules());
        var old = table.OnStart(7, 1, T0, "a.exe", null, ProcessStartSource.Snapshot);
        var restart = T0.AddSeconds(1);
        var current = table.OnStart(7, 1, restart, "b.exe", null, ProcessStartSource.Event);

        Assert.NotEqual(old.Key, current.Key);
        Assert.Equal(restart, old.ExitUtc);
        Assert.Same(current, table.Resolve(7, restart));
    }

    [Fact]
    public void 父进程按子进程创建时刻查找_PID重用后不会挂错()
    {
        var t = new ProcessTable("b", Rules(new ToolRule { Tool = "X", Exe = new[] { "tool.exe" } }));
        var oldParent = t.OnStart(500, 1, T0, "tool.exe", null, ProcessStartSource.Event);   // 被跟踪的旧父进程
        t.OnStop(500, T0.AddSeconds(5));
        t.OnStart(500, 1, T0.AddSeconds(10), "other.exe", null, ProcessStartSource.Event);   // PID 500 被无关进程重用

        var child = t.OnStart(600, 500, T0.AddSeconds(12), "node.exe", null, ProcessStartSource.Event);
        Assert.False(child.Tracked); // 父进程是重用后的 other.exe，不跟踪
        Assert.NotEqual(oldParent.Key, child.ParentKey);

        var early = t.FindParent(500, T0.AddSeconds(3));
        Assert.Same(oldParent, early);
    }

    [Fact]
    public void 子孙进程继承跟踪与工具名_无关进程不跟踪()
    {
        var t = new ProcessTable("b", Rules(new ToolRule { Tool = "Claude Code", Exe = new[] { "node.exe" }, CmdContains = new[] { "@anthropic-ai/claude-code" } }));
        var root = t.OnStart(10, 1, T0, "node.exe", @"node C:\npm\node_modules\@anthropic-ai/claude-code\cli.js", ProcessStartSource.Event);
        var child = t.OnStart(11, 10, T0.AddSeconds(1), "git.exe", "git status", ProcessStartSource.Event);
        var grand = t.OnStart(12, 11, T0.AddSeconds(2), "ssh.exe", null, ProcessStartSource.Event);
        var noise = t.OnStart(13, 1, T0.AddSeconds(1), "node.exe", "node server.js", ProcessStartSource.Event);

        Assert.True(root.Tracked);
        Assert.Equal("Claude Code", grand.Tool);
        Assert.True(child.Tracked && grand.Tracked);
        Assert.False(noise.Tracked);
    }

    [Fact]
    public void 找不到实例时返回不跟踪的占位实例()
    {
        var t = new ProcessTable("b", Rules());
        var ph = t.Resolve(999, T0);
        Assert.Null(ph.CreateUtc);
        Assert.False(ph.Tracked);
        Assert.EndsWith(":999:?", ph.Key);
    }

    [Fact]
    public void 退出事件丢失时被新实例顶替()
    {
        var t = new ProcessTable("b", Rules());
        var a = t.OnStart(5, 1, T0, "a.exe", null, ProcessStartSource.Event);
        t.OnStart(5, 1, T0.AddMinutes(1), "b.exe", null, ProcessStartSource.Event);
        Assert.Equal(T0.AddMinutes(1), a.ExitUtc);
    }
}

public class ToolRulesTests
{
    [Fact]
    public void 配置文件里的规则能识别各工具()
    {
        var rules = ToolRules.Load(Path.Combine(AppContext.BaseDirectory, "tools.json"), Array.Empty<ToolRule>(), Array.Empty<int>());
        Assert.Equal("Codex CLI", rules.Match(1, "codex.exe", null));
        Assert.Equal("Claude Code", rules.Match(1, "node.exe", @"node C:\x\node_modules\@anthropic-ai\claude-code\cli.js"));
        Assert.Null(rules.Match(1, "node.exe", "node other.js"));
        Assert.Equal("Kimi 桌面版", rules.Match(1, @"C:\Users\u\AppData\Local\Programs\kimi-desktop\Kimi.exe", null));
        Assert.Equal("VS Code（宿主）", rules.Match(1, "code.exe", null));
    }

    [Fact]
    public void 命令行关键字规则与PID规则()
    {
        var rules = new ToolRules(new[] { new ToolRule { Tool = "cmd", CmdContains = new[] { "--role tracked" } } }, new[] { 77 });
        Assert.Equal("cmd", rules.Match(1, "TestSender.exe", "TestSender.exe --role tracked --dir x"));
        Assert.Null(rules.Match(1, "TestSender.exe", "TestSender.exe --role noise"));
        Assert.Equal("pid:77", rules.Match(77, "x.exe", null));
    }

    [Fact]
    public void 采集器自身被排除_即使命令行带关键字也不跟踪()
    {
        var rules = new ToolRules(new[] { new ToolRule { Tool = "cmd", CmdContains = new[] { "--role tracked" } } }, null, new[] { 555 });
        Assert.Null(rules.Match(555, "Collector.exe", "Collector.exe --track-cmd \"--role tracked\""));
        var t = new ProcessTable("b", rules);
        Assert.False(t.OnStart(555, 1, DateTime.UtcNow, "Collector.exe", "Collector.exe --track-cmd \"--role tracked\"", ProcessStartSource.Event).Tracked);
    }
}

public class WindowingTests
{
    private static readonly DateTime T0 = new(2026, 12, 2, 8, 0, 0, DateTimeKind.Utc);
    private static ProcInstance P(int pid) => new() { Key = $"b:{pid}:1", Pid = pid, CreateUtc = T0, Exe = "x.exe", Tracked = true, Tool = "X" };

    [Fact]
    public void 长连接跨多个窗口时每个窗口各自累计()
    {
        var agg = new WindowAggregator(TimeSpan.FromSeconds(10));
        var p = P(1);
        for (var s = 0; s < 30; s++) agg.Add(T0.AddSeconds(s), p, "tcp", "192.0.2.10:443", 100, 10);

        var rows = agg.FlushAll();
        Assert.Equal(3, rows.Count);
        Assert.All(rows, r => Assert.Equal(1000, r.SentBytes));
        Assert.All(rows, r => Assert.Equal(100, r.RecvBytes));
        Assert.Equal(T0.AddSeconds(10), rows[1].WindowStart);
    }

    [Fact]
    public void 只输出已经结束的窗口()
    {
        var agg = new WindowAggregator(TimeSpan.FromSeconds(10));
        agg.Add(T0.AddSeconds(3), P(1), "tcp", "a:1", 5, 0);
        agg.Add(T0.AddSeconds(13), P(1), "tcp", "a:1", 7, 0);

        var first = agg.Flush(T0.AddSeconds(12));
        Assert.Single(first);
        Assert.Equal(5, first[0].SentBytes);
        Assert.Single(agg.FlushAll());
    }

    [Theory]
    [InlineData(null, 20)]
    [InlineData(2, 12)]
    [InlineData(0, 10)]
    public void 按窗口结束加等待时间输出(int? grace, int due)
    {
        var agg = new WindowAggregator(TimeSpan.FromSeconds(10),
            grace is int seconds ? TimeSpan.FromSeconds(seconds) : null);
        agg.Add(T0, P(1), "tcp", "a:1", 5, 0);
        Assert.Empty(agg.Flush(agg.DueThrough(T0.AddSeconds(due).AddTicks(-1))));
        var row = Assert.Single(agg.Flush(agg.DueThrough(T0.AddSeconds(due))));
        Assert.False(row.Late);
        Assert.DoesNotContain("\"late\"", System.Text.Json.JsonSerializer.Serialize(row, Json.Options));
    }

    [Fact]
    public void 已输出窗口的迟到事件另起增量行()
    {
        var agg = new WindowAggregator(TimeSpan.FromSeconds(10));
        var proc = P(1);
        agg.Add(T0, proc, "tcp", "a:1", 5, 2);
        var first = Assert.Single(agg.Flush(T0.AddSeconds(10)));
        agg.Add(T0.AddSeconds(9), proc, "tcp", "a:1", 7, 3);
        var late = Assert.Single(agg.FlushAll());
        Assert.Equal(first.WindowStart, late.WindowStart);
        Assert.Equal(first.Proc, late.Proc);
        Assert.True(late.Late);
        Assert.Equal((7L, 3L, 1L), (late.SentBytes, late.RecvBytes, late.Events));
    }

    [Fact]
    public void 健康记录补写过去窗口的计数和缺口()
    {
        var h = new HealthTracker(TimeSpan.FromSeconds(10), T0, "etw");
        Assert.False(Assert.Single(h.Flush(T0.AddSeconds(10))).CollectorGap);
        h.AddEtwLost(T0.AddSeconds(5), 3, 1);
        h.AddQueueDropped(T0.AddSeconds(8), 2);
        h.MarkGap(T0.AddSeconds(9), T0.AddSeconds(11), "test");
        var rows = h.Flush(T0.AddSeconds(20));
        Assert.Equal(2, rows.Count);
        Assert.True(rows[0].Late);
        Assert.Equal(T0, rows[0].WindowStart);
        Assert.Equal((3L, 1L, 2L), (rows[0].EtwEventsLost!.Value, rows[0].EtwBuffersLost!.Value, rows[0].QueueDropped));
        Assert.False(rows[1].Late);
        Assert.All(rows, row => Assert.True(row.CollectorGap));
    }

    [Fact]
    public void 不同进程和远端分开统计()
    {
        var agg = new WindowAggregator(TimeSpan.FromSeconds(10));
        agg.Add(T0, P(1), "tcp", "a:1", 1, 0);
        agg.Add(T0, P(2), "tcp", "a:1", 2, 0);
        agg.Add(T0, P(1), "udp", "a:1", 4, 0);
        agg.Add(T0, P(1), "tcp", "b:1", 8, 0);
        Assert.Equal(4, agg.FlushAll().Count);
    }

    [Fact]
    public void 健康记录_空窗口也出行_采集中断被标出()
    {
        var h = new HealthTracker(TimeSpan.FromSeconds(10), T0, "etw");
        h.AddEtwLost(T0.AddSeconds(1), 3, 1);
        h.BeginGap(T0.AddSeconds(25));
        h.EndGap(T0.AddSeconds(32));
        var rows = h.Flush(T0.AddSeconds(50));

        Assert.Equal(5, rows.Count);
        Assert.Equal(3, rows[0].EtwEventsLost);
        Assert.Equal(1, rows[0].EtwBuffersLost);
        Assert.False(rows[1].CollectorGap);
        Assert.True(rows[2].CollectorGap);   // 20-30
        Assert.True(rows[3].CollectorGap);   // 30-40
        Assert.False(rows[4].CollectorGap);
    }

    [Fact]
    public void 降级模式下ETW字段为空()
    {
        var h = new HealthTracker(TimeSpan.FromSeconds(10), T0, "estats");
        var row = Assert.Single(h.Flush(T0.AddSeconds(10)));
        Assert.Null(row.EtwEventsLost);
        Assert.Null(row.EtwBuffersLost);
    }

    [Fact]
    public void ETW缓冲采样覆盖启动和延迟处理窗口()
    {
        var health = new HealthTracker(TimeSpan.FromSeconds(2), T0, "etw");
        var start = T0.AddSeconds(3);
        health.StartEtwCoverage(start);
        health.AddEtwSample(start, 0, 0, null);
        health.AddEtwSample(T0.AddSeconds(8), 4, 2, start);
        var rows = health.Flush(T0.AddSeconds(10));
        Assert.Equal(T0.AddSeconds(2), rows[0].WindowStart);
        Assert.Equal(new long?[] { 0, 0, 0, 2 }, rows.Select(row => row.EtwBuffersLost));

        health.BeginGap(T0.AddSeconds(10));
        health.EndGap(T0.AddSeconds(13));
        health.AddEtwSample(T0.AddSeconds(13), 0, 0, null);
        rows = health.Flush(T0.AddSeconds(16));
        Assert.Equal(new long?[] { null, 0, null }, rows.Select(row => row.EtwBuffersLost));
        Assert.True(rows[0].CollectorGap);
    }

    [Fact]
    public void 会话意外结束的原因从结束窗口持续记录且不受人为暂停影响()
    {
        var h = new HealthTracker(TimeSpan.FromSeconds(10), T0, "etw");
        h.MarkGap(T0.AddSeconds(15), DateTime.MaxValue, "内核会话故障");
        h.BeginGap(T0.AddSeconds(22));
        h.EndGap(T0.AddSeconds(28));
        h.MarkGap(T0.AddSeconds(32), DateTime.MaxValue, "DNS 会话意外结束");
        var rows = h.Flush(T0.AddSeconds(50));

        Assert.False(rows[0].CollectorGap);
        Assert.Null(rows[0].GapReason);
        Assert.All(rows.Skip(1), row => Assert.True(row.CollectorGap));
        Assert.Equal("内核会话故障", rows[1].GapReason);
        Assert.Equal("内核会话故障", rows[2].GapReason);
        Assert.Equal("内核会话故障；DNS 会话意外结束", rows[3].GapReason);
        Assert.Equal(rows[3].GapReason, rows[4].GapReason);
    }

    [Fact]
    public void 有界队列满了丢弃并计数()
    {
        var q = new BoundedQueue<int>(2);
        Assert.True(q.TryEnqueue(1));
        Assert.True(q.TryEnqueue(2));
        Assert.False(q.TryEnqueue(3));
        Assert.False(q.TryEnqueue(4));
        Assert.Equal(2, q.Dropped);
        Assert.Equal(2, q.TakeDroppedDelta());
        Assert.Equal(0, q.TakeDroppedDelta());

        Assert.True(q.TryDequeue(out var x, 0));
        Assert.Equal(1, x);
        Assert.True(q.TryEnqueue(5));
        Assert.Equal(2, q.Count);
    }
}

public class EStatsTrackerTests
{
    private static readonly DateTime T0 = new(2026, 12, 2, 8, 0, 0, DateTimeKind.Utc);
    private static readonly ConnKey K = new("b:1:1", 1, "127.0.0.1:5000", "127.0.0.1:6000", AddressFamily.InterNetwork);

    [Fact]
    public void 相邻采样相减得增量_首次见到记缺测()
    {
        var t = new EStatsTracker();
        var (d1, g1) = t.Sample(T0, new[] { new EStatsSample(K, 0, 0, true) });
        Assert.Empty(d1);
        Assert.Equal(EStatsTracker.EnabledAfterStart, Assert.Single(g1).Reason);

        var (d2, g2) = t.Sample(T0.AddSeconds(1), new[] { new EStatsSample(K, 1500, 20, false) });
        var d = Assert.Single(d2);
        Assert.Equal(1500, d.SentDelta);
        Assert.Equal(20, d.RecvDelta);
        Assert.Empty(g2);
    }

    [Fact]
    public void 两次采样之间关闭的连接记缺测()
    {
        var t = new EStatsTracker();
        t.Sample(T0, new[] { new EStatsSample(K, 0, 0, true) });
        t.Sample(T0.AddSeconds(1), new[] { new EStatsSample(K, 100, 0, false) });
        var (d, g) = t.Sample(T0.AddSeconds(2), Array.Empty<EStatsSample>());
        Assert.Empty(d);
        var gap = Assert.Single(g);
        Assert.Equal(EStatsTracker.ClosedBetweenSamples, gap.Reason);
        Assert.Equal(100, gap.LastSentBytes);
    }

    [Fact]
    public void 计数器变小记缺测不算负数()
    {
        var t = new EStatsTracker();
        t.Sample(T0, new[] { new EStatsSample(K, 500, 0, false) });
        var (d, g) = t.Sample(T0.AddSeconds(1), new[] { new EStatsSample(K, 100, 0, false) });
        Assert.Empty(d);
        Assert.Equal(EStatsTracker.CounterReset, Assert.Single(g).Reason);
    }

    [Fact]
    public void 连接还在时读取失败保留基线并在下一次读取成功后补计增量()
    {
        var tracker = new EStatsTracker();
        var connections = new Dictionary<ConnKey, int> { [K] = 1 };
        Assert.Equal(EStatsTracker.EnabledAfterStart,
            Assert.Single(tracker.Poll(T0, connections, _ => 0, _ => (100UL, 10UL)).Gaps).Reason);

        var failed = tracker.Poll(T0.AddSeconds(1), connections, _ => throw new InvalidOperationException(), _ => null);
        Assert.Empty(failed.Deltas);
        var gap = Assert.Single(failed.Gaps);
        Assert.Equal(EStatsTracker.ReadFailed, gap.Reason);
        Assert.Equal(100, gap.LastSentBytes);

        var recovered = tracker.Poll(T0.AddSeconds(2), connections, _ => throw new InvalidOperationException(), _ => (160UL, 25UL));
        Assert.Empty(recovered.Gaps);
        var delta = Assert.Single(recovered.Deltas);
        Assert.Equal(60, delta.SentDelta);
        Assert.Equal(15, delta.RecvDelta);

        connections.Clear();
        var closed = tracker.Poll(T0.AddSeconds(3), connections, _ => 0, _ => null);
        Assert.Equal(EStatsTracker.ClosedBetweenSamples, Assert.Single(closed.Gaps).Reason);
    }

    [Fact]
    public void 启用失败后下轮重试且成功之前不读取统计()
    {
        var tracker = new EStatsTracker();
        var connections = new Dictionary<ConnKey, int> { [K] = 1 };
        var attempts = 0;
        uint Enable(int _) => ++attempts == 1 ? 5u : 0u;

        var failed = tracker.Poll(T0, connections, Enable, _ => throw new InvalidOperationException());
        Assert.Empty(failed.Deltas);
        Assert.Equal("enable_failed:5", Assert.Single(failed.Gaps).Reason);

        var recovered = tracker.Poll(T0.AddSeconds(1), connections, Enable, _ => (100UL, 0UL));
        Assert.Equal(2, attempts);
        Assert.Empty(recovered.Deltas);
        Assert.Equal(EStatsTracker.EnabledAfterStart, Assert.Single(recovered.Gaps).Reason);
    }

    [Fact]
    public void 地址族查表失败保留基线_另一地址族仍能确认连接关闭()
    {
        var tracker = new EStatsTracker();
        var v6 = new ConnKey(K.Proc, K.Pid, "[::1]:5000", "[::1]:6000", AddressFamily.InterNetworkV6);
        var noBaseline = v6 with { Local = "[::1]:5001" };
        var connections = new Dictionary<ConnKey, int> { [K] = 1, [v6] = 2, [noBaseline] = 3 };
        tracker.Poll(T0, connections, id => id == 3 ? 5u : 0u, _ => (100UL, 10UL));

        connections.Clear();
        var failed = tracker.Poll(T0.AddSeconds(1), connections, _ => throw new InvalidOperationException(), _ => null,
            new Dictionary<AddressFamily, uint> { [AddressFamily.InterNetworkV6] = 5 });
        Assert.Empty(failed.Deltas);
        Assert.Equal(EStatsTracker.ClosedBetweenSamples, Assert.Single(failed.Gaps, g => g.Key == K).Reason);
        var gap = Assert.Single(failed.Gaps, g => g.Key == v6);
        Assert.Equal(EStatsTracker.TableQueryFailed, gap.Reason);
        Assert.Equal(100, gap.LastSentBytes);
        var gapWithoutBaseline = Assert.Single(failed.Gaps, g => g.Key == noBaseline);
        Assert.Equal(EStatsTracker.TableQueryFailed, gapWithoutBaseline.Reason);
        Assert.Null(gapWithoutBaseline.LastSentBytes);

        connections[v6] = 2;
        var recovered = tracker.Poll(T0.AddSeconds(2), connections, _ => throw new InvalidOperationException(), _ => (180UL, 35UL));
        Assert.Empty(recovered.Gaps);
        var delta = Assert.Single(recovered.Deltas);
        Assert.Equal(80, delta.SentDelta);
        Assert.Equal(25, delta.RecvDelta);

        connections.Clear();
        var closed = tracker.Poll(T0.AddSeconds(3), connections, _ => 0, _ => null);
        Assert.Equal(EStatsTracker.ClosedBetweenSamples, Assert.Single(closed.Gaps).Reason);
    }
}

public class NetOrientationTests
{
    private static readonly System.Net.IPAddress A = System.Net.IPAddress.Parse("192.0.2.1"), B = System.Net.IPAddress.Parse("192.0.2.2");

    [Theory]
    [InlineData("tcp", true)]
    [InlineData("tcp", false)]
    [InlineData("udp", true)]
    public void TCP收发与UDP发送时daddr是远端(string proto, bool send)
    {
        var o = NetOrientation.Orient(proto, send, A, 1, B, 2);
        Assert.Equal(B, o.RemoteAddr);
        Assert.Equal(2, o.RemotePort);
    }

    [Fact]
    public void UDP接收时saddr是远端()
    {
        var o = NetOrientation.Orient("udp", false, A, 1, B, 2);
        Assert.Equal(A, o.RemoteAddr);
        Assert.Equal(1, o.RemotePort);
        Assert.Equal(2, o.LocalPort);
    }
}

public class ComparerTests
{
    private static readonly DateTime T0 = new(2026, 12, 2, 8, 0, 0, DateTimeKind.Utc);
    private static readonly DateTime PStart = T0.AddMinutes(-1);
    private static readonly RunInfo Run = new("etw", T0, "Windows", "26H2", "b", 10, "k", "4.0.2", true, new());

    private static TruthSend Send(int pid, string role, string tag, long bytes, int port = 6000, int local = 50000) =>
        new("tcp4", role, tag, pid, PStart, "tcp", "127.0.0.1", local, "127.0.0.1", port, bytes, T0, T0.AddSeconds(5));

    private static WindowRow Row(int pid, bool tracked, long sent, int port = 6000, DateTime? create = null, long recv = 0, string? remote = null) =>
        new(T0, T0.AddSeconds(10), $"b:{pid}:x", pid, create ?? PStart, "TestSender.exe", tracked ? "cmd" : null, tracked,
            "tcp", remote ?? $"127.0.0.1:{port}", sent, recv, 1);

    private static List<HealthRow> Healthy(bool gap = false) => new() { new(T0, T0.AddSeconds(10), "etw", 0, 0, 0, gap) };

    // 真实采集每个时间窗都有健康行；测试只写关心的窗口时，用它补齐中间的正常窗口（比对要求健康记录连续覆盖）。
    private static List<HealthRow> FillHealthy(List<HealthRow> health, int windows)
    {
        for (var i = 0; i < windows; i++)
            if (!health.Any(h => h.WindowStart == T0.AddSeconds(10 * i)))
                health.Add(new(T0.AddSeconds(10 * i), T0.AddSeconds(10 * (i + 1)), "etw", 0, 0, 0, false));
        health.Sort((a, b) => a.WindowStart.CompareTo(b.WindowStart));
        return health;
    }

    private static ReceiverCount Count(long bytes = 1000, int listen = 6000, int sender = 50000, string proto = "tcp") =>
        new(proto, listen, "127.0.0.1", sender, bytes);

    private static ReceiverContent Receiver(params ReceiverCount[] counts) => new() { Pid = 9, ProcessStartUtc = PStart, Counts = counts.ToList() };

    private static WindowRow AtWindow(WindowRow row, int offset) => row with
    {
        WindowStart = T0.AddSeconds(10 * offset), WindowEnd = T0.AddSeconds(10 * (offset + 1)),
    };

    private static WindowRow ReceiverRow(long bytes = 1000) => Row(9, false, 0, recv: bytes, remote: "127.0.0.1:50000");

    private static ExpectedScenario Expected(TruthSend s) => new(s.Role, s.Scenario, s.Tag);

    private static PhaseInput Input(List<TruthSend> sends, List<WindowRow> rows, List<HealthRow>? health = null, ReceiverContent? recv = null)
    {
        var end = sends.Max(s => s.EndUtc);
        var window = TimeSpan.FromSeconds(Run.WindowSeconds);
        // 采集器在最后一个场景所在窗口结束前一刻停止：停止时会写出停止时刻所在的窗口，所以只需要这一个窗口的健康行
        var stopped = WindowAggregator.Floor(end.AddTicks(-1), window) + window - TimeSpan.FromTicks(1);
        return new("etw", sends, new(), new(), new(), recv, rows, health ?? Healthy(), new(), new(),
            Run, sends.Select(Expected).ToList(), stopped);
    }

    private static void WritePhase(DirectoryInfo root, PhaseInput input)
    {
        var truth = root.CreateSubdirectory("truth").FullName;
        var collector = root.CreateSubdirectory("collector").FullName;
        Json.WriteFile(Path.Combine(truth, "receiver.json"), input.Receiver);
        Json.WriteFile(Path.Combine(truth, "truth-1.json"), new TruthContent { Sends = input.Sends });
        Json.WriteFile(Path.Combine(truth, "expected.json"), input.Expected);
        Json.WriteFile(Path.Combine(collector, "run.json"), input.Run);
        Json.WriteFile(Path.Combine(collector, "stopped.json"), input.StoppedUtc);
        using var windows = new JsonlWriter(Path.Combine(collector, "windows.jsonl"));
        foreach (var row in input.Windows) windows.Write(row);
        using var health = new JsonlWriter(Path.Combine(collector, "health.jsonl"));
        foreach (var row in input.Health) health.Write(row);
    }

    [Fact]
    public void 归属正确字节一致时通过()
    {
        var r = P1aComparer.Compare(Input(new() { Send(1, "tracked", "main", 1000) },
            new() { Row(1, true, 1000), ReceiverRow() }, recv: Receiver(Count())));
        Assert.True(r.Passed, string.Join("\n", r.Failures));
        Assert.Equal(P1aComparer.Pass, r.Sends[0].Verdict);
    }

    [Theory]
    [InlineData("receiver.json", null)]
    [InlineData("receiver.json", "")]
    [InlineData("receiver.json", "{\"counts\":[]}")]
    [InlineData("health.jsonl", null)]
    [InlineData("health.jsonl", "  \r\n")]
    [InlineData("expected.json", null)]
    [InlineData("expected.json", "[]")]
    [InlineData("stopped.json", null)]
    [InlineData("stopped.json", "  \r\n")]
    public void ETW缺少必要输入时仍生成失败报告(string name, string? contents)
    {
        var root = Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, Guid.NewGuid().ToString("N")));
        try
        {
            WritePhase(root, Input(new() { Send(1, "tracked", "main", 1000) },
                new() { Row(1, true, 1000), ReceiverRow() }, recv: Receiver(Count())));
            Assert.True(P1aComparer.Compare(PhaseInput.Load("etw", root.FullName)).Passed);

            // 旧版不读取 expected.json 或 stopped.json，其他输入完整时会通过。
            var folder = name is "health.jsonl" or "stopped.json" ? "collector" : "truth";
            var affected = Path.Combine(root.FullName, folder, name);
            if (contents is null) File.Delete(affected);
            else File.WriteAllText(affected, contents);
            var report = P1aComparer.Compare(PhaseInput.Load("etw", root.FullName));

            Assert.False(report.Passed);
            Assert.Contains(name, Assert.Single(report.Failures));
            Assert.Contains(name, P1aComparer.RenderMarkdown(new[] { report }));
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task 比对程序在ETW通过但EStats失败时返回非零并分别报告阶段()
    {
        var root = Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, Guid.NewGuid().ToString("N")));
        try
        {
            var input = Input(new() { Send(1, "tracked", "main", 1000) },
                new() { Row(1, true, 1000), ReceiverRow() }, recv: Receiver(Count()));
            var etw = root.CreateSubdirectory("etw");
            var estats = root.CreateSubdirectory("estats");
            WritePhase(etw, input);
            WritePhase(estats, input with
            {
                Mode = "estats",
                Health = new() { new(T0, T0.AddSeconds(10), "estats", null, null, 1, false) },
                Run = input.Run! with { Mode = "estats" },
            });
            var exe = Path.Combine(AppContext.BaseDirectory, "Compare.exe");
            var start = new ProcessStartInfo(exe)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                ArgumentList = { "--phase", $"etw={etw.FullName}", "--phase", $"estats={estats.FullName}", "--out", root.FullName },
            };
            using var process = Process.Start(start)!;
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            await process.WaitForExitAsync(timeout.Token);

            // 旧版只读取 ETW 的 Passed，EStats 已失败时仍返回退出码 0。
            Assert.Equal(4, process.ExitCode);
            var md = File.ReadAllText(Path.Combine(root.FullName, "p1a-report.md"));
            Assert.Contains("**总判定：未通过**", md);
            Assert.Contains("- ETW：通过", md);
            Assert.Contains("- EStats：未通过", md);
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData("noise", "tcp4", "main")]
    [InlineData("tracked", "tcp4", "gap")]
    [InlineData("tracked", "dns", "main")]
    [InlineData("tracked", "file", "main")]
    [InlineData("child", "tcp4", "child")]
    public void 缺少预期场景的真值或跳过记录时失败(string role, string scenario, string tag)
    {
        var send = Send(1, "tracked", "main", 1000);
        var input = Input(new() { send }, new() { Row(1, true, 1000), ReceiverRow() }, recv: Receiver(Count()));
        Assert.True(P1aComparer.Compare(input).Passed);
        var report = P1aComparer.Compare(input with { Expected = new() { Expected(send), new(role, scenario, tag) } });

        // 旧版只检查已有真值，主场景通过时会放过整段消失的其他场景。
        Assert.False(report.Passed);
        Assert.Contains($"场景 {role}/{scenario}/{tag} 缺少真值或跳过记录", Assert.Single(report.Failures));
    }

    [Fact]
    public void 中断发送的跳过记录从独立目录取得标签且阶段仍失败()
    {
        var root = Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, Guid.NewGuid().ToString("N")));
        try
        {
            var send = Send(1, "tracked", "main", 1000);
            var input = Input(new() { send }, new() { Row(1, true, 1000), ReceiverRow() }, recv: Receiver(Count()));
            WritePhase(root, input with { Expected = new() { Expected(send), new("tracked", "tcp4", "gap") } });
            var gap = root.CreateSubdirectory(Path.Combine("truth", "gap"));
            Json.WriteFile(Path.Combine(gap.FullName, "truth-2.json"), new TruthContent
            {
                Skipped = new() { new(2, "tracked", "tcp4", "发送异常", T0.AddSeconds(6)) },
            });

            // 旧版不读中断真值子目录，也没有清单，主场景正常时会通过。
            var report = P1aComparer.Compare(PhaseInput.Load("etw", root.FullName));
            Assert.False(report.Passed);
            Assert.Contains("tracked/tcp4/gap 未能运行", Assert.Single(report.Failures));
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }

    [Fact]
    public void 脚本记录发送方退出异常时即使真值完整阶段也失败()
    {
        var root = Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, Guid.NewGuid().ToString("N")));
        try
        {
            WritePhase(root, Input(new() { Send(1, "tracked", "main", 1000) },
                new() { Row(1, true, 1000), ReceiverRow() }, recv: Receiver(Count())));
            File.WriteAllText(Path.Combine(root.FullName, "truth", "phase-error.txt"), "无关发送方失败（退出码 1）");

            // 旧版不把脚本发现的退出异常纳入阶段报告，有完整真值就会通过。
            var report = P1aComparer.Compare(PhaseInput.Load("etw", root.FullName));
            Assert.False(report.Passed);
            Assert.Contains("无关发送方失败", Assert.Single(report.Failures));
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData(null, "没有对应缺测记录", false)]
    [InlineData("127.0.0.1:50001", "没有对应缺测记录", false)]
    [InlineData("127.0.0.1:50000", "缺测(全部)", true)]
    public void 降级模式长连接完全无采集时须有本连接的缺测记录(string? gapLocal, string verdict, bool passed)
    {
        var input = Input(new() { Send(1, "tracked", "main", 1000) }, new(), recv: Receiver(Count())) with { Mode = "estats" };
        if (gapLocal is not null)
            input.EStatsGaps.Add(new(T0.AddSeconds(1), "b:1:x", 1, "tcp", gapLocal, "127.0.0.1:6000", EStatsTracker.ReadFailed, null));

        // 旧版只要 EStats 没有分配到采集行就记缺测，即使没有对应记录也会通过。
        var report = P1aComparer.Compare(input);
        Assert.Equal(passed, report.Passed);
        Assert.Contains(verdict, Assert.Single(report.Sends).Verdict);
    }

    [Fact]
    public void 降级模式长连接有部分采集时其他连接的缺测不能解释偏差()
    {
        var input = Input(new() { Send(1, "tracked", "main", 1000) },
            new() { Row(1, true, 700) }, recv: Receiver(Count())) with { Mode = "estats" };
        var other = new EStatsGapRow(T0.AddSeconds(1), "b:1:x", 1, "tcp", "127.0.0.1:50001", "127.0.0.1:6000",
            EStatsTracker.ReadFailed, null);
        input.EStatsGaps.Add(other);

        // 旧版只按 PID、协议和目标端口找缺测，同一进程的另一条连接有记录也会通过。
        var report = P1aComparer.Compare(input);
        Assert.False(report.Passed);
        Assert.Contains("字节偏差", Assert.Single(report.Failures));
        input.EStatsGaps.Add(other with { Local = "127.0.0.1:50000" });
        report = P1aComparer.Compare(input);
        Assert.True(report.Passed);
        Assert.Equal("缺测(部分)", Assert.Single(report.Sends).Verdict);
    }

    [Fact]
    public void 健康记录覆盖到停止时刻所在窗口并检查其中的丢事件()
    {
        var health = FillHealthy(Healthy(), 2);
        var input = Input(new() { Send(1, "tracked", "main", 1000) },
            new() { Row(1, true, 1000), ReceiverRow() }, health, Receiver(Count())) with
        {
            StoppedUtc = T0.AddSeconds(31),
        };

        // 旧版只检查场景结束前的窗口，收尾段的 20–30 秒缺行仍会通过。
        var report = P1aComparer.Compare(input);
        Assert.False(report.Passed);
        Assert.Contains($"缺少时间窗 {T0.AddSeconds(20):O}", Assert.Single(report.Failures));

        // 停在第 31 秒时，采集器会把 30–40 秒这一窗也写出来。
        // 上一版只核对到第 30 秒，这最后一行整行丢失（连同其中的丢事件、查表失败）仍会通过。
        FillHealthy(health, 3);
        var tail = P1aComparer.Compare(input);
        Assert.False(tail.Passed);
        Assert.Contains($"缺少时间窗 {T0.AddSeconds(30):O}", Assert.Single(tail.Failures));

        FillHealthy(health, 4);
        Assert.True(P1aComparer.Compare(input).Passed);
        health[3] = health[3] with { EtwEventsLost = 1 };
        Assert.Contains("ETW 丢事件 1 个", Assert.Single(P1aComparer.Compare(input).Failures));
    }

    [Fact]
    public void 无关进程场景缺记录时进程归属行不能标可承诺()
    {
        // 子进程和一个无关进程场景都通过，但清单里的 noise/udp4 没留下任何记录。
        // 0d82caa 只看子进程，进程行仍写"子进程、无关进程归属均正确"并标"可承诺"。
        var tracked = Send(1, "tracked", "main", 1000);
        var child = Send(5, "child", "child", 1000, local: 50005);
        var noise = Send(2, "noise", "main", 1000, local: 50002);
        var rows = new List<WindowRow>
        {
            Row(1, true, 1000), Row(5, true, 1000), Row(2, false, 1000),
            ReceiverRow(), Row(9, false, 0, recv: 1000, remote: "127.0.0.1:50005"), Row(9, false, 0, recv: 1000, remote: "127.0.0.1:50002"),
        };
        var input = Input(new() { tracked, child, noise }, rows, recv: Receiver(Count(), Count(sender: 50005), Count(sender: 50002)));
        Assert.True(P1aComparer.Compare(input).Passed, string.Join("\n", P1aComparer.Compare(input).Failures));
        string ProcRow(PhaseReport r) => Assert.Single(P1aComparer.RenderAcceptanceTable(new[] { r }).Split('\n'),
            line => line.StartsWith("| Kernel-Process")).TrimEnd();
        Assert.EndsWith("| 可承诺 |", ProcRow(P1aComparer.Compare(input)));

        var report = P1aComparer.Compare(input with { Expected = input.Expected!.Append(new("noise", "udp4", "main")).ToList() });
        Assert.False(report.Passed);
        Assert.EndsWith("| 未测到 |", ProcRow(report));
    }

    [Fact]
    public void 暂停场景缺记录时TCP行与显式跳过同样标未测到()
    {
        // 清单要求 tracked/tcp4/gap，但它既没有真值也没有跳过记录；正常 tcp4 通过。
        // 0d82caa 把缺失的 gap 排除在协议判定外，TCP 行仍标"可承诺"，而显式跳过同一场景时却标"未测到"。
        var tcp4 = Send(1, "tracked", "main", 1000);
        var input = Input(new() { tcp4 }, new() { Row(1, true, 1000), ReceiverRow() }, recv: Receiver(Count())) with
        {
            Expected = new() { Expected(tcp4), new("tracked", "tcp4", "gap") },
        };
        var report = P1aComparer.Compare(input);

        Assert.False(report.Passed);
        var row = Assert.Single(P1aComparer.RenderAcceptanceTable(new[] { report }).Split('\n'),
            line => line.StartsWith("| Kernel-Network TCP"));
        Assert.EndsWith("| 未测到 |", row.TrimEnd());
    }

    [Fact]
    public void 缺少清单要求的同协议场景时验收表不能标可承诺()
    {
        // 清单要求 tcp4 和 tcp6，但 tcp6 既没有真值也没有跳过记录；tcp4 本身通过。
        // 上一版阶段会判失败，但验收表只看现存的 tcp4，仍把整条 TCP v4/v6 标"可承诺"。
        var tcp4 = Send(1, "tracked", "main", 1000);
        var input = Input(new() { tcp4 }, new() { Row(1, true, 1000), ReceiverRow() }, recv: Receiver(Count())) with
        {
            Expected = new() { Expected(tcp4), new("tracked", "tcp6", "main") },
        };
        var report = P1aComparer.Compare(input);

        Assert.False(report.Passed);
        Assert.Contains(report.MissingExpected, e => e.Scenario == "tcp6");
        var row = Assert.Single(P1aComparer.RenderAcceptanceTable(new[] { report }).Split('\n'),
            line => line.StartsWith("| Kernel-Network TCP"));
        Assert.EndsWith("| 未测到 |", row.TrimEnd());
    }

    [Fact]
    public void 没有停止时间时拒绝验收()
    {
        var input = Input(new() { Send(1, "tracked", "main", 1000) },
            new() { Row(1, true, 1000), ReceiverRow() }, recv: Receiver(Count())) with { StoppedUtc = null };

        // 旧版没有检查停止时间，场景所在窗口有健康记录就会通过。
        var report = P1aComparer.Compare(input);
        Assert.False(report.Passed);
        Assert.Contains("stopped.json 缺失", Assert.Single(report.Failures));
    }

    [Theory]
    [InlineData("tcp", "udp")]
    [InlineData("udp", "tcp")]
    public void 接收失败的协议在验收表标待查(string failedProto, string passedProto)
    {
        var bad = Send(1, "tracked", "main", 1000) with { Proto = failedProto, Scenario = failedProto + "4" };
        var good = Send(1, "tracked", "main", 1000, port: 7000) with { Proto = passedProto, Scenario = passedProto + "4" };
        var report = P1aComparer.Compare(Input(new() { bad, good }, new()
        {
            Row(1, true, 1000) with { Proto = failedProto },
            Row(1, true, 1000, port: 7000) with { Proto = passedProto },
            ReceiverRow() with { Proto = passedProto },
        }, recv: Receiver(Count(proto: failedProto), Count(listen: 7000, proto: passedProto))));

        // 旧验收表只用发送 PASS 和接收真值存在判可承诺，放过了已判 FAIL 的接收方向。
        Assert.All(report.Sends, c => Assert.Equal(P1aComparer.Pass, c.Verdict));
        Assert.StartsWith("FAIL", Assert.Single(report.Recv, c => c.Proto == failedProto).Verdict);
        var table = P1aComparer.RenderAcceptanceTable(new[] { report }).Split('\n');
        string ProtocolRow(string proto) => Assert.Single(table, line => line.StartsWith($"| Kernel-Network {proto.ToUpperInvariant()}")).TrimEnd();
        Assert.EndsWith("| 待查 |", ProtocolRow(failedProto));
        Assert.EndsWith("| 可承诺 |", ProtocolRow(passedProto));
    }

    [Fact]
    public void TCP表查询失败在没有已知连接时仍标记当前EStats窗口并判失败()
    {
        var health = new HealthTracker(TimeSpan.FromSeconds(10), T0, "estats");
        var tracker = new EStatsTracker(health);
        var poll = tracker.Poll(T0.AddSeconds(10), new Dictionary<ConnKey, int>(), _ => 0, _ => null,
            new Dictionary<AddressFamily, uint> { [AddressFamily.InterNetworkV6] = 5 });
        var rows = health.Flush(T0.AddSeconds(30));
        var input = Input(new() { Send(1, "tracked", "main", 1000) },
            new() { Row(1, true, 1000) }, rows, Receiver(Count())) with
        {
            Mode = "estats",
            // 停在 30 秒窗口边界前一刻：采集器只会写到 20–30 秒这一窗，与上面 Flush 出的健康行一致
            StoppedUtc = T0.AddSeconds(30).AddTicks(-1),
        };

        // 旧版只为已知连接记缺测，这次失败没有健康痕迹，阶段会通过。
        Assert.Empty(poll.Gaps);
        Assert.False(rows[0].CollectorGap);
        Assert.True(rows[1].CollectorGap);
        Assert.Equal("TCP 表查询失败：IPv6，错误码 5", rows[1].GapReason);
        Assert.False(rows[2].CollectorGap);
        var report = P1aComparer.Compare(input);
        Assert.False(report.Passed);
        Assert.Contains(rows[1].GapReason!, Assert.Single(report.Failures));
    }

    [Fact]
    public void 字节偏差超过容差判失败()
    {
        var r = P1aComparer.Compare(Input(new() { Send(1, "tracked", "main", 1000) },
            new() { Row(1, true, 900), ReceiverRow() }, recv: Receiver(Count())));
        Assert.False(r.Passed);
        Assert.StartsWith("FAIL", r.Sends[0].Verdict);
    }

    [Fact]
    public void 无关进程的字节记到别的PID上算错归()
    {
        var sends = new List<TruthSend> { Send(1, "tracked", "main", 1000), Send(2, "noise", "main", 500) };
        var rows = new List<WindowRow> { Row(1, true, 1000), Row(2, false, 300), Row(3, true, 200) };
        var r = P1aComparer.Compare(Input(sends, rows));
        var m = Assert.Single(r.Misattributed);
        Assert.Equal(3, m.Pid);
        Assert.False(r.Passed);
    }

    [Fact]
    public void 无目标时代理清单不改变回环报告()
    {
        var proxy = Row(3, false, 1000) with { Exe = "verge-mihomo.exe" };
        var input = Input([Send(1, "tracked", "main", 1000)], [Row(1, true, 1000), ReceiverRow(), proxy], recv: Receiver(Count()));

        var baseline = P1aComparer.Compare(input);
        var report = P1aComparer.Compare(input, proxies: [proxy.Exe]);

        Assert.False(report.Passed);
        Assert.Equal(proxy.Pid, Assert.Single(report.Misattributed).Pid);
        Assert.Equal(P1aComparer.RenderMarkdown([baseline]), P1aComparer.RenderMarkdown([report]));
        Assert.Equal(JsonSerializer.Serialize(baseline, Json.Options), JsonSerializer.Serialize(report, Json.Options));
        Assert.Null(report.ProxyForwarding);
    }

    [Fact]
    public void 无关进程被标成跟踪判失败()
    {
        var r = P1aComparer.Compare(Input(new() { Send(2, "noise", "main", 500) }, new() { Row(2, true, 500) }));
        Assert.False(r.Sends[0].TrackedFlagOk);
        Assert.Contains("无关进程被标成跟踪", r.Sends[0].Verdict);
    }

    [Fact]
    public void 进程实例创建时间对不上判失败()
    {
        var r = P1aComparer.Compare(Input(new() { Send(1, "tracked", "main", 1000) }, new() { Row(1, true, 1000, create: PStart.AddHours(1)) }));
        Assert.False(r.Sends[0].InstanceOk);
        Assert.False(r.Passed);
    }

    [Fact]
    public void 人为中断只要求在健康记录里标出()
    {
        var gapSend = Send(1, "tracked", "gap", 1000);
        var receiver = Receiver(Count());
        Assert.True(P1aComparer.Compare(Input(new() { gapSend }, new(), Healthy(gap: true), receiver)).Passed);
        var r = P1aComparer.Compare(Input(new() { gapSend }, new(), Healthy(gap: false), receiver));
        Assert.False(r.Passed);
        Assert.Contains("缺口未标出", r.Sends[0].Verdict);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(null)]
    public void 中断场景横跨的每一个窗口都必须有缺口记录(bool? gap)
    {
        var send = Send(1, "tracked", "gap", 1000) with { StartUtc = T0.AddSeconds(8), EndUtc = T0.AddSeconds(12) };
        var health = Healthy(gap: true);
        if (gap.HasValue)
            health.Add(new HealthRow(T0.AddSeconds(10), T0.AddSeconds(20), "etw", 0, 0, 0, gap.Value));
        var input = Input(new() { send }, new(), health, Receiver(Count()));

        var report = P1aComparer.Compare(input);
        Assert.False(report.Passed);
        Assert.False(Assert.Single(report.Sends).InGap);
        // 缺第二个窗口的健康行时，"健康记录缺窗"也会同时报出，所以这里只要求包含缺口失败
        Assert.Contains(report.Failures, f => f.Contains("缺口未标出"));
        var complete = input with
        {
            Health = new() { health[0], new(T0.AddSeconds(10), T0.AddSeconds(20), "etw", 0, 0, 0, true) },
        };
        Assert.True(P1aComparer.Compare(complete).Passed);
    }

    [Theory]
    [InlineData(-2, false)]
    [InlineData(-1, true)]
    [InlineData(1, true)]
    [InlineData(2, false)]
    public void 发送字节只许使用相交窗口及前后各一窗(int offset, bool withinMargin)
    {
        var input = Input(new() { Send(1, "tracked", "main", 1000) },
            new() { AtWindow(Row(1, true, 1000), offset), ReceiverRow() }, recv: Receiver(Count()));
        var report = P1aComparer.Compare(input);

        Assert.Equal(withinMargin, report.Passed);
        Assert.Equal(withinMargin ? 1000 : 0, Assert.Single(report.Sends).ObservedBytes);
    }

    [Fact]
    public void 丢事件计入失败()
    {
        var health = new List<HealthRow> { new(T0, T0.AddSeconds(10), "etw", 5, 0, 0, false) };
        var r = P1aComparer.Compare(Input(new() { Send(1, "tracked", "main", 1000) }, new() { Row(1, true, 1000) }, health));
        Assert.False(r.Passed);
        Assert.Contains(r.Failures, f => f.Contains("丢事件"));
    }

    [Fact]
    public void ETW会话意外结束写进验收失败原因()
    {
        var health = Healthy(gap: true);
        health[0] = health[0] with { GapReason = "DNS-Client ETW 采集意外结束" };
        var input = Input(new() { Send(1, "tracked", "main", 1000) },
            new() { Row(1, true, 1000), ReceiverRow() }, health, Receiver(Count()));
        var report = P1aComparer.Compare(input);

        Assert.False(report.Passed);
        Assert.Contains("DNS-Client", Assert.Single(report.Failures));
    }

    [Fact]
    public void 接收方向检查_按发送端口找接收端进程的接收字节()
    {
        var recv = new ReceiverContent
        {
            Pid = 9, ProcessStartUtc = PStart,
            Counts = new() { new ReceiverCount("tcp", 6000, "127.0.0.1", 50000, 1000) },
        };
        var rows = new List<WindowRow> { Row(1, true, 1000), Row(9, false, 0, recv: 1000, remote: "127.0.0.1:50000") };
        var r = P1aComparer.Compare(Input(new() { Send(1, "tracked", "main", 1000) }, rows, recv: recv));
        Assert.Equal(P1aComparer.Pass, Assert.Single(r.Recv).Verdict);
        Assert.Equal(1000, r.Sends[0].ReceiverBytes);
        Assert.True(r.Passed, string.Join("\n", r.Failures));
    }

    [Fact]
    public void 单一监听端口的正常接收落在发送区间外的窗口时判失败()
    {
        // 791922e 在"同一源端点只对应一个监听端口且有正常发送"时，不看时间直接累计所有接收行，
        // 接收行挪到发送后第三个窗口仍算 1000/1000、阶段通过。
        var send = Send(1, "tracked", "main", 1000);
        var rows = new List<WindowRow> { Row(1, true, 1000), AtWindow(ReceiverRow(), 3) };
        var input = Input(new() { send }, rows, FillHealthy(Healthy(), 4), Receiver(Count())) with
        {
            StoppedUtc = T0.AddSeconds(40).AddTicks(-1),
        };
        var r = P1aComparer.Compare(input);

        Assert.False(r.Passed);
        Assert.StartsWith("FAIL", Assert.Single(r.Recv).Verdict);
        // 相邻一窗仍在容许范围内
        Assert.True(P1aComparer.Compare(input with { Windows = new() { Row(1, true, 1000), AtWindow(ReceiverRow(), 1) } }).Passed);
    }

    [Fact]
    public void 中断期间发出的数据不做接收方向检查()
    {
        var recv = new ReceiverContent { Pid = 9, ProcessStartUtc = PStart, Counts = new() { new ReceiverCount("tcp", 6000, "127.0.0.1", 50000, 1000) } };
        var r = P1aComparer.Compare(Input(new() { Send(1, "tracked", "gap", 1000) }, new(), Healthy(gap: true), recv));
        Assert.Equal("不检查(采集中断期间)", Assert.Single(r.Recv).Verdict);
        Assert.True(r.Passed, string.Join(Environment.NewLine, r.Failures));
    }

    [Fact]
    public void 同一发送端口的正常接收不能用其他监听端口的中断窗口补齐()
    {
        var main = Send(1, "tracked", "main", 1000);
        var gap = Send(2, "tracked", "gap", 1000, port: 7000) with { StartUtc = T0.AddSeconds(30), EndUtc = T0.AddSeconds(35) };
        var health = Healthy();
        health.Add(new(T0.AddSeconds(30), T0.AddSeconds(40), "etw", 0, 0, 0, true));
        FillHealthy(health, 4);
        var receiver = Receiver(Count(), Count(listen: 7000));
        var input = Input(new() { main, gap }, new() { Row(1, true, 1000), AtWindow(ReceiverRow(), 3) }, health, receiver);

        var report = P1aComparer.Compare(input);
        Assert.False(report.Passed);
        var mainCheck = Assert.Single(report.Recv, c => c.ListenPort == 6000);
        Assert.StartsWith("FAIL", mainCheck.Verdict);
        Assert.Equal(0, mainCheck.ObservedRecvBytes);
        Assert.Equal("不检查(采集中断期间)", Assert.Single(report.Recv, c => c.ListenPort == 7000).Verdict);

        input.Windows.Add(ReceiverRow());
        Assert.True(P1aComparer.Compare(input).Passed);
    }

    [Fact]
    public void 正常与中断复用完整端点时累计接收真值不能让正常场景免检()
    {
        var main = Send(1, "tracked", "main", 1000);
        var gap = Send(2, "tracked", "gap", 1000) with { StartUtc = T0.AddSeconds(30), EndUtc = T0.AddSeconds(35) };
        var health = Healthy();
        health.Add(new(T0.AddSeconds(30), T0.AddSeconds(40), "etw", 0, 0, 0, true));
        FillHealthy(health, 4);
        var input = Input(new() { main, gap }, new() { Row(1, true, 1000) }, health, Receiver(Count(bytes: 2000)));

        var report = P1aComparer.Compare(input);
        Assert.False(report.Passed);
        // 发送检查和接收方向检查各报一次，原因相同
        Assert.NotEmpty(report.Failures);
        Assert.All(report.Failures, f => Assert.Contains("缺少分时接收真值", f));
    }

    [Fact]
    public void 中断对应的同一端点在发送区间之外的接收字节不能免检()
    {
        var gap = Send(1, "tracked", "gap", 1000);
        var input = Input(new() { gap }, new() { AtWindow(ReceiverRow(), 3) }, Healthy(gap: true), Receiver(Count()));
        var report = P1aComparer.Compare(input);

        Assert.False(report.Passed);
        Assert.Contains("场景时间窗之外", Assert.Single(report.Failures));
    }

    [Fact]
    public void 降级模式下无关进程不采样算符合预期()
    {
        var input = Input(new() { Send(2, "noise", "main", 1000) }, new(), recv: Receiver(Count())) with { Mode = "estats", Health = new() { new(T0, T0.AddSeconds(10), "estats", null, null, 0, false) } };
        Assert.StartsWith(P1aComparer.Pass, P1aComparer.Compare(input).Sends[0].Verdict);
    }

    [Theory]
    [InlineData(false, 1000, 0, 6000)]
    [InlineData(true, 1000, 0, 6000)]
    [InlineData(false, 0, 1000, 9000)]
    public void 降级模式下噪声进程出现字节即失败(bool tracked, int sent, int recv, int port)
    {
        var input = Input(new() { Send(2, "noise", "main", 1000) }, new() { Row(2, tracked, sent, port, recv: recv) }, recv: Receiver(Count())) with { Mode = "estats" };
        var report = P1aComparer.Compare(input);

        Assert.False(report.Passed);
        Assert.Contains("采到了无关进程的字节", Assert.Single(report.Failures));
    }

    [Fact]
    public void 降级模式下短命子进程未采样符合轮询限制()
    {
        var input = Input(new() { Send(5, "child", "child", 1000) }, new(), recv: Receiver(Count())) with { Mode = "estats", Health = new() { new(T0, T0.AddSeconds(10), "estats", null, null, 0, false) } };
        var r = P1aComparer.Compare(input);
        Assert.Equal("PASS(短命子进程未采样，符合轮询限制)", r.Sends[0].Verdict);
        Assert.True(r.Passed, string.Join("\n", r.Failures));
    }

    [Theory]
    [InlineData("tcp", "Kernel-Network TCP")]
    [InlineData("udp", "Kernel-Network UDP")]
    public void 未能运行的场景使相应协议结论为未测到(string proto, string heading)
    {
        var scenario = $"{proto}6";
        var send = Send(1, "tracked", "main", 1000) with { Scenario = $"{proto}4", Proto = proto };
        var input = Input(new() { send }, new() { Row(1, true, 1000) with { Proto = proto }, ReceiverRow() with { Proto = proto } },
            recv: Receiver(Count(proto: proto))) with
        {
            Skipped = new() { new TruthSkipped(1, "tracked", scenario, "SocketException 10013", T0) },
        };
        var r = P1aComparer.Compare(input);
        Assert.False(r.Passed);
        Assert.Equal(P1aComparer.Pass, Assert.Single(r.Sends).Verdict);
        Assert.Contains(r.Failures, f => f.Contains(scenario) && f.Contains("未测到"));
        var row = Assert.Single(P1aComparer.RenderAcceptanceTable(new[] { r }).Split('\n'), line => line.StartsWith($"| {heading}"));
        Assert.Contains($"{scenario}/tracked: 未测到", row);
        Assert.EndsWith("| 未测到 |", row.TrimEnd());
    }

    [Fact]
    public void 每个正常场景都必须有自己的接收条目()
    {
        // 两次发送用不同的本地端口；接收真值里只有第一次的条目，第二次不能因为文件里"有别的条目"被放过
        var first = Send(1, "tracked", "main", 1000);
        var second = Send(1, "tracked", "main", 1000, local: 50001) with { Scenario = "udp4" };
        var rows = new List<WindowRow> { Row(1, true, 1000), Row(1, true, 1000), ReceiverRow() };
        var r = P1aComparer.Compare(Input(new() { first, second }, rows, recv: Receiver(Count())));

        Assert.False(r.Passed);
        Assert.Contains("缺少本场景的接收条目", r.Sends[1].Verdict);
    }

    [Fact]
    public void 健康记录中间缺窗判失败()
    {
        // 发送横跨 0–25 秒（三个窗口），健康记录缺了中间那个窗口
        var send = Send(1, "tracked", "main", 1000) with { EndUtc = T0.AddSeconds(25) };
        var health = new List<HealthRow>
        {
            new(T0, T0.AddSeconds(10), "etw", 0, 0, 0, false),
            new(T0.AddSeconds(20), T0.AddSeconds(30), "etw", 0, 0, 0, false),
        };
        var r = P1aComparer.Compare(Input(new() { send }, new() { Row(1, true, 1000), ReceiverRow() }, health, Receiver(Count())));

        Assert.False(r.Passed);
        Assert.Contains(r.Failures, f => f.Contains("health.jsonl 缺少时间窗"));
        Assert.True(P1aComparer.Compare(Input(new() { send }, new() { Row(1, true, 1000), ReceiverRow() },
            FillHealthy(health, 3), Receiver(Count()))).Passed);
    }

    [Fact]
    public void 一行采集字节不能被两个场景重复使用()
    {
        // 同 PID、同协议、同目的端口的两次等量发送落在同一窗口，但只采到一份字节
        var first = Send(1, "tracked", "main", 1000);
        var second = Send(1, "tracked", "main", 1000, local: 50001) with { Scenario = "tcp4b" };
        var rows = new List<WindowRow>
        {
            Row(1, true, 1000), ReceiverRow(),
            Row(9, false, 0, recv: 1000, remote: "127.0.0.1:50001"),
        };
        var r = P1aComparer.Compare(Input(new() { first, second }, rows, recv: Receiver(Count(), Count(sender: 50001))));

        Assert.False(r.Passed);
        Assert.Equal(1000, r.Sends.Sum(s => s.ObservedBytes));
        Assert.Contains(r.Sends, s => s.ObservedBytes == 0 && s.Verdict.StartsWith("FAIL"));
    }

    [Fact]
    public void 降级模式下噪声进程实例时间有偏差时出现字节仍判失败()
    {
        // 按 PID 认噪声进程，不要求创建时间精确吻合，也不限端口
        var row = Row(2, false, 1000, port: 9000, create: PStart.AddSeconds(30));
        var input = Input(new() { Send(2, "noise", "main", 1000) }, new() { row }, recv: Receiver(Count())) with { Mode = "estats" };
        var r = P1aComparer.Compare(input);

        Assert.False(r.Passed);
        Assert.Contains("采到了无关进程的字节", r.Sends[0].Verdict);
    }

    [Fact]
    public void 子进程场景被跳过或没有中断场景时验收表标未测到()
    {
        var input = Input(new() { Send(1, "tracked", "main", 1000) }, new() { Row(1, true, 1000), ReceiverRow() },
            recv: Receiver(Count())) with
        {
            Skipped = new() { new TruthSkipped(5, "child", "child", "启动失败", T0) },
        };
        var table = P1aComparer.RenderAcceptanceTable(new[] { P1aComparer.Compare(input) }).Split('\n');

        var proc = Assert.Single(table, line => line.StartsWith("| Kernel-Process"));
        Assert.EndsWith("| 未测到 |", proc.TrimEnd());
        var gap = Assert.Single(table, line => line.StartsWith("| 丢事件计数"));
        Assert.EndsWith("| 未测到 |", gap.TrimEnd());
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void 正常与中断共用源端点且落在同一窗口时按事件拆分接收字节(bool split, bool late)
    {
        // 正常发送到 6000、中断发送到 7000，源端点都是 127.0.0.1:50000，又落在同一个 10 秒窗口里。
        // 接收端聚合行只按源端点汇总（2000 字节），必须靠原始接收事件的本地端口拆开，不能整行剔除。
        var main = Send(1, "tracked", "main", 1000) with { EndUtc = T0.AddSeconds(3) };
        var gap = Send(1, "tracked", "gap", 1000, port: 7000) with { StartUtc = T0.AddSeconds(6), EndUtc = T0.AddSeconds(8) };
        EventRecord Recv(int listen) => new()
        {
            Utc = T0.AddSeconds(listen == 6000 ? 2 : 7), Type = "net", Proc = "b:9:x", Pid = 9, Proto = "tcp",
            Direction = "recv", Local = $"127.0.0.1:{listen}", Remote = "127.0.0.1:50000", Bytes = 1000,
        };
        var rows = split
            ? new List<WindowRow> { Row(1, true, 600), Row(1, true, 400) with { Late = late },
                ReceiverRow(1000), ReceiverRow(1000) with { Late = late } }
            : new List<WindowRow> { Row(1, true, 1000), ReceiverRow(2000) };
        var input = Input(new() { main, gap }, rows, Healthy(gap: true), Receiver(Count(), Count(listen: 7000))) with
        {
            Events = new() { Recv(6000), Recv(7000) },
        };

        var report = P1aComparer.Compare(input);
        Assert.Equal(1000, Assert.Single(report.Sends, s => s.Tag == "main").ObservedBytes);
        var mainCheck = Assert.Single(report.Recv, c => c.ListenPort == 6000);
        Assert.Equal(1000, mainCheck.ObservedRecvBytes);
        Assert.Equal(P1aComparer.Pass, mainCheck.Verdict);

        // 没有原始事件可拆时，不能猜，要明确判失败
        var withoutEvents = P1aComparer.Compare(input with { Events = new() });
        Assert.StartsWith("FAIL", Assert.Single(withoutEvents.Recv, c => c.ListenPort == 6000).Verdict);
    }

    [Fact]
    public void 报告包含验收表草稿()
    {
        var r = P1aComparer.Compare(Input(new() { Send(1, "tracked", "main", 1000) }, new() { Row(1, true, 1000) }));
        var md = P1aComparer.RenderMarkdown(new[] { r });
        Assert.Contains("数据源验收表（实测草稿）", md);
        Assert.Contains("Kernel-Network TCP v4/v6", md);
    }

    [Fact]
    public void 文件路径按去掉盘符后的后缀比较()
    {
        Assert.Equal(@"\work\repo\f.bin", P1aComparer.PathSuffix(@"D:\work\repo\f.bin"));
        Assert.EndsWith(P1aComparer.PathSuffix(@"D:\work\repo\f.bin"), @"\Device\HarddiskVolume3\work\repo\f.bin");
    }
}
