using System.Net;
using System.Net.Sockets;
using AiUploadMonitor.Collector;
using AiUploadMonitor.Core;

namespace AiUploadMonitor.Tests;

public sealed class CollectorPrivacyTests
{
    private static readonly DateTime Start = new(2026, 12, 8, 0, 0, 0, DateTimeKind.Utc);
    private const int Noise = 1_000_001, Proxy = 1_000_002, Tool = 1_000_003, Child = 1_000_004,
        Code = 1_000_005, InheritedProxy = 1_000_006;
    private const string TrackName = "acceptance.exe";
    private static readonly IPAddress External = IPAddress.Parse("192.0.2.10");

    private static Options MakeOptions(string output, string mode, bool recordUntracked)
    {
        string[] args = ["--out", output, "--mode", mode, "--no-proxy", "--track-name", TrackName,
            "--config", Path.Combine(AppContext.BaseDirectory, "tools.json")];
        return Options.Parse(recordUntracked ? [.. args, "--record-untracked"] : args);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void EtwWritesOnlyEligibleRowsUnlessAcceptanceOptsIn(bool recordUntracked)
    {
        var output = Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, Guid.NewGuid().ToString("N")));
        try
        {
            using (var pipeline = new Pipeline(MakeOptions(output.FullName, "etw", recordUntracked), Start, "testboot"))
            {
                var etw = new EtwCollector(pipeline);
                etw.Handle(new EtwCollector.ProcStart(Start, Noise, 0, "unrelated.exe", null, "Start", 0));
                etw.Handle(new EtwCollector.ProcStart(Start, Proxy, 0, "VERGE-MIHOMO.EXE", null, "Start", 0));
                etw.Handle(new EtwCollector.ProcStart(Start.AddSeconds(1), Tool, Noise, TrackName, null, "Start", 0));
                etw.Handle(new EtwCollector.ProcStart(Start.AddSeconds(2), Child, Tool, "child.exe", null, "Start", 0));
                etw.Handle(new EtwCollector.ProcStart(Start, Code, 0, "Code.exe", null, "Start", 0));
                etw.Handle(new EtwCollector.ProcStart(Start.AddSeconds(2), InheritedProxy, Code, "mihomo.exe", null, "Start", 0));
                Assert.Equal(pipeline.Table.Resolve(Noise, Start).Key, pipeline.Table.Resolve(Tool, Start.AddSeconds(1)).ParentKey);
                Assert.Equal("name:" + TrackName, pipeline.Table.Resolve(Child, Start.AddSeconds(2)).Tool);

                var observed = Start.AddSeconds(3);
                var inheritedProxy = pipeline.Table.Resolve(InheritedProxy, observed);
                Assert.True(inheritedProxy.Tracked);
                Assert.Equal(pipeline.Table.Resolve(Code, observed).Key, inheritedProxy.ParentKey);
                Assert.Equal("VS Code（宿主）", inheritedProxy.Tool);
                foreach (var pid in new[] { Noise, Proxy, Tool, Child, Code, InheritedProxy })
                {
                    etw.Handle(new EtwCollector.Net(observed, pid, "tcp", true, IPAddress.Loopback, 50100,
                        External, 443, 10, "Send", 0, false));
                    etw.Handle(new EtwCollector.Net(observed, pid, "tcp", false, IPAddress.Loopback, 17890,
                        IPAddress.Loopback, 50100, 10, "Recv", 0, false));
                    if (pid == InheritedProxy)
                    {
                        etw.Handle(new EtwCollector.Net(observed, pid, "tcp", false, IPAddress.Parse("127.0.0.2"), 17890,
                            IPAddress.Loopback, 50100, 7, "Recv", 0, false));
                        etw.Handle(new EtwCollector.Net(observed, pid, "tcp", true, IPAddress.Loopback, 50100,
                            External, 443, 10, "Retransmit", 0, true));
                    }
                    etw.Handle(new EtwCollector.Dns(observed, pid, 3008, 0, "Query",
                        new() { ["QueryName"] = "example.test" }));
                    etw.Handle(new EtwCollector.FileEv(observed, pid, "file_read", "example.txt", 1, 0, 42, "Read", 0));
                    etw.Handle(new EtwCollector.ProcStop(observed.AddSeconds(1), pid, "Stop", 0));
                }
                pipeline.Health.AddQueueDropped(observed, 3);
                pipeline.FlushDue(Start.AddSeconds(20));
                etw.Handle(new EtwCollector.Net(observed, Noise, "tcp", true, IPAddress.Loopback, 50100,
                    External, 443, 5, "Send", 0, false));
                pipeline.FlushAll(Start.AddSeconds(21));
                pipeline.WriteRunInfo(null, []);
            }

            var windows = Json.ReadJsonl<WindowRow>(Path.Combine(output.FullName, "windows.jsonl")).ToList();
            var events = Json.ReadJsonl<EventRecord>(Path.Combine(output.FullName, "events.jsonl")).ToLookup(row => row.Pid);
            Assert.Equal(recordUntracked, Json.ReadFile<RunInfo>(Path.Combine(output.FullName, "run.json"))!.RecordUntracked);
            Assert.Equal(3, Json.ReadJsonl<HealthRow>(Path.Combine(output.FullName, "health.jsonl")).Sum(row => row.QueueDropped));
            Assert.Equal(recordUntracked ? [Noise, Proxy, Tool, Child, Code, InheritedProxy] : new[] { Proxy, Tool, Child, Code, InheritedProxy },
                windows.Select(row => row.Pid).Distinct().Order());
            Assert.Equal(recordUntracked, windows.Any(row => row.Pid == Noise && row.Late));
            Assert.Equal(recordUntracked ? ["dns", "net"] : Array.Empty<string>(),
                events[Noise].Select(row => row.Type).Order());
            // 代理进程只保留窗口汇总行；逐包事件与 DNS 只在 --record-untracked 时随其他未跟踪进程一起恢复
            Assert.Equal(recordUntracked, events[Proxy].Any());
            Assert.All(events[Proxy], row => Assert.False(row.Tracked));
            Assert.All(windows.Where(row => row.Pid == Proxy), row => Assert.False(row.Tracked));
            Assert.Equal(recordUntracked ? ["dns", "net", "net", "net", "process_start", "process_stop", "tcp_retransmit"] : Array.Empty<string>(),
                events[InheritedProxy].Select(row => row.Type).Order());
            var listener = Assert.Single(windows, row => row.Pid == InheritedProxy && row.Remote == "127.0.0.1:50100");
            Assert.Equal((true, "VS Code（宿主）", (int?)17890, 17L),
                (listener.Tracked, listener.Tool, listener.LocalPort, listener.RecvBytes));
            Assert.NotNull(listener.LocalRecvAddresses);
            Assert.Equal(["127.0.0.1", "127.0.0.2"], listener.LocalRecvAddresses);
            Assert.All(windows.Where(row => row.RecvBytes == 0 || row.Pid is not (Proxy or InheritedProxy)),
                row => Assert.Null(row.LocalRecvAddresses));
            foreach (var pid in new[] { Tool, Child, Code })
            {
                Assert.Equal(["dns", "file_read", "net", "net", "process_start", "process_stop"],
                    events[pid].Select(row => row.Type).Order());
                Assert.All(events[pid], row => Assert.True(row.Tracked));
                Assert.All(windows.Where(row => row.Pid == pid), row => Assert.True(row.Tracked));
            }
        }
        finally { output.Delete(recursive: true); }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void EStatsSkipsProxyDescendantsByDefaultAndRecordsTrackedGapsAfterExit(bool recordUntracked)
    {
        var output = Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, Guid.NewGuid().ToString("N")));
        int[] expected = recordUntracked ? [Code, InheritedProxy] : [Code];
        try
        {
            using (var pipeline = new Pipeline(MakeOptions(output.FullName, "estats", recordUntracked), Start, "testboot"))
            {
                foreach (var (pid, exe) in new[] { (Noise, "unrelated.exe"), (Proxy, "verge-mihomo.exe"), (Code, "Code.exe") })
                    pipeline.OnProcessStart(pid, 0, Start, exe, null, ProcessStartSource.Snapshot);
                var inheritedProxy = pipeline.OnProcessStart(InheritedProxy, Code, Start.AddSeconds(1), "mihomo.exe",
                    null, ProcessStartSource.Snapshot);
                Assert.True(inheritedProxy.Tracked);

                var collector = new EStatsCollector(pipeline);
                var connections = new[] { Noise, Proxy, Code, InheritedProxy }.Select(pid => new Native.TcpConn
                {
                    Pid = pid, Local = IPAddress.Loopback, LocalPort = 50100, Remote = External, RemotePort = 443, State = 5,
                }).ToArray();
                var tableErrors = new Dictionary<AddressFamily, uint>();
                var enabled = new List<int>();
                uint Enable(Native.TcpConn c) { enabled.Add(c.Pid); return 0; }
                var read = new HashSet<int>();
                (ulong Out, ulong In) Read(Native.TcpConn c, ulong sent) { read.Add(c.Pid); return (sent, 0UL); }
                collector.PollConnections(Start.AddSeconds(1), connections, tableErrors, Enable, c => Read(c, 100UL));
                collector.PollConnections(Start.AddSeconds(2), connections, tableErrors, Enable, c => Read(c, 200UL));
                pipeline.OnProcessStop(InheritedProxy, Start.AddSeconds(3));
                pipeline.OnProcessStop(Code, Start.AddSeconds(3));
                collector.PollConnections(Start.AddSeconds(6), [], tableErrors, Enable, c => Read(c, 0UL));
                pipeline.FlushAll(Start.AddSeconds(7));
                Assert.Equal(expected, enabled);
                Assert.Equal(expected, read.Order());
            }

            var windows = Json.ReadJsonl<WindowRow>(Path.Combine(output.FullName, "windows.jsonl")).OrderBy(row => row.Pid).ToList();
            Assert.Equal(expected, windows.Select(row => row.Pid));
            Assert.All(windows, row => Assert.True(row.Tracked));
            var gaps = Json.ReadJsonl<EStatsGapRow>(Path.Combine(output.FullName, "estats_gaps.jsonl")).ToLookup(row => row.Pid);
            Assert.Equal(expected, gaps.Select(group => group.Key));
            foreach (var pid in expected)
                Assert.Equal([EStatsTracker.EnabledAfterStart, EStatsTracker.ClosedBetweenSamples], gaps[pid].Select(row => row.Reason));
        }
        finally { output.Delete(recursive: true); }
    }
}
