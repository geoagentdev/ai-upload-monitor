using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using AiUploadMonitor.Collector;
using AiUploadMonitor.Core;

namespace AiUploadMonitor.Tests;

public sealed class ProxyTests
{
    private static readonly DateTime T0 = new(2026, 12, 8, 4, 0, 0, DateTimeKind.Utc);
    private const string Connections = """
        {
          "connections": [
            {
              "id": "tracked-1",
              "start": "2026-12-08T11:59:57.123+08:00",
              "upload": 12,
              "download": 34,
              "chains": ["SYNTHETIC_CHAIN"],
              "rule": "Domain",
              "rulePayload": "example.com",
              "providerChains": ["SYNTHETIC_PROVIDER"],
              "metadata": {
                "process": "codex.exe",
                "processPath": "C:\\Apps\\CODEX.EXE",
                "type": "HTTPS",
                "network": "tcp",
                "sourceIP": "127.0.0.1",
                "sourcePort": "51500",
                "inboundPort": 7890,
                "destinationIP": "192.0.2.20",
                "destinationPort": "443",
                "host": "example.com",
                "sniffHost": "sniff.example.com"
              }
            },
            {
              "id": "browser",
              "start": "2026-12-08T11:59:58+08:00",
              "metadata": {"process": "codex.exe", "processPath": "C:\\Apps\\chrome.exe", "host": "private.example.net"}
            },
            {
              "id": "generic-node",
              "metadata": {"process": "node.exe", "host": "private.example.org"}
            }
          ],
          "downloadTotal": 34,
          "uploadTotal": 12,
          "memory": 123
        }
        """;

    private static ProxyConnectionTracker Tracker() =>
        new(ToolRules.Load(Path.Combine(AppContext.BaseDirectory, "tools.json"), [], []));

    [Fact]
    public void 快照只输出可验证的工具及选定代理字段()
    {
        var (rows, presence) = Tracker().Observe(Connections, T0);
        var row = Assert.Single(rows);
        Assert.Equal(T0, presence.Utc);
        Assert.Equal(new[] { "tracked-1" }, presence.ActiveIds);
        Assert.Equal(("tracked-1", "Codex CLI", @"C:\Apps\CODEX.EXE"), (row.Id, row.Tool, row.Exe));
        Assert.Equal(T0.AddMilliseconds(-2877), row.StartUtc);
        Assert.Equal(DateTimeKind.Utc, row.StartUtc.Kind);
        Assert.Equal(("127.0.0.1", 51500, 7890), (row.SourceIp, row.SourcePort, row.InboundPort));
        Assert.Equal(("192.0.2.20", 443), (row.DestinationIp, row.DestinationPort));
        Assert.Equal(("example.com", "sniff.example.com"), (row.Host, row.SniffHost));
        Assert.False(row.Closed);
        var json = JsonSerializer.Serialize(row, Json.Options);
        foreach (var field in new[] { "chains", "rule", "rule_payload", "provider_chains", "private.example" })
            Assert.DoesNotContain(field, json);
    }

    [Fact]
    public void 快照按连接编号去重并在消失时写入最后计数()
    {
        var tracker = Tracker();
        Assert.Single(tracker.Observe(Connections, T0).Rows);
        var updated = Connections.Replace("\"upload\": 12", "\"upload\": 56").Replace(
            "\"download\": 34", "\"download\": 78").Replace("\"processPath\": \"C:\\\\Apps\\\\CODEX.EXE\",", "");
        var (updates, presence) = tracker.Observe(updated, T0.AddSeconds(1));
        Assert.Empty(updates);
        Assert.Equal(T0.AddSeconds(1), presence.Utc);
        Assert.Equal(new[] { "tracked-1" }, presence.ActiveIds);
        Assert.Empty(tracker.Observe("""
            {"connections":[{"id":"tracked-1","upload":57,"download":79,
                             "metadata":{"process":"browser.exe","host":"private.example.net"}}]}
            """, T0.AddSeconds(2)).Rows);
        Assert.Throws<JsonException>(() => tracker.Observe("{}", T0.AddSeconds(3)));
        var (closed, recovered) = tracker.Observe("""{"connections":null}""", T0.AddSeconds(12));
        var close = Assert.Single(closed);
        Assert.Equal(("tracked-1", "codex.exe", 57L, 79L, true), (close.Id, close.Exe, close.Upload, close.Download, close.Closed));
        Assert.Equal("example.com", close.Host);
        Assert.Equal(T0.AddSeconds(2), close.LastSeenUtc);
        Assert.Equal(T0.AddSeconds(12), close.Utc);
        Assert.False(close.OpenAtStop);
        Assert.Empty(recovered.ActiveIds);
        Assert.Empty(tracker.Observe("""{"connections":[]}""", T0.AddSeconds(13)).Rows);
        Assert.Empty(tracker.Observe(Connections, T0.AddSeconds(14)).Presence.ActiveIds);
        Assert.Empty(tracker.Finish(T0.AddSeconds(15)));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [SupportedOSPlatform("windows")]
    public async Task 管线从缺失的假管道恢复并只写配置里的工具(bool chunked)
    {
        var prefix = "test-mihomo-" + Guid.NewGuid().ToString("N") + "-";
        var output = Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, prefix + "output"));
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var options = Options.Parse(["--out", output.FullName, "--config",
                Path.Combine(AppContext.BaseDirectory, "tools.json"), "--track-name", "chrome.exe",
                "--metadata-only", "--proxy-poll-ms", "50"]);
            var healthPath = Path.Combine(output.FullName, "health.jsonl");
            var proxyPath = Path.Combine(output.FullName, "proxy.jsonl");
            using (var pipeline = new Pipeline(options, DateTime.UtcNow, "testboot", mihomoPipePrefix: prefix))
            {
                var chrome = pipeline.OnProcessStart(Environment.ProcessId + 1, 0, DateTime.UtcNow,
                    @"C:\Apps\chrome.exe", null, ProcessStartSource.Snapshot);
                Assert.True(chrome.Tracked);
                await WaitForHealth(healthPath, "代理记录不可用", timeout.Token);
                Assert.False(File.Exists(proxyPath));

                using var server = CreateFakePipe(prefix + "server");
                await ReplyToPoll(server, chunked, timeout.Token);
                await WaitForHealth(healthPath, "代理记录可用", timeout.Token);
                pipeline.FlushAll(DateTime.UtcNow);
            }

            var proxyHealth = Json.ReadJsonl<HealthRow>(healthPath).Where(row => row.ProxyStatus is not null);
            Assert.Collection(proxyHealth,
                row =>
                {
                    Assert.Equal("代理记录不可用", row.ProxyStatus);
                    Assert.Equal("未找到 verge-mihomo 命名管道", row.ProxyReason);
                },
                row => Assert.Equal("代理记录可用", row.ProxyStatus));
            var rows = Json.ReadJsonl<JsonElement>(proxyPath).ToArray();
            Assert.Equal(3, rows.Length);
            var opened = rows[0].Deserialize<ProxyConnectionRow>(Json.Options)!;
            var presence = rows[1].Deserialize<ProxySnapshotRow>(Json.Options)!;
            var terminal = rows[2].Deserialize<ProxyConnectionRow>(Json.Options)!;
            Assert.Equal(("tracked-1", "Codex CLI", "example.com"), (opened.Id, opened.Tool, opened.Host));
            Assert.False(opened.Closed);
            Assert.Equal(opened.Utc, opened.LastSeenUtc);
            Assert.Equal(opened.LastSeenUtc, presence.Utc);
            Assert.Equal(new[] { opened.Id }, presence.ActiveIds);
            Assert.Equal(new[] { "utc", "active_ids" }, rows[1].EnumerateObject().Select(field => field.Name));
            Assert.True(rows[2].GetProperty("open_at_stop").GetBoolean());
            Assert.Equal(opened with { Utc = terminal.Utc, Closed = true, OpenAtStop = true }, terminal);
            Assert.True(terminal.Utc >= terminal.LastSeenUtc);
            var json = File.ReadAllText(proxyPath);
            Assert.Contains("\"last_seen_utc\"", json);
            Assert.DoesNotContain("chrome.exe", json);
            Assert.DoesNotContain("private.example.net", json);
        }
        finally { output.Delete(recursive: true); }
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public async Task 管线按配置归属采集两个时序的Node连接且排除未授权程序()
    {
        var prefix = "test-mihomo-" + Guid.NewGuid().ToString("N") + "-";
        var output = Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, prefix + "output"));
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            using var server = CreateFakePipe(prefix + "server");
            var options = Options.Parse(["--out", output.FullName, "--config",
                Path.Combine(AppContext.BaseDirectory, "tools.json"), "--track-name", "chrome.exe",
                "--metadata-only", "--proxy-poll-ms", "50"]);
            var start = DateTime.UtcNow;
            var conn = (string id, string exe, int port) => new
            {
                id, start, metadata = new { process = exe, network = "TCP", sourcePort = port, host = id + ".example.com" },
            };
            var snapshot = JsonSerializer.Serialize(new
            {
                connections = new[]
                {
                    conn("claude-node", "NODE.EXE", 51500),
                    conn("late-child", "node.exe", 51501),
                    conn("other-node", "node.exe", 51502),
                    conn("extra-chrome", "chrome.exe", 51503),
                    conn("extra-child", "node.exe", 51504),
                    conn("wrong-protocol", "node.exe", 51505),
                    conn("direct-remote", "node.exe", 51506),
                },
            });
            var path = Path.Combine(output.FullName, "proxy.jsonl");
            using (var pipeline = new Pipeline(options, start, "testboot", mihomoPipePrefix: prefix))
            {
                var pid = Environment.ProcessId + 1;
                var claude = pipeline.OnProcessStart(pid, 0, start, @"C:\Apps\node.exe",
                    "node @anthropic-ai/claude-code", ProcessStartSource.Event);
                var child = pipeline.OnProcessStart(pid + 1, pid, start, "node.exe", null, ProcessStartSource.Event);
                var unrelated = pipeline.OnProcessStart(pid + 2, 0, start, "node.exe", "node example.js", ProcessStartSource.Event);
                var extra = pipeline.OnProcessStart(pid + 3, 0, start, "chrome.exe", null, ProcessStartSource.Event);
                var extraChild = pipeline.OnProcessStart(pid + 4, pid + 3, start, "node.exe", null, ProcessStartSource.Event);
                Assert.Equal("Claude Code", claude.Tool);
                Assert.Equal(claude.Tool, child.Tool);
                Assert.False(unrelated.Tracked);
                Assert.True(extra.Tracked);
                Assert.True(extraChild.Tracked);

                pipeline.ObserveProxyTraffic(start, pid, "tcp", "127.0.0.1:7890", 51500);
                pipeline.ObserveProxyTraffic(start, pid + 2, "tcp", "127.0.0.1:7890", 51502);
                pipeline.ObserveProxyTraffic(start, pid + 3, "tcp", "127.0.0.1:7890", 51503);
                pipeline.ObserveProxyTraffic(start, pid + 4, "tcp", "127.0.0.1:7890", 51504);
                pipeline.ObserveProxyTraffic(start, pid, "udp", "127.0.0.1:7890", 51505);
                pipeline.ObserveProxyTraffic(start, pid, "tcp", "192.0.2.1:443", 51506);
                await ReplyToPoll(server, false, timeout.Token, snapshot);
                var first = await WaitForText(path, "\"active_ids\":[\"claude-node\"]", timeout.Token);
                Assert.DoesNotContain("late-child", first);
                var presence = JsonSerializer.Deserialize<ProxySnapshotRow>(first.Split('\n')[1], Json.Options)!;
                // 下次快照已看不到短连接，迟到的 ETW 事件仍落在它上次的实际可见区间内。
                pipeline.ObserveProxyTraffic(presence.Utc, pid + 1, "tcp", "198.18.0.1:443", 51501);
                server.Disconnect();
                await ReplyToPoll(server, false, timeout.Token, """{"connections":[]}""");
                await WaitForText(path, "\"active_ids\":[]", timeout.Token);
                pipeline.FlushAll(DateTime.UtcNow);

                var rows = Json.ReadJsonl<JsonElement>(path)
                    .Where(row => row.TryGetProperty("id", out _))
                    .Select(row => row.Deserialize<ProxyConnectionRow>(Json.Options)!).ToArray();
                Assert.Equal(new[] { "claude-node", "late-child" }, rows.Where(row => !row.Closed).Select(row => row.Id));
                Assert.All(rows, row => Assert.Equal("Claude Code", row.Tool));
                var terminal = Assert.Single(rows, row => row.Id == "late-child" && row.Closed);
                Assert.Equal(presence.Utc, terminal.LastSeenUtc);
                Assert.False(terminal.OpenAtStop);
            }

            var json = File.ReadAllText(path);
            foreach (var id in new[] { "other-node", "extra-chrome", "extra-child", "wrong-protocol", "direct-remote" })
                Assert.DoesNotContain(id, json);
        }
        finally { output.Delete(recursive: true); }
    }

    [Fact]
    public void 未归属的代理连接过期后不会由迟到事件补写()
    {
        var etw = new ProxyEtwConnections();
        var tracker = new ProxyConnectionTracker(new ToolRules([]), etw);
        const string snapshot = """
            {"connections":[{"id":"expired","start":"2026-12-08T03:59:59Z",
              "metadata":{"process":"node.exe","network":"tcp","sourcePort":51500,"host":"example.com"}}]}
            """;
        var first = tracker.Observe(snapshot, T0);
        Assert.Empty(first.Rows);
        Assert.Empty(first.Presence.ActiveIds);
        tracker.PrunePending(T0.AddSeconds(6));
        etw.Observe(T0, "node.exe", "tcp", 51500, "Claude Code");
        var later = tracker.Observe("""{"connections":[]}""", T0.AddSeconds(7));
        Assert.Empty(later.Rows);
        Assert.Empty(later.Presence.ActiveIds);
        Assert.Empty(tracker.Finish(T0.AddSeconds(8)));
    }

    [SupportedOSPlatform("windows")]
    private static NamedPipeServerStream CreateFakePipe(string name)
    {
        // 受限测试令牌无法通过默认的管道 ACL。仅在这条临时管道上允许本机测试客户端读写。
        var security = new PipeSecurity();
        var network = new SecurityIdentifier(WellKnownSidType.NetworkSid, null);
        var everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
        security.AddAccessRule(new PipeAccessRule(network, PipeAccessRights.ReadWrite, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(everyone, PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous, 0, 0, security);
    }

    private static async Task ReplyToPoll(NamedPipeServerStream server, bool chunked, CancellationToken stop,
        string snapshot = Connections)
    {
        await server.WaitForConnectionAsync(stop);
        using var reader = new StreamReader(server, Encoding.ASCII, leaveOpen: true);
        Assert.Equal("GET /connections HTTP/1.0", await reader.ReadLineAsync(stop));
        while (await reader.ReadLineAsync(stop) is { Length: > 0 }) { }

        var length = Encoding.UTF8.GetByteCount(snapshot);
        var response = chunked
            ? $"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n" +
              $"1\r\n{snapshot[0]}\r\n{length - 1:X}\r\n{snapshot[1..]}\r\n0\r\n\r\n"
            : $"HTTP/1.0 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{snapshot}";
        await server.WriteAsync(Encoding.UTF8.GetBytes(response), stop);
    }

    private static Task<string> WaitForHealth(string path, string status, CancellationToken stop) =>
        WaitForText(path, $"\"proxy_status\":\"{status}\"", stop);

    private static async Task<string> WaitForText(string path, string value, CancellationToken stop)
    {
        while (true)
        {
            if (File.Exists(path))
            {
                using var reader = new StreamReader(new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite));
                var contents = await reader.ReadToEndAsync(stop);
                if (contents.Contains(value, StringComparison.Ordinal)) return contents;
            }
            await Task.Delay(20, stop);
        }
    }

    [Theory]
    [InlineData("127.0.0.1:7890", true)]
    [InlineData("[::1]:7890", true)]
    [InlineData("[::ffff:127.0.0.1]:7890", true)]
    [InlineData("198.18.0.1:443", true)]
    [InlineData("198.19.255.254:443", true)]
    [InlineData("192.0.2.1:443", false)]
    [InlineData("[2001:db8::1]:443", false)]
    public void 窗口只对回环和假地址按本机端口拆行(string remote, bool split)
    {
        var agg = new WindowAggregator(TimeSpan.FromSeconds(10));
        var proc = new ProcInstance { Key = "boot:42:1", Pid = 42 };
        agg.Add(T0, proc, "tcp", remote, 12, 0, 51500);
        agg.Add(T0, proc, "tcp", remote, 34, 0, 51501);
        var rows = agg.FlushAll();
        if (split)
        {
            Assert.Equal(new int?[] { 51500, 51501 }, rows.Select(row => row.LocalPort));
            Assert.All(rows, row => Assert.Contains("\"local_port\"", JsonSerializer.Serialize(row, Json.Options)));
        }
        else
        {
            var row = Assert.Single(rows);
            Assert.Equal(46, row.SentBytes);
            Assert.DoesNotContain("\"local_port\"", JsonSerializer.Serialize(row, Json.Options));
        }
    }
}
