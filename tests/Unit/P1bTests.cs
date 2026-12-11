using System.ComponentModel;
using System.Diagnostics;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using AiUploadMonitor.Core;

namespace AiUploadMonitor.Tests;

public class P1bTests
{
    private const string Target = "192.0.2.10:18080";
    private static readonly DateTime T0 = new(2026, 12, 3, 0, 0, 0, DateTimeKind.Utc);

    // 由接收端在原子替换完成后读出快照，避免测试进程持有 summary.json 的句柄。
    private const string PublishReceiverSummary = """
        from pathlib import Path
        import runpy
        import sys

        replace = Path.replace

        def publish(path, target):
            published = replace(path, target)
            if path.name == 'summary.json.tmp' and published.name == 'summary.json':
                print(published.read_text(encoding='utf-8').rstrip('\n'), flush=True)
            return published

        Path.replace = publish
        sys.argv.pop(0)
        runpy.run_path(sys.argv[0], run_name='__main__')
        """;

    [Fact]
    public void 场景键和ASCII头包含正确字段和换行()
    {
        var key = P1bProtocol.Key("run-1", "tracked", 42, "tcp4", "");
        Assert.Equal("run-1/tracked/42/tcp4/-", key);
        Assert.Equal(Encoding.ASCII.GetBytes("P1B1 run-1/tracked/42/tcp4/-\n"), P1bProtocol.Header(key));
        Assert.Equal("run-1/child/43/tcp4/child", P1bProtocol.Key("run-1", "child", 43, "tcp4", "child"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("有中文")]
    [InlineData("run 1")]
    [InlineData("run/1")]
    [InlineData("run\n1")]
    public void 场景键拒绝非法的段(string run)
    {
        Assert.Throws<ArgumentException>(() => P1bProtocol.Key(run, "tracked", 42, "tcp4", "main"));
    }

    [Fact]
    public void 远端三方一致且报告按协议地址族方向列出结论()
    {
        var tcp = Input("tcp");
        var udp = Input("udp");
        tcp.Sends.Add(udp.Sends[0]);
        tcp.Windows.Add(udp.Windows[0]);
        tcp.Expected!.Add(udp.Expected![0]);
        foreach (var (key, count) in udp.RemoteSummary!.Counts) tcp.RemoteSummary!.Counts.Add(key, count);
        // 服务器时钟相差一天，且 TCP/UDP 使用相同客户端端口，均不影响按键对账。
        var report = P1aComparer.Compare(tcp);
        Assert.True(report.Passed, string.Join("\n", report.Failures));
        Assert.All(report.Sends, s =>
        {
            Assert.Equal(s.SenderBytes, s.ObservedBytes);
            Assert.Equal(s.SenderBytes, s.ReceiverBytes);
            Assert.Equal("PASS", s.ReceiverVerdict);
        });
        var md = P1aComparer.RenderMarkdown([report]);
        Assert.Contains($"远端（非回环）{Target}", md);
        Assert.Contains("采集值 | 发送方值 | 接收方值", md);
        Assert.Contains("TCP v4 发送", md);
        Assert.Contains("TCP v4 接收", md);
        Assert.Contains("UDP v6 接收", md);
        Assert.Contains("UDP v6 发送", md);
    }

    [Theory]
    [InlineData("tcp", 900, 1000, false, "FAIL")]
    [InlineData("udp", 900, 1000, true, "接收端丢包")]
    [InlineData("udp", 900, 999, false, "接收端丢包")]
    [InlineData("udp", 1100, 1000, false, "FAIL")]
    public void 采集偏差与接收损失分别判定(string proto, long received, long observed, bool passed, string verdict)
    {
        var input = Input(proto, received);
        input.Windows[0] = input.Windows[0] with { SentBytes = observed };
        var report = P1aComparer.Compare(input);
        Assert.Equal(passed, report.Passed);
        Assert.StartsWith(verdict, Assert.Single(report.Sends).ReceiverVerdict);
        if (verdict == "接收端丢包")
            Assert.Contains("### 接收端丢包（UDP）", P1aComparer.RenderMarkdown([report]));
    }

    [Theory]
    [InlineData("invalid", "invalid 收到")]
    [InlineData("run/tracked/43/tcp4/main", "未经发送方记录")]
    [InlineData("unrecognized", "未经发送方记录")]
    public void 远端汇总出现非法或多出的键时失败(string key, string reason)
    {
        var input = Input("tcp");
        input.RemoteSummary!.Counts.Add(key, Count("tcp", 10));
        var report = P1aComparer.Compare(input);
        Assert.False(report.Passed);
        Assert.Contains(report.Failures, failure => failure.Contains(reason));
        var protocolRows = ProtocolRows(report);
        Assert.Equal(8, protocolRows.Length);
        Assert.All(protocolRows, row => Assert.Contains($"| 待查（etw：", row));
        Assert.All(protocolRows, row => Assert.Contains(reason, row));
    }

    [Fact]
    public void 其他阶段的尾包独立列出且本阶段只匹配自己的键()
    {
        var input = Input("tcp") with { RemoteRunId = "run-estats" };
        var previousKey = P1bProtocol.Key("run-etw", "tracked", 42, "tcp4", "main");
        var currentKey = P1bProtocol.Key("run-estats", "tracked", 42, "tcp4", "main");
        input.Sends[0] = input.Sends[0] with { Key = currentKey };
        var counts = input.RemoteSummary!.Counts;
        counts.Clear();
        counts.Add(previousKey, Count("tcp", 2000));
        counts.Add(currentKey, Count("tcp", 1000));
        var report = P1aComparer.Compare(input);
        Assert.True(report.Passed, string.Join("\n", report.Failures));
        Assert.Equal(1000, Assert.Single(report.Sends).ReceiverBytes);
        Assert.Equal(2000, Assert.Single(report.OtherStageResiduals!).Value.BytesReceived);
        Assert.Contains("其他阶段残留", P1aComparer.RenderMarkdown([report]));
        Assert.Contains(ProtocolRows(report), row => row.Contains("TCP v4 发送") && row.EndsWith("| 三方一致 |"));
        counts.Remove(currentKey);
        report = P1aComparer.Compare(input);
        Assert.False(report.Passed);
        Assert.Null(Assert.Single(report.Sends).ReceiverBytes);
        input.Sends[0] = input.Sends[0] with { Key = previousKey };
        Assert.Contains("不属于本阶段", Assert.Single(P1aComparer.Compare(input).Sends).ReceiverVerdict);
    }

    [Theory]
    [InlineData("[::FFFF:c000:020a]:018080", Target)]
    [InlineData(Target, "[::ffff:192.0.2.10]:018080")]
    public void 采集端点与配置端点按地址和整数端口匹配(string observed, string target)
    {
        var input = Input("tcp") with { RemoteTarget = target };
        input.Sends[0] = input.Sends[0] with { RemoteAddr = "::ffff:192.0.2.10" };
        input.Windows[0] = input.Windows[0] with { Remote = observed };
        var report = P1aComparer.Compare(input);
        Assert.True(report.Passed, string.Join("\n", report.Failures));
        Assert.Equal(Target, report.RemoteTarget);
        input.Windows.Add(input.Windows[0] with { Remote = "[::ffff:192.0.2.10]:018080", Pid = 99 });
        input.Windows.Add(input.Windows[0] with { Remote = "[::ffff:192.0.2.10]:18081", Pid = 98 });
        Assert.Equal(99, Assert.Single(P1aComparer.Compare(input).Misattributed).Pid);
    }

    [Theory]
    [InlineData(1040, "待查（有重传）", "| 待查 |")]
    [InlineData(1000, "PASS", "| 三方一致 |")]
    public void 同实例同端点相邻窗口的重传只在字节偏差时触发待查(long observed, string verdict, string protocol)
    {
        var input = Input("tcp");
        input.Windows[0] = input.Windows[0] with { SentBytes = observed };
        var entry = new EventRecord
        {
            Type = "tcp_retransmit", Pid = 42, Proc = "proc", Proto = "tcp",
            Utc = input.Sends[0].StartUtc.AddSeconds(-10), Remote = "[::ffff:192.0.2.10]:018080",
        };
        input.Events.AddRange([entry, entry with { Utc = input.Sends[0].EndUtc.AddSeconds(10) },
            entry with { Proc = "other-instance" }, entry with { Pid = 99 },
            entry with { Utc = entry.Utc.AddTicks(-1) }, entry with { Remote = "192.0.2.10:18081" },
            entry with { Type = "net" }]);
        var report = P1aComparer.Compare(input);
        Assert.Equal(observed == 1000, report.Passed);
        var send = Assert.Single(report.Sends);
        Assert.Equal(verdict, send.Verdict);
        Assert.EndsWith(protocol, ProtocolRows(report).First());
        if (observed != 1000) Assert.Contains("TCP 重传事件 2 个，采集值偏差 +40 字节", send.Note);
        input.Events.RemoveRange(0, 2);
        if (observed != 1000)
        {
            report = P1aComparer.Compare(input);
            Assert.StartsWith("FAIL(字节偏差", Assert.Single(report.Sends).Verdict);
            Assert.EndsWith("| 不一致 |", ProtocolRows(report).First());
        }
    }

    [Fact]
    public void 汇总超时保留快照核对字节但阶段失败()
    {
        var input = Input("tcp");
        var dir = Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, Guid.NewGuid().ToString("N")));
        try
        {
            var truth = dir.CreateSubdirectory("truth").FullName;
            File.WriteAllText(Path.Combine(truth, "phase-run-id.txt"), "run");
            File.WriteAllText(Path.Combine(truth, "summary-unstable"), "");
            Json.WriteFile(Path.Combine(truth, "summary.json"), input.RemoteSummary);
            var loaded = PhaseInput.Load("etw", dir.FullName, Target);
            Assert.Equal("run", loaded.RemoteRunId);
            var report = P1aComparer.Compare(input with
            {
                RemoteRunId = loaded.RemoteRunId, RemoteSummary = loaded.RemoteSummary,
                RemoteSummaryUnstable = loaded.RemoteSummaryUnstable,
            });
            Assert.False(report.Passed);
            Assert.Equal(1000, Assert.Single(report.Sends).ReceiverBytes);
            Assert.Contains("接收汇总未稳定", report.Failures);
            Assert.EndsWith("| 待查（etw：接收汇总未稳定） |", ProtocolRows(report).First());
        }
        finally { dir.Delete(recursive: true); }
    }

    [Fact]
    public async Task PowerShell仅接纳发送结束后序号连续且本阶段逐键稳定的快照()
    {
        using var process = Process.Start(ProcessInfo("powershell.exe", ["-NoProfile", "-ExecutionPolicy", "Bypass",
            "-File", Path.Combine(AppContext.BaseDirectory, "p1b-summary-test.ps1")]))!;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        try
        {
            var stdout = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var stderr = process.StandardError.ReadToEndAsync(timeout.Token);
            await process.WaitForExitAsync(timeout.Token);
            Assert.True(process.ExitCode == 0, $"{await stdout}\n{await stderr}");
        }
        finally { if (!process.HasExited) process.Kill(entireProcessTree: true); }
    }

    [Fact]
    public void 正常发送没有接收条目时失败()
    {
        var input = Input("udp");
        input.RemoteSummary!.Counts.Clear();
        var report = P1aComparer.Compare(input);
        Assert.False(report.Passed);
        Assert.Contains(report.Failures, failure => failure.Contains("缺少本场景的接收条目"));
        Assert.Null(Assert.Single(report.Sends).ReceiverBytes);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void 暂停场景只要求健康时间窗覆盖采集中断(bool marked)
    {
        var input = Input("tcp", tag: "gap");
        input.Health[0] = input.Health[0] with { CollectorGap = marked };
        input.Windows.Clear();
        input.RemoteSummary!.Counts.Clear();
        var report = P1aComparer.Compare(input);
        Assert.Equal(marked, report.Passed);
        Assert.Equal(marked, Assert.Single(report.Sends).InGap);
    }

    [Fact]
    public void 只采用完整端点和本机发送时间前后一窗的记录()
    {
        var input = Input("tcp");
        var row = input.Windows[0];
        input.Windows[0] = row with { WindowStart = T0.AddSeconds(-10), WindowEnd = T0 };
        input.Windows.Add(row with { Remote = "192.0.2.11:18080" });
        Assert.True(P1aComparer.Compare(input).Passed);
        input.Windows.Add(row with { WindowStart = T0.AddSeconds(-20), WindowEnd = T0.AddSeconds(-10) });
        var report = P1aComparer.Compare(input);
        Assert.False(report.Passed);
        Assert.Single(report.Misattributed);
    }

    [Theory]
    [InlineData("verge-mihomo.exe")]
    [InlineData("VERGE-MIHOMO.EXE")]
    public void 代理按协议汇总正常场景且字节吻合时通过(string proxyExe)
    {
        var input = Input("tcp");
        foreach (var (role, tag, proto, pid, bytes) in new[]
        {
            ("noise", "main", "tcp", 43, 400), ("child", "child", "tcp", 44, 600),
            ("tracked", "gap", "tcp", 45, 500), ("tracked", "main", "udp", 46, 700),
        })
        {
            var scenario = proto + "4";
            var key = P1bProtocol.Key("run", role, pid, scenario, tag);
            input.Sends.Add(input.Sends[0] with
            {
                Role = role, Tag = tag, Proto = proto, Scenario = scenario, Pid = pid, BytesSent = bytes, Key = key,
            });
            input.Expected!.Add(new(role, scenario, tag));
            if (tag == "gap") continue;
            input.Windows.Add(input.Windows[0] with { Pid = pid, Proto = proto, Tracked = role != "noise", SentBytes = bytes });
            input.RemoteSummary!.Counts.Add(key, Count(proto, bytes));
        }
        input.Health[0] = input.Health[0] with { CollectorGap = true };
        var proxy = input.Windows[0] with { Pid = 90, Exe = proxyExe, Tracked = false, SentBytes = 1200 };
        input.Windows.Add(proxy);
        input.Windows.Add(proxy with { Pid = 91, Exe = "sing-box.exe", SentBytes = 800 });
        input.Windows.Add(proxy with { Proto = "udp", SentBytes = 700 });
        input.Windows.Add(proxy with { Remote = "192.0.2.11:18080" });

        var report = P1aComparer.Compare(input, proxies: ["verge-mihomo.exe", "sing-box.exe"]);

        Assert.True(report.Passed, string.Join("\n", report.Failures));
        Assert.Empty(report.Misattributed);
        Assert.Equal(2000, Assert.Single(report.ProxyForwarding!, p => p.Proto == "tcp").ProxyBytes);
        Assert.Equal(700, Assert.Single(report.ProxyForwarding!, p => p.Proto == "udp").SenderBytes);
        Assert.All(report.ProxyForwarding!, p => Assert.Equal(0, p.Difference));
        Assert.Equal(1000, report.Sends[0].ObservedBytes);
        var tcpRow = Assert.Single(ProtocolRows(report), line => line.StartsWith("| Kernel-Network TCP v4 发送 |"));
        Assert.Contains($"经本机代理 {proxyExe}、sing-box.exe 转发，字节吻合", tcpRow);
        Assert.EndsWith("| 三方一致 |", tcpRow);
    }

    [Fact]
    public void 同一代理各阶段独立核对且偏差一字节也失败()
    {
        var etw = Input("tcp");
        var estats = Input("tcp") with { Mode = "estats" };
        var proxy = etw.Windows[0] with { Pid = 90, Exe = "verge-mihomo.exe", Tracked = false };
        etw.Windows.Add(proxy);
        estats.Windows.Add(proxy with { SentBytes = 1001 });

        var passed = P1aComparer.Compare(etw, proxies: [proxy.Exe]);
        var failed = P1aComparer.Compare(estats, tolerance: 0.10, proxies: [proxy.Exe]);

        Assert.True(passed.Passed);
        Assert.False(failed.Passed);
        Assert.Empty(failed.Misattributed);
        Assert.Equal(1, Assert.Single(failed.ProxyForwarding!).Difference);
        Assert.Contains("差值 +1 字节", Assert.Single(failed.Failures));
        var md = P1aComparer.RenderMarkdown([passed, failed]);
        Assert.Contains("| tcp | 18080 | 90 | verge-mihomo.exe | 1,001 | 1,000 | +1 | 字节不符 |", md);
        var row = Assert.Single(md.Split('\n', StringSplitOptions.TrimEntries), line => line.StartsWith("| Kernel-Network TCP v4 发送 |"));
        Assert.Contains("ETW：经本机代理 verge-mihomo.exe 转发，字节吻合", row);
        Assert.Contains("EStats：经本机代理 verge-mihomo.exe 转发，字节不符", row);
        Assert.EndsWith("| 待查 |", row);
    }

    [Theory]
    [InlineData("other.exe", false)]
    [InlineData("verge-mihomo.exe", true)]
    public void 清单外进程及被跟踪的代理仍判错归(string exe, bool tracked)
    {
        var input = Input("tcp");
        input.Windows.Add(input.Windows[0] with { Pid = 90, Exe = exe, Tracked = tracked });

        var report = P1aComparer.Compare(input, proxies: ["verge-mihomo.exe"]);

        Assert.False(report.Passed);
        Assert.Equal(exe, Assert.Single(report.Misattributed).Exe);
        Assert.Empty(report.ProxyForwarding!);
        Assert.StartsWith("错归：", Assert.Single(report.Failures));
    }

    [Python3Fact]
    public async Task 远端收发在本机回环逐键核对并可重置()
    {
        var dir = Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, Guid.NewGuid().ToString("N")));
        var receiverDir = dir.CreateSubdirectory("receiver").FullName;
        var truthDir = dir.CreateSubdirectory("truth").FullName;
        var python = Python3FactAttribute.FindPython()!;
        var receiverInfo = ProcessInfo(python[0], [.. python.Skip(1), "-c", PublishReceiverSummary,
            Path.Combine(AppContext.BaseDirectory, "p1b_recv.py"),
            "--port", "0", "--bind", "127.0.0.1", "--out", receiverDir]);
        using var receiver = Process.Start(receiverInfo)!;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        try
        {
            var (initialSummary, _) = await ReadReceiverSummary(receiver, timeout.Token);
            var port = initialSummary.Port;
            Assert.True(initialSummary.Seq > 0);
            Assert.NotNull(initialSummary.GeneratedUtc);
            var senderInfo = ProcessInfo(Path.Combine(AppContext.BaseDirectory, "TestSender.exe"),
                ["--target", $"127.0.0.1:{port}", "--run-id", "test", "--role", "tracked", "--dir", truthDir,
                 "--scenario", "tcp4,udp4,child,tcp6,udp6", "--bytes", "24000", "--child-bytes", "2000",
                 "--duration-ms", "400", "--linger-ms", "0"]);
            using (var sender = Process.Start(senderInfo)!)
            {
                var stdout = sender.StandardOutput.ReadToEndAsync(timeout.Token);
                var stderr = sender.StandardError.ReadToEndAsync(timeout.Token);
                try
                {
                    await sender.WaitForExitAsync(timeout.Token);
                    Assert.True(sender.ExitCode == 0, $"{await stdout}\n{await stderr}");
                }
                finally
                {
                    if (!sender.HasExited) sender.Kill(entireProcessTree: true);
                }
            }

            // 故意发两个非法消息，验证 TCP 和 UDP 都计入 invalid 而且没有保存载荷。
            using (var tcp = new TcpClient())
            {
                await tcp.ConnectAsync("127.0.0.1", port, timeout.Token);
                await tcp.GetStream().WriteAsync("bad"u8.ToArray(), timeout.Token);
                tcp.Client.Shutdown(SocketShutdown.Send);
            }
            using (var udp = new UdpClient("127.0.0.1", port))
                await udp.SendAsync("bad\n"u8.ToArray(), timeout.Token);
            var snapshot = await ReadReceiverSummary(receiver, timeout.Token);
            while (snapshot.Summary.Counts.GetValueOrDefault("invalid")?.BytesReceived != 7)
                snapshot = await ReadReceiverSummary(receiver, timeout.Token);
            File.WriteAllText(Path.Combine(truthDir, "summary.json"), snapshot.Text);
            var input = PhaseInput.Load("etw", dir.FullName, $"127.0.0.1:{port}");
            Assert.Equal(3, input.Sends.Count);
            Assert.Equal(new[] { "tcp6", "udp6" }, input.Skipped.Select(x => x.Scenario));
            Assert.All(input.Skipped, x => Assert.Equal("远端目标只支持 IPv4", x.Error));
            Assert.False(File.Exists(Path.Combine(truthDir, "receiver-ports.json")));
            var counts = input.RemoteSummary!.Counts;
            Assert.True(input.RemoteSummary.Seq > initialSummary.Seq);
            Assert.True(input.RemoteSummary.GeneratedUtc > initialSummary.GeneratedUtc);
            Assert.Equal(4, counts.Count);
            Assert.Equal("mixed", counts["invalid"].Proto);
            Assert.Equal(1, counts["invalid"].TcpConnections);
            Assert.Equal(1, counts["invalid"].UdpPackets);
            foreach (var send in input.Sends)
            {
                var key = P1bProtocol.Key("test", send.Role, send.Pid, send.Scenario, send.Tag);
                Assert.Equal(key, send.Key);
                Assert.Equal(port, send.RemotePort);
                Assert.Equal("127.0.0.1", send.RemoteAddr);
                var count = counts[key];
                Assert.Equal(send.Proto, count.Proto);
                Assert.Equal(send.BytesSent, count.BytesReceived);
                var payload = send.Role == "child" ? 2000 : 24000;
                var headers = send.Proto == "tcp" ? count.TcpConnections : count.UdpPackets;
                Assert.True(headers > 0);
                Assert.Equal(payload + headers * P1bProtocol.Header(key).Length, send.BytesSent);
                Assert.True(count.FirstUtc <= count.LastUtc);
            }

            var logPath = Path.Combine(receiverDir, "recv.jsonl");
            Assert.Contains("\"key\": \"invalid\"", ReadSharedText(logPath));
            var resetPath = Path.Combine(receiverDir, "reset");
            File.WriteAllText(resetPath, "");
            await WaitFor(() => !File.Exists(resetPath), receiver, timeout.Token);
            var resetSummary = (await ReadReceiverSummary(receiver, timeout.Token)).Summary;
            while (resetSummary.Counts.Count != 0)
                resetSummary = (await ReadReceiverSummary(receiver, timeout.Token)).Summary;
            Assert.Empty(resetSummary.Counts);
            Assert.True(resetSummary.Seq > input.RemoteSummary.Seq);
            Assert.True(resetSummary.GeneratedUtc > input.RemoteSummary.GeneratedUtc);
            Assert.Empty(ReadSharedText(logPath));
        }
        finally
        {
            if (!receiver.HasExited) receiver.Kill(entireProcessTree: true);
            await receiver.WaitForExitAsync();
            dir.Delete(recursive: true);
        }
    }

    private static PhaseInput Input(string proto, long received = 1000, string tag = "main")
    {
        var key = P1bProtocol.Key("run", "tracked", 42, proto + "4", tag);
        var send = new TruthSend(proto + "4", "tracked", tag, 42, T0, proto, "192.0.2.1", 50000,
            "192.0.2.10", 18080, 1000, T0.AddSeconds(1), T0.AddSeconds(5), key);
        return new PhaseInput("etw", [send], [], [], [], null,
            [new(T0, T0.AddSeconds(10), "proc", 42, T0, "TestSender", "cmd", true, proto, Target, 1000, 0, 1)],
            [new(T0, T0.AddSeconds(10), "etw", 0, 0, 0, false)], [], [],
            new("etw", T0, "Windows", "26H2", "boot", 10, "session", "4.0.2", true, []),
            [new(send.Role, send.Scenario, send.Tag)], T0.AddSeconds(9),
            RemoteTarget: Target, RemoteSummary: new(18080, new() { [key] = Count(proto, received) }));
    }

    private static RemoteReceiverCount Count(string proto, long bytes) =>
        new(proto, bytes, proto == "tcp" ? 1 : 0, proto == "udp" ? 2 : 0, T0.AddDays(1), T0.AddDays(1).AddSeconds(1));

    private static string[] ProtocolRows(PhaseReport report) =>
        P1aComparer.RenderMarkdown([report]).Split('\n', StringSplitOptions.TrimEntries)
            .Where(line => line.StartsWith("| Kernel-Network ", StringComparison.Ordinal)).ToArray();

    private static async Task<(RemoteReceiverSummary Summary, string Text)> ReadReceiverSummary(
        Process receiver, CancellationToken timeout)
    {
        string? text = await receiver.StandardOutput.ReadLineAsync(timeout);
        if (text is null)
            throw new IOException($"接收端在发布下一份快照前关闭输出。{await receiver.StandardError.ReadToEndAsync(timeout)}");
        var summary = JsonSerializer.Deserialize<RemoteReceiverSummary>(text, Json.Options)!;
        return (summary, text);
    }

    private static string ReadSharedText(string path)
    {
        using var stream = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    private static async Task WaitFor(Func<bool> ready, Process receiver, CancellationToken timeout)
    {
        while (!ready())
        {
            Assert.False(receiver.HasExited, receiver.HasExited ? await receiver.StandardError.ReadToEndAsync(timeout) : "");
            await Task.Delay(50, timeout);
        }
    }

    internal static ProcessStartInfo ProcessInfo(string exe, string[] args)
    {
        var info = new ProcessStartInfo(exe)
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
        };
        foreach (var arg in args) info.ArgumentList.Add(arg);
        return info;
    }
}

public sealed class Python3FactAttribute : FactAttribute
{
    public Python3FactAttribute()
    {
        if (FindPython() is null) Skip = "找不到可运行的 Python 3（尝试了 py -3 和 python）";
    }

    internal static string[]? FindPython()
    {
        foreach (var command in new[] { new[] { "py", "-3" }, new[] { "python" } })
        {
            try
            {
                using var process = Process.Start(P1bTests.ProcessInfo(command[0], [.. command.Skip(1), "--version"]))!;
                if (!process.WaitForExit(3000))
                {
                    process.Kill(entireProcessTree: true);
                    continue;
                }
                var version = process.StandardOutput.ReadToEnd() + process.StandardError.ReadToEnd();
                if (process.ExitCode == 0 && version.Trim().StartsWith("Python 3.", StringComparison.Ordinal)) return command;
            }
            catch (Win32Exception) { /* 尝试下一个命令。 */ }
        }
        return null;
    }
}
