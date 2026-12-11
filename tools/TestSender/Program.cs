using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using AiUploadMonitor.Core;

// 受控测试发包程序。默认使用本机回环；--target 指定 P1b 的受控 IPv4 接收端。
//
// 角色（--role）：
//   receiver  接收端：监听 TCP/UDP（IPv4 + IPv6 回环），数每个来源端口收到多少字节
//   tracked   被跟踪的发送方（验收脚本让采集器按命令行里的 "--role tracked" 识别它）
//   child     tracked 启动的短命子进程，发完 1 秒内退出
//   noise     无关进程，不在跟踪范围内，用来检验不会被错归
//
// 每个发送进程把自己的真值写到 <truth 目录>\truth-<pid>.json。

var a = Args.Parse(args);
var self = Process.GetCurrentProcess();
var selfStart = self.StartTime.ToUniversalTime();
if (a.Scenarios is [string netguard] && netguard.StartsWith("netguard-", StringComparison.Ordinal))
    return await NetguardAcceptance.Run(netguard, a, selfStart);

return a.Role switch
{
    "receiver" => await Receiver.Run(a, self.Id, selfStart),
    "tracked" or "child" or "noise" => await Sender.Run(a, self.Id, selfStart),
    _ => Fail($"不认识的角色：{a.Role}"),
};

static int Fail(string msg) { Console.Error.WriteLine(msg); return 1; }

sealed class Args
{
    public string Role = "";
    public string Dir = "";           // 真值目录，也是接收端端口文件和停止文件所在目录
    public string[] Scenarios = Array.Empty<string>();
    public long Bytes = 5_000_000;
    public long ChildBytes = 1_000_000;
    public int DurationMs = 3000;     // 发送分散在这段时间内，让长连接跨过多次采样
    public int LingerMs = 1500;       // 发完后连接再保持一会儿，给降级模式留采样机会
    public string Tag = "main";
    public string? Target;
    public string? RunId;
    public string? FilePath;
    public string? RuleName;
    public string? PhysicalAddress;
    public string? LoopbackProxy;

    public static Args Parse(string[] args)
    {
        var a = new Args();
        for (var i = 0; i < args.Length; i++)
        {
            string Next() => args[++i];
            switch (args[i])
            {
                case "--role": a.Role = Next(); break;
                case "--dir": a.Dir = Next(); break;
                case "--scenario": a.Scenarios = Next().Split(',', StringSplitOptions.RemoveEmptyEntries); break;
                case "--bytes": a.Bytes = long.Parse(Next()); break;
                case "--child-bytes": a.ChildBytes = long.Parse(Next()); break;
                case "--duration-ms": a.DurationMs = int.Parse(Next()); break;
                case "--linger-ms": a.LingerMs = int.Parse(Next()); break;
                case "--tag": a.Tag = Next(); break;
                case "--target": a.Target = Next(); break;
                case "--run-id": a.RunId = Next(); break;
                case "--file-path": a.FilePath = Next(); break;
                case "--rule-name": a.RuleName = Next(); break;
                case "--physical-address": a.PhysicalAddress = Next(); break;
                case "--loopback-proxy": a.LoopbackProxy = Next(); break;
                default: throw new ArgumentException($"不认识的参数：{args[i]}");
            }
        }
        if (string.IsNullOrEmpty(a.Dir)) throw new ArgumentException("必须指定 --dir");
        if (a.Target is not null)
        {
            if (a.Role == "receiver") throw new ArgumentException("receiver 角色只用于回环模式");
            if (a.RunId is null) throw new ArgumentException("--target 需要 --run-id");
            P1bProtocol.Key(a.RunId, a.Role, Environment.ProcessId, "tcp4", a.Tag);
        }
        Directory.CreateDirectory(a.Dir);
        return a;
    }
}

static class Receiver
{
    public static async Task<int> Run(Args a, int pid, DateTime start)
    {
        var counts = new ConcurrentDictionary<(string Proto, int Listen, string Addr, int Port), long>();
        var tcp4 = new TcpListener(IPAddress.Loopback, 0);
        var tcp6 = new TcpListener(IPAddress.IPv6Loopback, 0);
        tcp4.Start(); tcp6.Start();
        var udp4 = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var udp6 = new UdpClient(new IPEndPoint(IPAddress.IPv6Loopback, 0));
        // 接收缓冲开大，减少回环 UDP 在接收端被丢弃（丢了会让"接收方值"偏小，但不影响发送方真值）
        udp4.Client.ReceiveBufferSize = udp6.Client.ReceiveBufferSize = 8 << 20;

        var ports = new ReceiverPorts
        {
            Tcp4 = ((IPEndPoint)tcp4.LocalEndpoint).Port,
            Tcp6 = ((IPEndPoint)tcp6.LocalEndpoint).Port,
            Udp4 = ((IPEndPoint)udp4.Client.LocalEndPoint!).Port,
            Udp6 = ((IPEndPoint)udp6.Client.LocalEndPoint!).Port,
        };
        Json.WriteFile(Path.Combine(a.Dir, "receiver-ports.json"), ports);
        Console.WriteLine($"[receiver] 端口 tcp4={ports.Tcp4} tcp6={ports.Tcp6} udp4={ports.Udp4} udp6={ports.Udp6}");

        using var cts = new CancellationTokenSource();
        var tasks = new List<Task>
        {
            AcceptLoop(tcp4, counts, cts.Token),
            AcceptLoop(tcp6, counts, cts.Token),
            UdpLoop(udp4, counts, cts.Token),
            UdpLoop(udp6, counts, cts.Token),
        };

        var stopFile = Path.Combine(a.Dir, "receiver-stop");
        while (!File.Exists(stopFile)) await Task.Delay(200);
        await Task.Delay(500); // 给在途数据一点时间
        cts.Cancel();
        tcp4.Stop(); tcp6.Stop(); udp4.Close(); udp6.Close();
        try { await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(5)); } catch { }

        var content = new ReceiverContent
        {
            Pid = pid,
            ProcessStartUtc = start,
            Counts = counts.Select(kv => new ReceiverCount(kv.Key.Proto, kv.Key.Listen, kv.Key.Addr, kv.Key.Port, kv.Value)).ToList(),
        };
        Json.WriteFile(Path.Combine(a.Dir, "receiver.json"), content);
        Console.WriteLine($"[receiver] 已停止，记录 {content.Counts.Count} 个来源");
        return 0;
    }

    private static async Task AcceptLoop(TcpListener l, ConcurrentDictionary<(string, int, string, int), long> counts, CancellationToken ct)
    {
        var listen = ((IPEndPoint)l.LocalEndpoint).Port;
        var conns = new List<Task>();
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var c = await l.AcceptTcpClientAsync(ct);
                conns.Add(Task.Run(async () =>
                {
                    using (c)
                    {
                        var ep = (IPEndPoint)c.Client.RemoteEndPoint!;
                        var key = ("tcp", listen, ep.Address.ToString(), ep.Port);
                        var buf = new byte[64 * 1024];
                        var s = c.GetStream();
                        int n;
                        try { while ((n = await s.ReadAsync(buf, ct)) > 0) counts.AddOrUpdate(key, n, (_, v) => v + n); }
                        catch { /* 停止时连接被关，正常 */ }
                    }
                }));
            }
        }
        catch { /* 监听器被停止 */ }
        await Task.WhenAll(conns);
    }

    private static async Task UdpLoop(UdpClient u, ConcurrentDictionary<(string, int, string, int), long> counts, CancellationToken ct)
    {
        var listen = ((IPEndPoint)u.Client.LocalEndPoint!).Port;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var r = await u.ReceiveAsync(ct);
                var key = ("udp", listen, r.RemoteEndPoint.Address.ToString(), r.RemoteEndPoint.Port);
                counts.AddOrUpdate(key, r.Buffer.Length, (_, v) => v + r.Buffer.Length);
            }
        }
        catch { /* 停止 */ }
    }
}

static class Sender
{
    public static async Task<int> Run(Args a, int pid, DateTime start)
    {
        IPEndPoint? target = null;
        var ports = new ReceiverPorts();
        if (a.Target is not null)
        {
            var (host, port) = P1bProtocol.ParseTarget(a.Target);
            var addresses = IPAddress.TryParse(host, out var ip) ? new[] { ip } : await Dns.GetHostAddressesAsync(host);
            var ipv4 = addresses.FirstOrDefault(x => x.AddressFamily == AddressFamily.InterNetwork)
                ?? throw new ArgumentException("远端目标只支持 IPv4");
            target = new IPEndPoint(ipv4, port);
        }
        else if (a.Scenarios.Length == 0 || a.Scenarios.Any(sc => sc is not ("file-open" or "file-read")))
            ports = await WaitPorts(a.Dir);
        var truth = new TruthContent();
        var role = a.Role;

        foreach (var sc in a.Scenarios)
        {
            // 单个场景失败（例如本机拒绝某种连接）不拖垮其他场景：记下原因继续跑
            try { await RunScenario(sc, a, pid, start, ports, target, truth); }
            catch (Exception ex)
            {
                var msg = ex is SocketException se ? $"SocketException {(int)se.SocketErrorCode} {se.SocketErrorCode}: {se.Message}" : $"{ex.GetType().Name}: {ex.Message}";
                truth.Skipped.Add(new TruthSkipped(pid, role, sc, msg, DateTime.UtcNow));
                Console.WriteLine($"[{role}] 场景 {sc} 未能运行：{msg}"); // 写标准输出：PowerShell 5.1 在 Stop 模式下会把原生程序的 stderr 当成错误中断脚本
            }
        }

        Json.WriteFile(Path.Combine(a.Dir, $"truth-{pid}.json"), truth);
        Console.WriteLine($"[{role}] pid={pid} 完成：{truth.Sends.Count} 次发送，{truth.Files.Count} 个文件，{truth.Dns.Count} 次解析，{truth.Skipped.Count} 个场景未能运行");
        return 0;
    }

    private static async Task RunScenario(string sc, Args a, int pid, DateTime start, ReceiverPorts ports, IPEndPoint? target, TruthContent truth)
    {
        if (target is not null && sc is "tcp6" or "udp6")
        {
            const string reason = "远端目标只支持 IPv4";
            truth.Skipped.Add(new TruthSkipped(pid, a.Role, sc, reason, DateTime.UtcNow));
            Console.WriteLine($"[{a.Role}] 场景 {sc} 跳过：{reason}");
            return;
        }
        switch (sc)
        {
            case "tcp4": truth.Sends.Add(await Tcp(sc, a, pid, start, target?.Address ?? IPAddress.Loopback, target?.Port ?? ports.Tcp4, a.Bytes)); break;
            case "tcp6": truth.Sends.Add(await Tcp(sc, a, pid, start, IPAddress.IPv6Loopback, ports.Tcp6, a.Bytes)); break;
            case "udp4": truth.Sends.Add(await Udp(sc, a, pid, start, target?.Address ?? IPAddress.Loopback, target?.Port ?? ports.Udp4, a.Bytes)); break;
            case "udp6": truth.Sends.Add(await Udp(sc, a, pid, start, IPAddress.IPv6Loopback, ports.Udp6, a.Bytes)); break;
            case "child": await RunChild(a, target); break;
            case "dns": truth.Dns.AddRange(ResolveNames(pid, start)); break;
            case "file": truth.Files.Add(WriteAndRead(a, pid, start)); break;
            case "file-open":
            case "file-read":
                truth.Files.Add(ObserveFile(a, pid, start, sc == "file-read"));
                break;
            default: throw new ArgumentException($"不认识的场景：{sc}");
        }
    }

    private static TruthFile ObserveFile(Args a, int pid, DateTime processStart, bool read)
    {
        var path = Path.GetFullPath(a.FilePath ?? throw new ArgumentException("文件场景需要 --file-path"));
        var start = DateTime.UtcNow;
        int bytes = 0;
        using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 1))
        {
            // 只计字节。读取缓冲区不会交给发送场景，TCP 仍使用固定种子生成的载荷。
            if (read) bytes = stream.Read(new byte[4096]);
        }
        return new TruthFile(pid, processStart, path, 0, bytes, start, DateTime.UtcNow);
    }

    private static async Task<ReceiverPorts> WaitPorts(string dir)
    {
        var f = Path.Combine(dir, "receiver-ports.json");
        for (var i = 0; i < 300; i++)
        {
            if (File.Exists(f))
            {
                try { return Json.ReadFile<ReceiverPorts>(f)!; } catch { /* 文件可能还没写完 */ }
            }
            await Task.Delay(100);
        }
        throw new TimeoutException("等不到接收端端口文件");
    }

    private static string? ScenarioKey(Args a, string scenario, int pid) =>
        a.Target is null ? null : P1bProtocol.Key(a.RunId!, a.Role, pid, scenario, a.Tag);

    internal static async Task<TruthSend> Tcp(string sc, Args a, int pid, DateTime pstart, IPAddress addr, int port, long total,
        IPAddress? bind = null, IPEndPoint? proxy = null, CancellationToken cancellation = default, int? interfaceIndex = null)
    {
        var t0 = DateTime.UtcNow;
        using var c = new TcpClient(proxy?.AddressFamily ?? addr.AddressFamily);
        // Winsock IP_UNICAST_IF takes the IPv4 interface index in network byte order.
        if (interfaceIndex is int index)
            c.Client.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31, IPAddress.HostToNetworkOrder(index));
        if (bind is not null) c.Client.Bind(new IPEndPoint(bind, 0));
        await c.ConnectAsync(proxy?.Address ?? addr, proxy?.Port ?? port, cancellation);
        var local = (IPEndPoint)c.Client.LocalEndPoint!;
        var s = c.GetStream();
        if (proxy is not null) await NetguardAcceptance.ConnectProxy(s, new IPEndPoint(addr, port), cancellation);
        var key = ScenarioKey(a, sc, pid);
        long sent = 0;
        if (key is not null)
        {
            var header = P1bProtocol.Header(key);
            await s.WriteAsync(header, cancellation);
            sent = header.Length;
        }
        sent += await Paced(total, a.DurationMs, async chunk => { await s.WriteAsync(chunk, cancellation); return chunk.Length; });
        await s.FlushAsync(cancellation);
        if (a.LingerMs > 0) await Task.Delay(a.LingerMs);
        c.Client.Shutdown(SocketShutdown.Send);
        await Task.Delay(100);
        return new TruthSend(sc, a.Role, a.Tag, pid, pstart, "tcp", local.Address.ToString(), local.Port,
            addr.ToString(), port, sent, t0, DateTime.UtcNow, key);
    }

    private static async Task<TruthSend> Udp(string sc, Args a, int pid, DateTime pstart, IPAddress addr, int port, long total)
    {
        var t0 = DateTime.UtcNow;
        using var u = new UdpClient(addr.AddressFamily);
        u.Connect(addr, port);
        var local = (IPEndPoint)u.Client.LocalEndPoint!;
        var key = ScenarioKey(a, sc, pid);
        var header = key is null ? Array.Empty<byte>() : P1bProtocol.Header(key);
        // 每个数据报 1200 字节，低于常见 MTU，避免分片影响计数
        var payloadSize = 1200 - header.Length;
        var packet = new byte[1200];
        header.CopyTo(packet, 0);
        var sent = await Paced(total, a.DurationMs, async chunk =>
        {
            long n = 0;
            for (var off = 0; off < chunk.Length; off += payloadSize)
            {
                var payload = chunk.AsMemory(off, Math.Min(payloadSize, chunk.Length - off));
                if (header.Length == 0) n += await u.SendAsync(payload);
                else
                {
                    payload.CopyTo(packet.AsMemory(header.Length));
                    n += await u.SendAsync(packet.AsMemory(0, header.Length + payload.Length));
                }
            }
            return n;
        });
        if (key is not null && sent == 0) sent = await u.SendAsync(header);
        if (a.LingerMs > 0) await Task.Delay(a.LingerMs);
        return new TruthSend(sc, a.Role, a.Tag, pid, pstart, "udp", local.Address.ToString(), local.Port,
            addr.ToString(), port, sent, t0, DateTime.UtcNow, key);
    }

    /// <summary>把 total 字节分成 20 份，均匀分散在 durationMs 内发出。返回实际发出的字节数。</summary>
    private static async Task<long> Paced(long total, int durationMs, Func<byte[], Task<long>> send)
    {
        const int parts = 20;
        var per = total / parts;
        var rnd = new Random(42);
        long sent = 0;
        for (var i = 0; i < parts; i++)
        {
            var size = (int)(i == parts - 1 ? total - per * (parts - 1) : per);
            var chunk = new byte[size];
            rnd.NextBytes(chunk);
            sent += await send(chunk);
            if (durationMs > 0) await Task.Delay(durationMs / parts);
        }
        return sent;
    }

    private static async Task RunChild(Args a, IPEndPoint? target)
    {
        var exe = Environment.ProcessPath!;
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            ArgumentList =
            {
                "--role", "child", "--dir", a.Dir, "--scenario", "tcp4",
                "--bytes", a.ChildBytes.ToString(), "--duration-ms", "0", "--linger-ms", "0", "--tag", "child",
            },
        };
        if (target is not null)
        {
            psi.ArgumentList.Add("--target");
            psi.ArgumentList.Add(target.ToString());
            psi.ArgumentList.Add("--run-id");
            psi.ArgumentList.Add(a.RunId!);
        }
        using var p = Process.Start(psi)!;
        await p.WaitForExitAsync();
        if (p.ExitCode != 0) throw new InvalidOperationException($"子进程退出码 {p.ExitCode}");
    }

    /// <summary>解析本机名称，触发 DNS-Client 事件。只解析 localhost 和本机名，不向外查询任意域名。</summary>
    private static IEnumerable<TruthDns> ResolveNames(int pid, DateTime pstart)
    {
        foreach (var name in new[] { "localhost", Environment.MachineName })
        {
            bool ok;
            try { ok = Dns.GetHostAddresses(name).Length > 0; } catch { ok = false; }
            yield return new TruthDns(pid, pstart, name, ok, DateTime.UtcNow);
        }
    }

    /// <summary>写一个 256 KB 文件再完整读回，触发文件打开和读取事件。</summary>
    private static TruthFile WriteAndRead(Args a, int pid, DateTime pstart)
    {
        var t0 = DateTime.UtcNow;
        var path = Path.GetFullPath(Path.Combine(a.Dir, $"file-{pid}.bin"));
        var data = new byte[256 * 1024];
        new Random(7).NextBytes(data);
        File.WriteAllBytes(path, data);
        long read = 0;
        // 内核 FileIO 事件记录在文件系统层，读命中系统缓存也会产生 Read 事件，所以普通读取即可
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, FileOptions.None))
        {
            var buf = new byte[64 * 1024];
            int n;
            while ((n = fs.Read(buf, 0, buf.Length)) > 0) read += n;
        }
        return new TruthFile(pid, pstart, path, data.Length, read, t0, DateTime.UtcNow);
    }
}
