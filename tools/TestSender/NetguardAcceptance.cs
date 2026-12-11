using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Text;
using System.Text.RegularExpressions;
using AiUploadMonitor.Core;
using Microsoft.Win32;

internal static class NetguardAcceptance
{
    public static async Task<int> Run(string scenario, Args args, DateTime start)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var time = DateTime.UtcNow;
        int? child = null;
        var sends = new List<TruthSend>();
        switch (scenario)
        {
            case "netguard-proxy":
                RewriteProxyServer();
                break;
            case "netguard-network":
                try { await SendPair(args, start, sends); }
                catch (SocketException ex)
                {
                    Console.Error.WriteLine($"场景 5 TCP 失败，Winsock {ex.NativeErrorCode}: {ex.Message}");
                    return 1;
                }
                break;
            default:
                child = await Firewall(scenario, args.RuleName);
                break;
        }
        Json.WriteFile(Path.Combine(args.Dir, $"netguard-{Environment.ProcessId}.json"),
            new { ProcessId = Environment.ProcessId, ChildPid = child, Scenario = scenario, StartedUtc = time, EndedUtc = DateTime.UtcNow, Sends = sends });
        return 0;
    }

    private static async Task<int> Firewall(string scenario, string? name)
    {
        if (name is null || !Regex.IsMatch(name, @"\AAIUM-P2B-TEST-[a-f0-9-]+\z", RegexOptions.CultureInvariant))
            throw new ArgumentException("测试防火墙规则需要 AIUM-P2B-TEST- 前缀和十六进制后缀");
        var root = Environment.GetFolderPath(Environment.SpecialFolder.System);
        string exe;
        string[] arguments;
        switch (scenario)
        {
            case "netguard-netsh-add":
                exe = "netsh.exe";
                arguments = ["advfirewall", "firewall", "add", "rule", $"name={name}", "dir=in", "action=block", "enable=no"];
                break;
            case "netguard-netsh-modify":
                exe = "netsh.exe";
                arguments = ["advfirewall", "firewall", "set", "rule", $"name={name}", "new", "description=AIUM-P2B modified"];
                break;
            case "netguard-netsh-delete":
                exe = "netsh.exe";
                arguments = ["advfirewall", "firewall", "delete", "rule", $"name={name}"];
                break;
            default:
                exe = @"WindowsPowerShell\v1.0\powershell.exe";
                var command = scenario switch
                {
                    "netguard-powershell-add" => $"New-NetFirewallRule -PolicyStore PersistentStore -Name '{name}' -DisplayName '{name}' -Direction Inbound -Action Block -Enabled False",
                    "netguard-powershell-modify" => $"Set-NetFirewallRule -PolicyStore PersistentStore -Name '{name}' -Description 'AIUM-P2B modified'",
                    "netguard-powershell-delete" => $"Remove-NetFirewallRule -PolicyStore PersistentStore -Name '{name}'",
                    _ => throw new ArgumentException($"未知 P2b 场景 {scenario}"),
                };
                arguments = ["-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; " + command];
                break;
        }
        var info = new ProcessStartInfo(Path.Combine(root, exe)) { UseShellExecute = false };
        foreach (var arg in arguments) info.ArgumentList.Add(arg);
        using var process = Process.Start(info) ?? throw new InvalidOperationException("无法启动测试子进程");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try
        {
            await process.WaitForExitAsync(timeout.Token);
            if (process.ExitCode != 0) throw new InvalidOperationException($"{scenario} 退出码 {process.ExitCode}");
            return process.Id;
        }
        finally
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
                await process.WaitForExitAsync();
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static void RewriteProxyServer()
    {
        using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", writable: true)
            ?? throw new InvalidOperationException("找不到当前用户 Internet Settings");
        var value = key.GetValue("ProxyServer", null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        if (value is not string) throw new InvalidOperationException("当前用户没有可原样写回的 ProxyServer 字符串");
        var kind = key.GetValueKind("ProxyServer");
        if (kind is not (RegistryValueKind.String or RegistryValueKind.ExpandString))
            throw new InvalidOperationException("ProxyServer 注册表值类型不是字符串");
        key.SetValue("ProxyServer", value, kind);
    }

    private static async Task SendPair(Args args, DateTime start, List<TruthSend> truth)
    {
        if (!IPAddress.TryParse(args.PhysicalAddress, out var physical) || physical.AddressFamily != AddressFamily.InterNetwork ||
            IPAddress.IsLoopback(physical) || physical.Equals(IPAddress.Any))
            throw new ArgumentException("场景 5 需要物理网卡的 IPv4 地址");
        var (host, port) = P1bProtocol.ParseTarget(args.Target ?? "");
        if (!IPAddress.TryParse(host, out var target) || target.AddressFamily != AddressFamily.InterNetwork ||
            IPAddress.IsLoopback(target) || target.Equals(IPAddress.Any))
            throw new ArgumentException("场景 5 需要受控接收端的非回环 IPv4 地址");
        IPEndPoint? proxy = null;
        if (args.LoopbackProxy is not null &&
            (!IPEndPoint.TryParse(args.LoopbackProxy, out proxy) || !IPAddress.IsLoopback(proxy.Address)))
            throw new ArgumentException("系统代理验收仅支持回环 HTTP CONNECT 端点");
        var adapter = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(nic =>
            nic.OperationalStatus == OperationalStatus.Up &&
            nic.GetIPProperties().UnicastAddresses.Any(entry => entry.Address.Equals(physical)));
        var interfaceIndex = adapter?.GetIPProperties().GetIPv4Properties()?.Index
            ?? throw new ArgumentException($"源 IPv4 {physical} 未分配给活动网卡");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        await Task.Delay(1000, timeout.Token);
        Console.WriteLine($"场景 5 正常连接 {(proxy ?? new IPEndPoint(target, port))}");
        truth.Add(await Sender.Tcp("tcp4", args, Environment.ProcessId, start, target, port, 4096,
            proxy: proxy, cancellation: timeout.Token));
        await Task.Delay(1500, timeout.Token);
        Console.WriteLine($"场景 5 物理网卡连接 {physical} (ifIndex={interfaceIndex}) -> {target}:{port}");
        truth.Add(await Sender.Tcp("tcp4-bound", args, Environment.ProcessId, start, target, port, 4096,
            bind: physical, cancellation: timeout.Token, interfaceIndex: interfaceIndex));
    }

    internal static async Task ConnectProxy(NetworkStream stream, IPEndPoint target, CancellationToken cancellation)
    {
        var connect = Encoding.ASCII.GetBytes($"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        await stream.WriteAsync(connect, cancellation);
        var byteBuffer = new byte[1];
        var header = new StringBuilder();
        while (header.Length < 8192 && await stream.ReadAsync(byteBuffer, cancellation) == 1)
        {
            header.Append((char)byteBuffer[0]);
            if (header.Length < 4 || header[^4] != '\r' || header[^3] != '\n' || header[^2] != '\r' || header[^1] != '\n')
                continue;
            var status = header.ToString().Split(' ', 3);
            if (status.Length > 1 && status[1] == "200") return;
            break;
        }
        throw new IOException("回环代理没有接受到受控接收端的 HTTP CONNECT");
    }
}
