using System.Text.Json.Serialization;

namespace AiUploadMonitor.Core;

/// <summary>
/// 一个进程实例。PID 会被系统重用，所以用"开机标识 + PID + 创建时间"三者才能唯一确定一个进程。
/// </summary>
public sealed class ProcInstance
{
    public required string Key { get; init; }
    public required int Pid { get; init; }
    /// <summary>创建时间（UTC）。为 null 表示没拿到创建时间的占位实例（比如监控启动前就在、又读不到信息的进程）。</summary>
    public DateTime? CreateUtc { get; init; }
    public int ParentPid { get; init; }
    public string? ParentKey { get; init; }
    public string Exe { get; init; } = "";
    public string? ImagePath { get; set; }
    public bool? Elevated { get; set; }
    public string? CommandLine { get; set; }
    public string? Tool { get; init; }
    public bool Tracked { get; init; }
    public DateTime? ExitUtc { get; set; }
}

/// <summary>windows.jsonl 的一行：一个时间窗内，某进程实例对某个远端的收发汇总。</summary>
public sealed record WindowRow(
    DateTime WindowStart,
    DateTime WindowEnd,
    string Proc,
    int Pid,
    DateTime? ProcCreateUtc,
    string Exe,
    string? Tool,
    bool Tracked,
    string Proto,
    string Remote,
    long SentBytes,
    long RecvBytes,
    long Events,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool Late = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] int? LocalPort = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string[]? LocalRecvAddresses = null);

/// <summary>health.jsonl 的一行：一个时间窗内采集本身的健康情况。ETW 字段在降级模式下为 null（不适用）。</summary>
public sealed record HealthRow(
    DateTime WindowStart,
    DateTime WindowEnd,
    string Mode,
    long? EtwEventsLost,
    long? EtwBuffersLost,
    long QueueDropped,
    bool CollectorGap,
    string? GapReason = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool Late = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? ProxyStatus = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? ProxyReason = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] long NetguardSuppressed = 0,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? NetguardStatus = null);

/// <summary>events.jsonl 的一行：规范化后的原始事件。不同类型只填各自用得上的字段。</summary>
public sealed record EventRecord
{
    public DateTime Utc { get; init; }
    /// <summary>process_start / process_stop / net / tcp_retransmit / dns / file_create / file_read / file_read_done</summary>
    public string Type { get; init; } = "";
    public string? Proc { get; init; }
    public int Pid { get; init; }
    public string? Exe { get; init; }
    public string? Tool { get; init; }
    public bool Tracked { get; init; }
    public string? Provider { get; init; }
    public int? EventId { get; init; }
    public int? Version { get; init; }
    public string? EventName { get; init; }
    public int? ParentPid { get; init; }
    public string? ParentProc { get; init; }
    public string? CommandLine { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
    public bool? Elevated { get; init; }
    public NetguardDetail? Netguard { get; init; }
    public NetguardProxyState? ProxyState { get; init; }
    public string? Proto { get; init; }
    public string? Direction { get; init; }
    public string? Local { get; init; }
    public string? Remote { get; init; }
    public long? Bytes { get; init; }
    public string? Path { get; init; }
    public string? RawPath { get; init; }
    public ulong? FileObject { get; init; }
    public ulong? FileKey { get; init; }
    public ulong? Irp { get; init; }
    public DateTime? ReadRequestUtc { get; init; }
    public Dictionary<string, string>? Payload { get; init; }
}

public sealed record NetguardDetail(
    string Operation, string Attribution, string? Pattern = null, string? RuleId = null,
    string? RuleName = null, string? ApplicationPath = null, string? ModifyingApplication = null,
    string? ModifyingUser = null, string? Direction = null, string? Action = null, bool? Enabled = null,
    string? RemoteAddresses = null, string? RemotePorts = null, string? Profiles = null,
    string? Setting = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)] object? Before = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)] object? After = null);

public sealed record NetguardProxyState(string[] TunAddresses, string[] LoopbackEndpoints, long Generation = 0);

/// <summary>降级模式下的"缺测"记录：这段时间的字节数拿不到，必须明说，不能当成 0。</summary>
public sealed record EStatsGapRow(DateTime Utc, string Proc, int Pid, string Proto, string Local, string Remote, string Reason, long? LastSentBytes);

/// <summary>采集器启动时写的运行信息，比对报告引用其中的系统版本、会话名等。</summary>
public sealed record RunInfo(
    string Mode,
    DateTime StartUtc,
    string OsVersion,
    string? DisplayVersion,
    string BootId,
    int WindowSeconds,
    string? KernelSessionName,
    string? TraceEventVersion,
    bool FileEvents,
    List<string> Notes,
    bool? RecordUntracked = null);

// ---------- 测试发包程序写的真值 ----------

/// <summary>一次受控发送的真值：发送方自己数的字节。</summary>
public sealed record TruthSend(
    string Scenario,
    string Role,
    string Tag,
    int Pid,
    DateTime ProcessStartUtc,
    string Proto,
    string LocalAddr,
    int LocalPort,
    string RemoteAddr,
    int RemotePort,
    long BytesSent,
    DateTime StartUtc,
    DateTime EndUtc,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    string? Key = null);

public sealed record TruthFile(int Pid, DateTime ProcessStartUtc, string Path, long BytesWritten, long BytesRead, DateTime StartUtc, DateTime EndUtc);

public sealed record TruthDns(int Pid, DateTime ProcessStartUtc, string Name, bool Resolved, DateTime Utc);

/// <summary>没能跑起来的场景（比如本机不允许某种连接），如实记下原因，比对报告里算"未测到"。</summary>
public sealed record TruthSkipped(int Pid, string Role, string Scenario, string Error, DateTime Utc);

public sealed class TruthContent
{
    public List<TruthSend> Sends { get; set; } = new();
    public List<TruthSkipped> Skipped { get; set; } = new();
    public List<TruthFile> Files { get; set; } = new();
    public List<TruthDns> Dns { get; set; } = new();
}

/// <summary>接收端数到的字节，按"协议 + 监听端口 + 发送方端口"分开。</summary>
public sealed record ReceiverCount(string Proto, int ListenPort, string SenderAddr, int SenderPort, long BytesReceived);

public sealed class ReceiverContent
{
    public int Pid { get; set; }
    public DateTime ProcessStartUtc { get; set; }
    public List<ReceiverCount> Counts { get; set; } = new();
}

public sealed class ReceiverPorts
{
    public int Tcp4 { get; set; }
    public int Tcp6 { get; set; }
    public int Udp4 { get; set; }
    public int Udp6 { get; set; }
}

/// <summary>
/// 内核网络事件里哪一端是本机、哪一端是远端。2026-12-02 P1a 实测（Windows 11 26H2，TcpIp/UdpIp v2）：
/// - TCP 收发事件：saddr/sport 始终是本机端，daddr/dport 始终是远端；
/// - UDP 事件按数据包方向记：发送时 daddr 是远端，接收时 saddr 才是远端（daddr 是本机监听端口）。
/// </summary>
public static class NetOrientation
{
    public static (System.Net.IPAddress? LocalAddr, int LocalPort, System.Net.IPAddress? RemoteAddr, int RemotePort) Orient(
        string proto, bool send, System.Net.IPAddress? saddr, int sport, System.Net.IPAddress? daddr, int dport) =>
        proto == "udp" && !send ? (daddr, dport, saddr, sport) : (saddr, sport, daddr, dport);
}

/// <summary>端点格式化：IPv4 写 192.0.2.10:80，IPv6 写 [::1]:80，比对时按最后一个冒号拆端口。</summary>
public static class Endpoint
{
    public static string Format(System.Net.IPAddress? addr, int port)
    {
        if (addr is null) return $"?:{port}";
        return addr.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
            ? $"[{addr}]:{port}"
            : $"{addr}:{port}";
    }

    public static int Port(string endpoint)
    {
        var i = endpoint.LastIndexOf(':');
        return i >= 0 && int.TryParse(endpoint.AsSpan(i + 1), out var p) ? p : -1;
    }

    public static bool IsLoopback(string endpoint) =>
        endpoint.StartsWith("127.", StringComparison.Ordinal) || endpoint.StartsWith("[::1]", StringComparison.Ordinal);

    public static bool NeedsLocalPort(string endpoint)
    {
        if (!endpoint.StartsWith('[') && !IsLoopback(endpoint) &&
            !endpoint.StartsWith("198.18.", StringComparison.Ordinal) &&
            !endpoint.StartsWith("198.19.", StringComparison.Ordinal)) return false;
        if (!System.Net.IPEndPoint.TryParse(endpoint, out var parsed)) return false;
        var ip = parsed.Address;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (System.Net.IPAddress.IsLoopback(ip)) return true;
        return ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
            ip.GetAddressBytes() is [198, 18 or 19, _, _];
    }
}
