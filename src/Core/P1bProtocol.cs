using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json.Serialization;

namespace AiUploadMonitor.Core;

public static class P1bProtocol
{
    public const int MaxHeaderBytes = 512;
    public const string InvalidKey = "invalid";

    public static string Key(string runId, string role, int pid, string scenario, string tag)
    {
        if (tag.Length == 0) tag = "-";
        if (pid <= 0 || !IsSegment(runId) || !IsSegment(role) || !IsSegment(scenario) || !IsSegment(tag))
            throw new ArgumentException("场景键各段必须是非空可打印 ASCII，不含空格或斜杠，且 PID 必须为正整数");
        var key = $"{runId}/{role}/{pid.ToString(CultureInfo.InvariantCulture)}/{scenario}/{tag}";
        if (key.Length + 6 > MaxHeaderBytes) throw new ArgumentException("P1B1 头超过 512 字节");
        return key;
    }

    public static byte[] Header(string key) => Encoding.ASCII.GetBytes($"P1B1 {key}\n");

    public static (string Host, int Port) ParseTarget(string value)
    {
        var parts = value.Split(':');
        if (parts.Length != 2 || string.IsNullOrWhiteSpace(parts[0]) ||
            !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port is < 1 or > 65535)
            throw new ArgumentException("--target 格式：IPv4 地址或主机名:端口");
        return (parts[0], port);
    }

    public static string? NormalizeEndpoint(string? endpoint)
    {
        var separator = endpoint?.LastIndexOf(':') ?? -1;
        if (separator < 1 || !int.TryParse(endpoint.AsSpan(separator + 1), NumberStyles.None,
                CultureInfo.InvariantCulture, out var port) || port is < 1 or > 65535)
            return null;

        var address = endpoint.AsSpan(0, separator);
        if (address[0] == '[' && address[^1] == ']') address = address[1..^1];
        return IPAddress.TryParse(address, out var ip) ? Format(ip, port) : null;
    }

    private static string Format(IPAddress ip, int port) =>
        Endpoint.Format(ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip, port);

    internal static string? Remote(TruthSend send) =>
        IPAddress.TryParse(send.RemoteAddr, out var ip) ? Format(ip, send.RemotePort) : null;

    internal static string? KeyRunId(string key)
    {
        if (key.Length + 6 > MaxHeaderBytes) return null;
        var parts = key.Split('/');
        return parts.Length == 5 && parts.All(IsSegment) && parts[2][0] is >= '1' and <= '9' &&
            parts[2].All(char.IsAsciiDigit) ? parts[0] : null;
    }

    internal static bool MatchesKey(TruthSend send)
    {
        if (send.Key is not { } key) return false;
        var slash = key.IndexOf('/');
        if (slash < 1) return false;
        try { return key == Key(key[..slash], send.Role, send.Pid, send.Scenario, send.Tag); }
        catch (ArgumentException) { return false; }
    }

    private static bool IsSegment(string value) => value.Length > 0 && value.All(c => c is >= '!' and <= '~' and not '/');
}

public sealed record RemoteReceiverSummary(
    [property: JsonRequired] int Port,
    [property: JsonRequired] Dictionary<string, RemoteReceiverCount> Counts,
    DateTimeOffset? GeneratedUtc = null,
    long? Seq = null);

public sealed record RemoteReceiverCount(
    [property: JsonRequired] string Proto,
    [property: JsonRequired] long BytesReceived,
    [property: JsonRequired] long TcpConnections,
    [property: JsonRequired] long UdpPackets,
    [property: JsonRequired] DateTime FirstUtc,
    [property: JsonRequired] DateTime LastUtc);
