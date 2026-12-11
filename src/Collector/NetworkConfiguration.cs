using System.ComponentModel;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using AiUploadMonitor.Core;
using Microsoft.Win32;

namespace AiUploadMonitor.Collector;

internal static class NetworkConfiguration
{
    public static NetworkInterface[] ActiveInterfaces() => NetworkInterface.GetAllNetworkInterfaces()
        .Where(adapter => adapter.OperationalStatus == OperationalStatus.Up).ToArray();

    public static NetguardProxyState ProxyState(NetworkInterface[] adapters, Regex[] tunPatterns)
    {
        var tun = adapters.Where(adapter => tunPatterns.Any(pattern =>
                pattern.IsMatch(adapter.Name) || pattern.IsMatch(adapter.Description)))
            .SelectMany(adapter => adapter.GetIPProperties().UnicastAddresses)
            .Select(address => address.Address.ToString()).Distinct().Order(StringComparer.Ordinal).ToArray();
        using var key = Registry.CurrentUser.OpenSubKey(RegistryNetguard.InternetSettings);
        var endpoints = key?.GetValue("ProxyEnable") is int enabled && enabled != 0
            ? LoopbackEndpoints(key.GetValue("ProxyServer") as string) : [];
        return new NetguardProxyState(tun, endpoints);
    }

    internal static string[] LoopbackEndpoints(string? server)
    {
        var endpoints = new HashSet<string>(StringComparer.Ordinal);
        foreach (var entry in (server ?? "").Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            var endpoint = entry[(entry.IndexOf('=') + 1)..].Trim();
            if (!endpoint.Contains("://", StringComparison.Ordinal)) endpoint = "http://" + endpoint;
            if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri)) continue;
            if (uri.IdnHost.Equals("localhost", StringComparison.OrdinalIgnoreCase))
            {
                endpoints.Add($"127.0.0.1:{uri.Port}");
                endpoints.Add($"[::1]:{uri.Port}");
            }
            else if (IPAddress.TryParse(uri.IdnHost, out var ip))
            {
                if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
                if (IPAddress.IsLoopback(ip)) endpoints.Add(Endpoint.Format(ip, uri.Port));
            }
        }
        return endpoints.Order(StringComparer.Ordinal).ToArray();
    }

    internal sealed record Summary(int Count, string Sha256, string[] Sample);
    private static Summary Summarize(IEnumerable<string> entries, Func<string, bool> includeInSample)
    {
        var sorted = entries.Order(StringComparer.Ordinal).ToArray();
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\n', sorted))));
        return new Summary(sorted.Length, hash, sorted.Where(includeInSample).Take(16).ToArray());
    }

    public static Summary Dns(NetworkInterface[] adapters) => Summarize(adapters
        .Where(adapter => adapter.NetworkInterfaceType != NetworkInterfaceType.Loopback)
        .Select(adapter => (adapter.Id, Servers: string.Join(", ", adapter.GetIPProperties().DnsAddresses)))
        .Where(item => item.Servers.Length > 0).Select(item => $"{item.Id} {item.Servers}"), _ => true);

    public static Summary Routes()
    {
        var status = GetIpForwardTable2(0 /* AF_UNSPEC */, out var table);
        if (status != 0) throw new Win32Exception((int)status);
        try
        {
            var count = Marshal.ReadInt32(table);
            var size = Marshal.SizeOf<RouteRow>();
            var entries = new List<string>(count);
            for (var i = 0; i < count; i++)
            {
                // The table's first row is aligned to its 8-byte NET_LUID.
                var row = Marshal.PtrToStructure<RouteRow>(table + 8 + i * size);
                entries.Add($"{row.Destination.Address}/{row.PrefixLength} via {row.NextHop.Address} if {row.InterfaceIndex} metric {row.Metric}");
            }
            return Summarize(entries, entry => entry.StartsWith("0.0.0.0/0 ", StringComparison.Ordinal) ||
                entry.StartsWith("::/0 ", StringComparison.Ordinal));
        }
        finally { FreeMibTable(table); }
    }

    [StructLayout(LayoutKind.Explicit, Size = 28)]
    private struct SockaddrInet
    {
        [FieldOffset(0)] public ushort Family;
        [FieldOffset(4)] public uint V4;
        [FieldOffset(8)] public ulong V6First;
        [FieldOffset(16)] public ulong V6Second;
        [FieldOffset(24)] public uint Scope;
        public readonly IPAddress Address => Family == 23
            ? new IPAddress([.. BitConverter.GetBytes(V6First), .. BitConverter.GetBytes(V6Second)], Scope)
            : new IPAddress(BitConverter.GetBytes(V4));
    }

    [StructLayout(LayoutKind.Explicit, Size = 104)]
    private struct RouteRow
    {
        [FieldOffset(8)] public uint InterfaceIndex;
        [FieldOffset(12)] public SockaddrInet Destination;
        [FieldOffset(40)] public byte PrefixLength;
        [FieldOffset(44)] public SockaddrInet NextHop;
        [FieldOffset(84)] public uint Metric;
    }

    [DllImport("iphlpapi.dll")]
    private static extern uint GetIpForwardTable2(ushort family, out IntPtr table);

    [DllImport("iphlpapi.dll")]
    private static extern void FreeMibTable(IntPtr table);
}
