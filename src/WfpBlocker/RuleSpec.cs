using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace AiUploadMonitor.Wfp;

internal sealed class RemoteNetwork
{
    internal byte[] Bytes { get; }
    internal byte Prefix { get; }
    internal bool IsV4 => Bytes.Length == 4;
    internal uint V4Address => BinaryPrimitives.ReadUInt32BigEndian(Bytes);
    internal uint V4Mask => Prefix == 0 ? 0 : uint.MaxValue << (32 - Prefix);

    private RemoteNetwork(byte[] bytes, byte prefix)
    {
        Bytes = bytes;
        Prefix = prefix;
        for (int i = 0; i < bytes.Length; i++)
        {
            int bits = Math.Clamp(prefix - i * 8, 0, 8);
            bytes[i] &= (byte)(0xff << (8 - bits));
        }
    }

    internal static RemoteNetwork Parse(string value)
    {
        string[] parts = value.Split('/');
        if (parts.Length > 2 || parts[0].Contains('%') ||
            !IPAddress.TryParse(parts[0], out IPAddress? ip))
            throw new ArgumentException("remote must be an IPv4 or IPv6 address or CIDR.");

        int bits = ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        int prefix = bits;
        if (parts.Length == 2 &&
            (!int.TryParse(parts[1], System.Globalization.NumberStyles.None, null, out prefix) ||
             prefix > bits))
            throw new ArgumentException("Invalid remote CIDR prefix.");
        if (ip.IsIPv4MappedToIPv6)
        {
            if (prefix < 96)
                throw new ArgumentException("An IPv4-mapped CIDR needs a prefix of at least 96.");
            ip = ip.MapToIPv4();
            prefix -= 96;
        }
        return new(ip.GetAddressBytes(), (byte)prefix);
    }

    internal bool Contains(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();
        byte[] bytes = address.GetAddressBytes();
        return bytes.Length == Bytes.Length &&
            new RemoteNetwork(bytes, Prefix).Bytes.AsSpan().SequenceEqual(Bytes);
    }

    internal RemoteNetwork AsMappedV6() =>
        new(new IPAddress(Bytes).MapToIPv6().GetAddressBytes(), (byte)(96 + Prefix));

    public override string ToString() => $"{new IPAddress(Bytes)}/{Prefix}";
}

internal sealed record RuleRequest(string Name, string Program, string Remote, ushort[]? RemotePorts, byte? Protocol)
{
    internal IEnumerable<RuleSpec> Expand()
    {
        if (string.IsNullOrWhiteSpace(Name) || Name.Length > 128 || Name.Any(char.IsControl))
            throw new ArgumentException("Each rule requires a name of 1 to 128 characters.");
        if (string.IsNullOrWhiteSpace(Program) || !Path.IsPathFullyQualified(Program) ||
            Program.Contains('\0') || !Path.GetExtension(Program).Equals(".exe", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("program must be an absolute .exe path.");
        if (string.IsNullOrWhiteSpace(Remote))
            throw new ArgumentException("Each rule requires a remote address.");

        RemoteNetwork network = RemoteNetwork.Parse(Remote);
        string program = Path.GetFullPath(Program);
        IEnumerable<ushort?> ports = [null];
        if (RemotePorts is { Length: > 0 })
        {
            if (Protocol is not (6 or 17) || RemotePorts.Contains((ushort)0))
                throw new ArgumentException("Ports must be 1 to 65535 and require TCP (6) or UDP (17).");
            ports = RemotePorts.Distinct().Order().Select(port => (ushort?)port);
        }
        foreach (ushort? port in ports)
        {
            yield return new(Name, program, network, port, Protocol);
            // IPv4 on a dual-stack socket can be authorized at the IPv6 ALE layer.
            if (network.IsV4)
                yield return new(Name, program, network.AsMappedV6(), port, Protocol);
        }
    }
}

internal sealed record RuleSpec(string Name, string Program, RemoteNetwork Network, ushort? Port, byte? Protocol)
{
    internal Guid Key
    {
        get
        {
            byte[] data = JsonSerializer.SerializeToUtf8Bytes(
                new object?[] { WfpEngine.ProviderKey, Name, Program.ToUpperInvariant(), Network.ToString(), Port, Protocol });
            byte[] hash = SHA256.HashData(data);
            hash[6] = (byte)((hash[6] & 0x0f) | 0x80);
            hash[8] = (byte)((hash[8] & 0x3f) | 0x80);
            return new Guid(hash.AsSpan(0, 16), bigEndian: true);
        }
    }
}

internal sealed record InstalledFilter(
    string Name, Guid FilterKey,
    [property: JsonNumberHandling(JsonNumberHandling.WriteAsString | JsonNumberHandling.AllowReadingFromString)]
    ulong FilterId,
    string Application, string Remote, ushort? Port, byte? Protocol,
    DateTimeOffset ValidFromUtc, DateTimeOffset? ValidToUtc = null);

internal sealed record FilterEntry(
    string Name, Guid FilterKey,
    [property: JsonNumberHandling(JsonNumberHandling.WriteAsString)] ulong FilterId,
    bool Persistent);
