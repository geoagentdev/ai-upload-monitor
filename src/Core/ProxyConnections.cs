using System.Text.Json;
using System.Text.Json.Serialization;

namespace AiUploadMonitor.Core;

public sealed record ProxyConnectionRow(
    DateTime Utc, string Id, DateTime StartUtc, DateTime LastSeenUtc, string? Process, string Exe, string Tool,
    string? Type, string? Network, string? SourceIp, int? SourcePort, int? InboundPort,
    string? DestinationIp, int? DestinationPort, string? Host, string? SniffHost,
    long Upload, long Download, bool Closed,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool OpenAtStop = false);

public sealed record ProxySnapshotRow(DateTime Utc, string[] ActiveIds);

/// <summary>ETW 处理线程与代理轮询线程之间的短期归属证据。</summary>
public sealed class ProxyEtwConnections
{
    internal static readonly TimeSpan Retention = TimeSpan.FromSeconds(5);
    private readonly object _gate = new();
    private readonly Dictionary<(string Exe, string Network, int Port), List<(DateTime Utc, string Tool)>> _recent = new();

    public void Observe(DateTime utc, string exe, string network, int port, string tool)
    {
        if (port is <= 0 or > 65535) return;
        var key = Key(exe, network, port);
        lock (_gate)
        {
            if (!_recent.TryGetValue(key, out var observations)) _recent[key] = observations = new();
            observations.Add((utc, tool));
        }
    }

    internal string? Match(string exe, string network, int port, DateTime start, DateTime lastSeen)
    {
        lock (_gate)
        {
            if (!_recent.TryGetValue(Key(exe, network, port), out var observations)) return null;
            return observations.FindLast(o => o.Utc >= start && o.Utc <= lastSeen).Tool;
        }
    }

    internal void Prune(DateTime cutoff)
    {
        lock (_gate)
        {
            foreach (var (key, observations) in _recent)
            {
                observations.RemoveAll(o => o.Utc < cutoff);
                if (observations.Count == 0) _recent.Remove(key);
            }
        }
    }

    private static (string, string, int) Key(string exe, string network, int port) =>
        (Path.GetFileName(exe).ToUpperInvariant(), network.ToUpperInvariant(), port);
}

/// <summary>只用成功的 mihomo 快照更新连接记录和在场 ID。</summary>
public sealed class ProxyConnectionTracker(ToolRules rules, ProxyEtwConnections? etw = null)
{
    private static readonly JsonSerializerOptions ApiJson = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
    private readonly Dictionary<string, ProxyConnectionRow> _active = new(StringComparer.Ordinal);
    private readonly HashSet<string> _seen = new(StringComparer.Ordinal);
    // 等待 ETW 授权的记录始终留在内存，不能参与输出或在场心跳。
    private Dictionary<string, ProxyConnectionRow> _pending = new(StringComparer.Ordinal);

    private sealed record Snapshot([property: JsonRequired] Connection?[]? Connections);
    private sealed record Connection(string? Id, DateTimeOffset Start, long Upload, long Download, Metadata? Metadata);
    private sealed record Metadata(
        string? Process, string? ProcessPath, string? Type, string? Network, string? SourceIP,
        JsonElement SourcePort, JsonElement InboundPort, string? DestinationIP, JsonElement DestinationPort,
        string? Host, string? SniffHost);

    public (List<ProxyConnectionRow> Rows, ProxySnapshotRow Presence) Observe(string json, DateTime utc)
    {
        var snapshot = JsonSerializer.Deserialize<Snapshot>(json, ApiJson) ?? throw new JsonException();
        PrunePending(utc);
        var current = new Dictionary<string, ProxyConnectionRow>(StringComparer.Ordinal);
        var pending = new Dictionary<string, ProxyConnectionRow>(StringComparer.Ordinal);
        foreach (var connection in snapshot.Connections ?? [])
        {
            if (connection is null) throw new JsonException();
            var meta = connection.Metadata;
            var exe = string.IsNullOrWhiteSpace(meta?.ProcessPath) ? meta?.Process : meta.ProcessPath;
            var port = meta is null ? null : Port(meta.SourcePort);
            var start = connection.Start.UtcDateTime;
            var tool = rules.MatchExe(exe ?? "") ?? MatchEtw(exe, meta?.Network, port, start, utc);
            var id = connection.Id;
            if (tool is null && id is not null && _active.TryGetValue(id, out var prior))
            {
                // 连接仍在列表中。缺少新的归属证据时，保留已验证的元数据，只更新计数。
                current[id] = prior with { LastSeenUtc = utc, Upload = connection.Upload, Download = connection.Download };
                continue;
            }
            if (meta is null || (tool is null && (etw is null || !HasSource(exe, meta.Network, port)))) continue;
            if (string.IsNullOrWhiteSpace(id) || connection.Start == default)
            {
                if (tool is not null) throw new JsonException();
                continue;
            }
            if (_seen.Contains(id) && !_active.ContainsKey(id)) continue;
            var row = new ProxyConnectionRow(
                utc, id, start, utc, meta.Process, exe!, tool ?? "", meta.Type, meta.Network,
                meta.SourceIP, port, Port(meta.InboundPort), meta.DestinationIP, Port(meta.DestinationPort),
                meta.Host, meta.SniffHost, connection.Upload, connection.Download, Closed: false);
            if (tool is not null) current[id] = row;
            else pending[id] = row;
        }

        var rows = new List<ProxyConnectionRow>();
        foreach (var (id, row) in current)
        {
            if (_seen.Add(id)) rows.Add(row);
            else if (!_active.ContainsKey(id)) continue;
            _active[id] = row;
        }
        foreach (var id in _active.Keys.Where(id => !current.ContainsKey(id)).ToList())
        {
            rows.Add(_active[id] with { Utc = utc, Closed = true });
            _active.Remove(id);
        }

        foreach (var (id, previous) in _pending)
        {
            if (_seen.Contains(id) || pending.ContainsKey(id)) continue;
            var closed = previous.Closed ? previous : previous with { Utc = utc, Closed = true };
            if (!TryWritePending(closed, rows)) pending[id] = closed;
        }
        _pending = pending;
        return (rows, new ProxySnapshotRow(utc, _active.Keys.ToArray()));
    }

    public void PrunePending(DateTime utc)
    {
        if (etw is null) return;
        var cutoff = utc - ProxyEtwConnections.Retention;
        etw.Prune(cutoff);
        foreach (var row in _pending.Values.Where(row => row.LastSeenUtc < cutoff).ToList())
            _pending.Remove(row.Id);
    }

    public List<ProxyConnectionRow> Finish(DateTime utc)
    {
        var rows = _active.Values.Select(row => row with { Utc = utc, Closed = true, OpenAtStop = true }).ToList();
        _active.Clear();
        PrunePending(utc);
        foreach (var row in _pending.Values)
            TryWritePending(row.Closed ? row : row with { Utc = utc, Closed = true, OpenAtStop = true }, rows);
        _pending.Clear();
        return rows;
    }

    private bool TryWritePending(ProxyConnectionRow row, List<ProxyConnectionRow> rows)
    {
        var tool = MatchEtw(row.Exe, row.Network, row.SourcePort, row.StartUtc, row.LastSeenUtc);
        if (tool is null) return false;
        _seen.Add(row.Id);
        rows.Add(row with { Tool = tool, Utc = row.LastSeenUtc, Closed = false, OpenAtStop = false });
        rows.Add(row with { Tool = tool });
        return true;
    }

    private string? MatchEtw(string? exe, string? network, int? port, DateTime start, DateTime lastSeen) =>
        etw is not null && start != DateTime.MinValue && HasSource(exe, network, port)
            ? etw.Match(exe!, network!, port!.Value, start, lastSeen)
            : null;

    private static bool HasSource(string? exe, string? network, int? port) =>
        !string.IsNullOrWhiteSpace(exe) && !string.IsNullOrWhiteSpace(network) && port.HasValue;

    private static int? Port(JsonElement value)
    {
        var port = value.ValueKind switch
        {
            JsonValueKind.Number when value.TryGetInt32(out var n) => n,
            JsonValueKind.String when int.TryParse(value.GetString(), out var n) => n,
            _ => 0,
        };
        return port is > 0 and <= 65535 ? port : null;
    }
}
