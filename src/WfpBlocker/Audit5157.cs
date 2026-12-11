using System.ComponentModel;
using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using System.Text.Json.Serialization;
using System.Xml;
using System.Xml.Linq;

namespace AiUploadMonitor.Wfp;

internal sealed record AuditEvent(
    string Record, DateTimeOffset Utc,
    [property: JsonNumberHandling(JsonNumberHandling.WriteAsString)] ulong FilterId,
    string? FilterOrigin, string Application, string DestAddress, ushort DestPort, byte Protocol, string? Direction);

internal sealed record AuditMatch(string Name, Guid FilterKey, AuditEvent Event);

internal static class Audit5157
{
    private const string SecurityProvider = "Microsoft-Windows-Security-Auditing";
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/win/2004/08/events/event";

    internal static AuditEvent? Parse(string xml)
    {
        using var text = new StringReader(xml);
        using var reader = XmlReader.Create(text, new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit, MaxCharactersInDocument = 1_000_000
        });
        XElement root = XElement.Load(reader);
        XElement? system = root.Element(Ns + "System");
        if (root.Name != Ns + "Event" || (string?)system?.Element(Ns + "EventID") != "5157" ||
            (string?)system?.Element(Ns + "Channel") != "Security" ||
            (string?)system?.Element(Ns + "Provider")?.Attribute("Name") != SecurityProvider)
            return null;

        string? record = (string?)system?.Element(Ns + "EventRecordID");
        string? utc = (string?)system?.Element(Ns + "TimeCreated")?.Attribute("SystemTime");
        var fields = new Dictionary<string, string>();
        foreach (XElement data in root.Element(Ns + "EventData")?.Elements(Ns + "Data") ?? [])
        {
            if ((string?)data.Attribute("Name") is string key && !fields.TryAdd(key, data.Value))
                return null;
        }
        if (string.IsNullOrEmpty(record) || !DateTimeOffset.TryParse(utc, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTimeOffset time) ||
            !ulong.TryParse(fields.GetValueOrDefault("FilterRTID"), NumberStyles.None, CultureInfo.InvariantCulture, out ulong id) ||
            id == 0 || !fields.TryGetValue("Application", out string? app) || string.IsNullOrWhiteSpace(app) ||
            !IPAddress.TryParse(fields.GetValueOrDefault("DestAddress"), out IPAddress? peer) ||
            !ushort.TryParse(fields.GetValueOrDefault("DestPort"), out ushort port) ||
            !byte.TryParse(fields.GetValueOrDefault("Protocol"), out byte protocol))
            return null;
        if (peer.IsIPv4MappedToIPv6)
            peer = peer.MapToIPv4();
        return new(record, time, id, fields.GetValueOrDefault("FilterOrigin"), app, peer.ToString(), port, protocol,
            fields.GetValueOrDefault("Direction"));
    }

    internal static List<AuditMatch> Reconcile(IEnumerable<string> events, InstalledFilter[] filters)
    {
        var candidates = filters.ToLookup(filter => filter.FilterId,
            filter => (Filter: filter, Network: RemoteNetwork.Parse(filter.Remote)));
        var matches = new List<AuditMatch>();
        foreach (string xml in events)
        {
            AuditEvent? evt = Parse(xml);
            if (evt is null || evt.Direction is "%%14592" ||
                string.Equals(evt.Direction, "Inbound", StringComparison.OrdinalIgnoreCase))
                continue;
            IPAddress peer = IPAddress.Parse(evt.DestAddress);
            var identities = candidates[evt.FilterId].Where(candidate =>
                candidate.Filter.FilterKey != Guid.Empty &&
                evt.Utc >= candidate.Filter.ValidFromUtc &&
                (candidate.Filter.ValidToUtc is null || evt.Utc <= candidate.Filter.ValidToUtc) &&
                string.Equals(DevicePath(evt.Application), DevicePath(candidate.Filter.Application),
                    StringComparison.OrdinalIgnoreCase) &&
                candidate.Network.Contains(peer) &&
                (candidate.Filter.Port is null || candidate.Filter.Port == evt.DestPort) &&
                (candidate.Filter.Protocol is null || candidate.Filter.Protocol == evt.Protocol))
                .Select(candidate => (candidate.Filter.Name, candidate.Filter.FilterKey)).Distinct().Take(2).ToArray();
            if (identities.Length == 1)
                matches.Add(new(identities[0].Name, identities[0].FilterKey, evt));
        }
        return matches;
    }

    private static string DevicePath(string path)
    {
        while (path.Contains(@"\\", StringComparison.Ordinal))
            path = path.Replace(@"\\", @"\", StringComparison.Ordinal);
        return path;
    }

    internal static IEnumerable<string> ReadSecurityLog(DateTimeOffset since)
    {
        long lookback = (long)Math.Max(0, Math.Ceiling((DateTimeOffset.UtcNow - since).TotalMilliseconds)) + 2000;
        string xpath = $"*[System[Provider[@Name='{SecurityProvider}'] and (EventID=5157) " +
            $"and TimeCreated[timediff(@SystemTime) <= {lookback.ToString(CultureInfo.InvariantCulture)}]]]";
        nint query = EvtQuery(0, "Security", xpath, 1); // EvtQueryChannelPath
        if (query == 0)
            throw LastError("EvtQuery(Security)");
        try
        {
            var entries = new nint[32];
            while (true)
            {
                if (!EvtNext(query, entries.Length, entries, 3000, 0, out int count))
                {
                    int code = Marshal.GetLastWin32Error();
                    if (code == 259) // ERROR_NO_MORE_ITEMS
                        yield break;
                    throw new Win32Exception(code, $"EvtNext(Security) failed ({code}).");
                }
                try
                {
                    for (int i = 0; i < count; i++)
                        yield return Render(entries[i]);
                }
                finally
                {
                    for (int i = 0; i < count; i++)
                        EvtClose(entries[i]);
                }
            }
        }
        finally { EvtClose(query); }
    }

    private static string Render(nint entry)
    {
        const int eventXml = 1;
        if (!EvtRender(0, entry, eventXml, 0, 0, out int size, out _) &&
            Marshal.GetLastWin32Error() != 122) // ERROR_INSUFFICIENT_BUFFER
            throw LastError("EvtRender(size)");
        nint buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (!EvtRender(0, entry, eventXml, size, buffer, out _, out _))
                throw LastError("EvtRender(xml)");
            return Marshal.PtrToStringUni(buffer)!;
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private static Win32Exception LastError(string operation)
    {
        int code = Marshal.GetLastWin32Error();
        return new Win32Exception(code, $"{operation} failed ({code}).");
    }

    [DllImport("wevtapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern nint EvtQuery(nint session, string path, string query, int flags);
    [DllImport("wevtapi.dll", SetLastError = true)]
    private static extern bool EvtNext(nint query, int size, [Out] nint[] entries, int timeout, int flags, out int count);
    [DllImport("wevtapi.dll", SetLastError = true)]
    private static extern bool EvtRender(nint context, nint entry, int flag, int size, nint buffer, out int used, out int count);
    [DllImport("wevtapi.dll")]
    private static extern bool EvtClose(nint handle);
}
