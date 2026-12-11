using System.Text;
using System.Text.Json;
using AiUploadMonitor.Collector;
using AiUploadMonitor.Core;

namespace AiUploadMonitor.Tests;

public sealed class NetguardTests
{
    private static readonly DateTime Start = new(2026, 12, 9, 8, 0, 0, DateTimeKind.Utc);
    private const string Rule = "AIUM-P2B-TEST-FIXTURE";
    private const string ToolPath = @"C:\Test\tool.exe";
    private const string NetshPath = @"C:\Windows\System32\netsh.exe";
    private const string Broker = @"C:\Windows\System32\wbem\WmiPrvSE.exe";

    [Fact]
    public void FirewallPullWaitsAfterEmptyAndContinuesAcrossBatchLimit()
    {
        using var available = new EventWaitHandle(false, EventResetMode.AutoReset);
        var state = new FirewallSubscription.DrainState();
        var calls = 0;
        bool ReadBatch() => ++calls <= 16;

        state.Read(available, ReadBatch);
        Assert.Equal(0, calls);
        available.Set();
        state.Read(available, ReadBatch);
        Assert.Equal(16, calls);
        state.Read(available, ReadBatch);
        Assert.Equal(17, calls);
        state.Read(available, ReadBatch);
        Assert.Equal(17, calls);
        available.Set();
        state.Read(available, ReadBatch);
        Assert.Equal(18, calls);
    }

    private static FirewallChange Parse(int id, DateTime time, string app) =>
        FirewallChange.Parse($"""
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
              <System><Provider Name="{FirewallChange.Provider}"/><EventID>{id}</EventID>
                <TimeCreated SystemTime="{time:O}"/></System>
              <EventData>
                <Data Name="RuleId">B893ECED-6247-40C4-B6CE-F5595B5CA298</Data><Data Name="RuleName">{Rule}</Data>
                <Data Name="ApplicationPath">{ToolPath}</Data><Data Name="Direction">1</Data>
                <Data Name="Action">3</Data><Data Name="Active">0</Data><Data Name="Profiles">7</Data>
                <Data Name="RemoteAddresses">192.0.2.0/24</Data><Data Name="RemotePorts">443</Data>
                <Data Name="ModifyingApplication">{app}</Data><Data Name="ModifyingUser">S-1-5-18</Data>
                <Data Name="ErrorCode">0</Data>
              </EventData>
            </Event>
            """)!;

    [Theory]
    [InlineData(2004, "add")]
    [InlineData(2097, "add")]
    [InlineData(2005, "modify")]
    [InlineData(2099, "modify")]
    [InlineData(2006, "delete")]
    [InlineData(2052, "delete")]
    public void FirewallManifestFields(int id, string operation)
    {
        var change = Parse(id, Start, Broker);
        Assert.Equal(Start, change.Utc);
        Assert.Equal(operation, change.Detail.Operation);
        Assert.Equal(Rule, change.Detail.RuleName);
        Assert.Equal("inbound", change.Detail.Direction);
        Assert.Equal("allow", change.Detail.Action);
        Assert.False(change.Detail.Enabled);
        Assert.Equal(ToolPath, change.Detail.ApplicationPath);
        Assert.Equal("192.0.2.0/24", change.Detail.RemoteAddresses);
        Assert.Equal("443", change.Detail.RemotePorts);
        Assert.Equal(Broker, change.Detail.ModifyingApplication);
        Assert.Equal("S-1-5-18", change.Detail.ModifyingUser);
    }

    [Theory]
    [InlineData(2002, "SettingValueDisplay")]
    [InlineData(2003, "SettingValueString")]
    [InlineData(2010, "NewProfile")]
    public void FirewallSettingsUseNamedFields(int id, string valueField)
    {
        var change = FirewallChange.Parse($"""
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
              <System><Provider Name="{FirewallChange.Provider}"/><EventID>{id}</EventID>
                <TimeCreated SystemTime="{Start:O}"/></System>
              <EventData><Data Name="{valueField}">current</Data><Data Name="SettingType">1</Data>
                <Data Name="OldProfile">2</Data></EventData>
            </Event>
            """);
        Assert.NotNull(change);
        Assert.Equal("setting", change.Detail.Operation);
        Assert.Equal("current", change.Detail.After);
        Assert.Equal(id == 2010 ? "2" : null, change.Detail.Before);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AttributionPrivacyAndElevation(bool recordUntracked)
    {
        const int root = 1001, child = 1002, noise = 1003, other = 1004;
        var options = new Options
        {
            Out = Path.Combine(AppContext.BaseDirectory, Guid.NewGuid().ToString("N")),
            TrackNames = ["tool.exe"], Proxy = false, MetadataOnly = true, RecordUntracked = recordUntracked,
        };
        try
        {
            using (var pipeline = new Pipeline(options, Start, "testboot"))
            {
                var etw = new EtwCollector(pipeline);
                pipeline.ApplySnapshot([new(root, 0, Start, "tool.exe", "hidden", ToolPath, true)]);
                etw.Handle(new EtwCollector.ProcStart(Start.AddSeconds(1), child, root, "netsh.exe",
                    $"netsh advfirewall firewall add rule name={Rule} secret", "Start", 0, NetshPath, null));
                etw.Handle(new EtwCollector.ProcStart(Start.AddSeconds(1), noise, 0, "other.exe",
                    null, "Start", 0, @"C:\Test\other.exe", true));
                etw.Handle(new EtwCollector.ProcStart(Start.AddSeconds(1), other, root, "child.exe",
                    null, "Start", 0, null, false));
                etw.Netguard.Firewall(Parse(2097, Start.AddMilliseconds(900), Broker)); // callback received out of order
                etw.Netguard.Firewall(Parse(2097, Start.AddSeconds(4), NetshPath));
                etw.Netguard.Firewall(Parse(2097, Start.AddSeconds(8), Broker)); // live command exceeds ±5 s
                etw.Handle(new EtwCollector.ProcStop(Start.AddSeconds(8.2), child, "End", 0));
                etw.Netguard.Firewall(Parse(2097, Start.AddSeconds(11), Broker));
                etw.Netguard.Firewall(Parse(2099, Start.AddSeconds(9), @"C:\Test\other.exe"));
                var unknown = Parse(2099, Start.AddSeconds(10), Broker);
                etw.Netguard.Firewall(unknown with
                {
                    Detail = unknown.Detail with { ApplicationPath = @"C:\Other\unrelated.exe" },
                });
                etw.Handle(new EtwCollector.RegistryWrite(Start.AddSeconds(1), child,
                    new ProxyWrite("key", @"HKCU\ProxyServer", "set", "127.0.0.1:7890", "127.0.0.1:7890")));
                etw.SettleNetguardEvents(Start.AddSeconds(21), final: true);
                etw.Handle(new EtwCollector.HostsWrite(Start.AddSeconds(1), child, 1, 8, @"C:\Windows\System32\drivers\etc\hosts"));
                etw.Handle(new EtwCollector.FileEnd(Start.AddSeconds(2), 1, 5, 0, "OpEnd", 1));
                etw.Handle(new EtwCollector.HostsWrite(Start.AddSeconds(2), noise, 2, 8, @"C:\Windows\System32\drivers\etc\hosts"));
                etw.Handle(new EtwCollector.FileEnd(Start.AddSeconds(3), 2, 5, 0, "OpEnd", 1));
                pipeline.FlushAll(Start.AddSeconds(21));
            }
            var path = Path.Combine(options.Out, "events.jsonl");
            var rows = Json.ReadJsonl<EventRecord>(path).ToList();
            var firewall = rows.Where(row => row.Type == "netguard_firewall").ToList();
            Assert.Equal(recordUntracked ? 6 : 4, firewall.Count);
            Assert.All(firewall.Take(3), row =>
            {
                Assert.Equal(child, row.Pid);
                Assert.Equal(Netguard.Attributed, row.Netguard!.Attribution);
            });
            Assert.Equal(Netguard.SystemCreated, firewall[3].Netguard!.Attribution);
            Assert.Equal(root, firewall[3].Pid);
            if (recordUntracked)
            {
                Assert.Equal(Netguard.Untracked, firewall[4].Netguard!.Attribution);
                Assert.Equal(Netguard.Unknown, firewall[5].Netguard!.Attribution);
                Assert.NotNull(firewall[4].Netguard!.Before);
            }
            Assert.Single(rows, row => row.Type == "netguard_command" && row.Netguard!.Pattern == "netsh_firewall_add");
            Assert.Single(rows, row => row.Type == "netguard_proxy");
            Assert.Equal(recordUntracked ? 2 : 1, rows.Count(row => row.Type == "netguard_hosts"));
            Assert.All(rows, row => Assert.Null(row.CommandLine));
            Assert.True(Assert.Single(rows, row => row.Type == "process_snapshot").Elevated);
            Assert.False(Assert.Single(rows, row => row.Type == "process_start" && row.Pid == other).Elevated);
            using var start = JsonDocument.Parse(File.ReadLines(path).Single(line => line.Contains("\"pid\":1002") &&
                line.Contains("\"type\":\"process_start\"")));
            Assert.Equal(JsonValueKind.Null, start.RootElement.GetProperty("elevated").ValueKind);
            Assert.Equal(recordUntracked ? 0 : 3,
                Json.ReadJsonl<HealthRow>(Path.Combine(options.Out, "health.jsonl")).Sum(row => row.NetguardSuppressed));
        }
        finally
        {
            if (Directory.Exists(options.Out)) Directory.Delete(options.Out, recursive: true);
        }
    }

    [Fact]
    public void SupplementaryEtwEventsCorrelateAcrossReadersAndPidReuse()
    {
        var options = new Options
        {
            Out = Path.Combine(AppContext.BaseDirectory, Guid.NewGuid().ToString("N")),
            TrackNames = ["tool.exe"], Proxy = false,
        };
        try
        {
            using (var pipeline = new Pipeline(options, Start, "testboot"))
            {
                var etw = new EtwCollector(pipeline);
                var data = new byte[48];
                BitConverter.GetBytes(1001).CopyTo(data, 0);
                BitConverter.GetBytes(Start.ToFileTimeUtc()).CopyTo(data, 12);
                BitConverter.GetBytes(1).CopyTo(data, 44);
                var evidence = Assert.IsType<EtwCollector.ProcessElevation>(EtwCollector.ReadElevation(Start, 4, data));
                Assert.Null(EtwCollector.ReadElevation(Start, 2, data));
                etw.Handle(evidence);
                etw.Handle(new EtwCollector.RegistryWrite(Start.AddMilliseconds(50), 1001,
                    new ProxyWrite("key", @"HKCU\ProxyServer", "set", "localhost:7890", "localhost:7890")));
                etw.Handle(new EtwCollector.ProcStart(Start.AddMilliseconds(5), 1001, 0, "tool.exe", null, "Start", 4));
                etw.Handle(new EtwCollector.ProcStop(Start.AddMilliseconds(100), 1001, "End", 4));
                etw.Handle(new EtwCollector.ProcStart(Start.AddSeconds(1), 1001, 0, "tool.exe", null, "Start", 4));
                etw.Handle(evidence); // replay for the exited instance
                etw.Handle(evidence with { Utc = Start.AddSeconds(1), Created = Start.AddSeconds(1), Value = false });
                etw.SettleNetguardEvents(Start.AddSeconds(3));
                pipeline.FlushAll(Start.AddSeconds(3));
            }
            var rows = Json.ReadJsonl<EventRecord>(Path.Combine(options.Out, "events.jsonl")).ToArray();
            var starts = rows.Where(row => row.Type == "process_start").ToArray();
            Assert.True(starts[0].Elevated);
            Assert.Null(starts[1].Elevated);
            var correction = Assert.Single(rows, row => row.Type == "process_snapshot");
            Assert.Equal(starts[1].Proc, correction.Proc);
            Assert.False(correction.Elevated);
            var proxy = Assert.Single(rows, row => row.Type == "netguard_proxy");
            Assert.Equal(starts[0].Proc, proxy.Proc);
            Assert.Equal("localhost:7890", ((JsonElement)proxy.Netguard!.After!).GetString());
        }
        finally
        {
            if (Directory.Exists(options.Out)) Directory.Delete(options.Out, recursive: true);
        }
    }

    [Fact]
    public void RegistryManifestPreservesIdenticalWritesAndFiltersSettingPath()
    {
        static byte[] Payload(string key, string name)
        {
            using var stream = new MemoryStream();
            using var writer = new BinaryWriter(stream);
            var data = Encoding.Unicode.GetBytes("localhost:7890\0");
            writer.Write(0L);
            writer.Write(0);
            writer.Write(1);
            writer.Write(data.Length);
            writer.Write(Encoding.Unicode.GetBytes(key + "\0" + name + "\0"));
            writer.Write((ushort)data.Length);
            writer.Write(data);
            writer.Write(1);
            writer.Write(data.Length);
            writer.Write((ushort)data.Length);
            writer.Write(data);
            return stream.ToArray();
        }
        const string hkcu = @"\REGISTRY\USER\S-1-5-21-123-456-789-1001\";
        var write = RegistryNetguard.ReadEvent(5, 0, Payload(hkcu + RegistryNetguard.InternetSettings, "ProxyServer"));
        Assert.NotNull(write);
        Assert.Equal(@"HKCU\ProxyServer", write.Setting);
        Assert.Equal("localhost:7890", write.After);
        Assert.Equal(write.Before, write.After);
        Assert.Null(RegistryNetguard.ReadEvent(5, 0, Payload(hkcu + RegistryNetguard.Connections, "ProxyServer")));
        Assert.Null(RegistryNetguard.ReadEvent(5, 0, Payload(hkcu + RegistryNetguard.InternetSettings, "Unrelated")));
        Assert.NotNull(RegistryNetguard.ReadEvent(5, 0,
            Payload(@"\REGISTRY\MACHINE\" + RegistryNetguard.Connections, "WinHttpSettings")));
        Assert.Equal(["127.0.0.1:7890", "[::1]:7890"],
            NetworkConfiguration.LoopbackEndpoints("http=localhost:7890;https=192.0.2.20:3128"));
    }
}
