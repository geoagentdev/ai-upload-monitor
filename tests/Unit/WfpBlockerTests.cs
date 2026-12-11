using System.Runtime.InteropServices;
using AiUploadMonitor.Wfp;

namespace AiUploadMonitor.Tests;

public class WfpBlockerTests
{
    private const string ProgramPath = @"C:\Tools\Sender.exe";
    private const string DevicePath = @"\device\harddiskvolume2\tools\sender.exe";
    private static readonly DateTimeOffset EventTime = DateTimeOffset.Parse("2026-12-11T08:00:10Z");
    private static readonly Guid Key = new("02aee2f9-8e08-4e53-a219-6be0e6c34b32");

    [Fact]
    public unsafe void EncodesIpv4AndMappedIpv6ForEveryPort()
    {
        var request = new RuleRequest("example", ProgramPath, "192.0.2.123/25", [8443, 443, 443], 6);
        RuleSpec[] specs = request.Expand().ToArray();
        Assert.Equal(new ushort?[] { 443, 443, 8443, 8443 }, specs.Select(spec => spec.Port));
        Assert.True(specs[0].Network.IsV4);
        Assert.False(specs[1].Network.IsV4);
        var v4 = new WfpNative.V4AddressMask();
        var v6 = new WfpNative.V6AddressMask();
        WfpNative.Condition* conditions = stackalloc WfpNative.Condition[4];

        Assert.Equal(4u, WfpEngine.EncodeConditions(specs[0], 123, &v4, &v6, conditions));
        Assert.Equal(WfpNative.AppId, conditions[0].Field);
        Assert.Equal(WfpNative.ValueType.ByteBlob, conditions[0].Value.Type);
        Assert.Equal((nint)123, conditions[0].Value.Data.Pointer);
        Assert.Equal(WfpNative.RemoteAddress, conditions[1].Field);
        Assert.Equal(WfpNative.ValueType.V4Mask, conditions[1].Value.Type);
        Assert.Equal(0xc0000200u, v4.Address);
        Assert.Equal(0xffffff80u, v4.Mask);
        Assert.Equal(WfpNative.Protocol, conditions[2].Field);
        Assert.Equal(WfpNative.ValueType.UInt8, conditions[2].Value.Type);
        Assert.Equal((byte)6, conditions[2].Value.Data.UInt8);
        Assert.Equal(WfpNative.RemotePort, conditions[3].Field);
        Assert.Equal(WfpNative.ValueType.UInt16, conditions[3].Value.Type);
        Assert.Equal((ushort)443, conditions[3].Value.Data.UInt16);
        Assert.Equal(0u, conditions[3].Match);

        Assert.Equal(4u, WfpEngine.EncodeConditions(specs[1], 123, &v4, &v6, conditions));
        Assert.Equal(WfpNative.ValueType.V6Mask, conditions[1].Value.Type);
        Assert.Equal((byte)121, v6.Prefix);
        Assert.Equal("00000000000000000000FFFFC0000200", Convert.ToHexString(new ReadOnlySpan<byte>(v6.Address, 16)));
    }

    [Fact]
    public unsafe void EncodesNativeIpv6AndOmitsUnspecifiedPortAndProtocol()
    {
        RuleSpec spec = Assert.Single(new RuleRequest("example", ProgramPath, "2001:db8:1234:8fff::1/49", null, null).Expand());
        var v4 = new WfpNative.V4AddressMask();
        var v6 = new WfpNative.V6AddressMask();
        WfpNative.Condition* conditions = stackalloc WfpNative.Condition[4];
        Assert.Equal(2u, WfpEngine.EncodeConditions(spec, 123, &v4, &v6, conditions));
        Assert.Equal(WfpNative.ValueType.V6Mask, conditions[1].Value.Type);
        Assert.Equal((byte)49, v6.Prefix);
        Assert.Equal("20010DB8123480000000000000000000", Convert.ToHexString(new ReadOnlySpan<byte>(v6.Address, 16)));
        Assert.Equal(17, Marshal.SizeOf<WfpNative.V6AddressMask>());
    }

    [Fact]
    public void CanonicalIdentityProducesStableAndDistinctFilterKeys()
    {
        var request = new RuleRequest("example", ProgramPath, "192.0.2.4/24", [443], 6);
        RuleSpec[] filters = request.Expand().ToArray();
        var equivalent = request with { Program = ProgramPath.ToUpperInvariant(), Remote = "::ffff:192.0.2.5/120" };
        Assert.Equal(filters.Select(filter => filter.Key), equivalent.Expand().Select(filter => filter.Key));
        Assert.NotEqual(filters[0].Key, filters[1].Key);
        Assert.NotEqual(filters[0].Key, (filters[0] with { Port = 80 }).Key);
        Assert.NotEqual(filters[0].Key, (filters[0] with { Name = "other" }).Key);
        Assert.Throws<ArgumentException>(() => (request with { Protocol = null }).Expand().ToArray());
    }

    [Theory]
    [InlineData("begin", "begin")]
    [InlineData("second", "begin,first,second,abort")]
    [InlineData("commit", "begin,first,second,commit,abort")]
    [InlineData("", "begin,first,second,commit")]
    public void TransactionAbortsOnlyAfterSuccessfulBegin(string failAt, string expected)
    {
        var history = new List<string>();
        var committed = new List<int>();
        var staged = new List<int>();
        void Step(string name)
        {
            history.Add(name);
            if (name == failAt)
                throw new InvalidOperationException(name);
        }
        int Run() => WfpTransaction.Run(
            () => Step("begin"),
            () => { Step("first"); staged.Add(1); Step("second"); staged.Add(2); return staged.Count; },
            () => { Step("commit"); committed.AddRange(staged); },
            () => { Step("abort"); staged.Clear(); });
        if (failAt.Length == 0)
        {
            Assert.Equal(2, Run());
            Assert.Equal(new[] { 1, 2 }, committed);
        }
        else
        {
            Assert.Equal(failAt, Assert.Throws<InvalidOperationException>(() => Run()).Message);
            Assert.Empty(staged);
            Assert.Empty(committed);
        }
        Assert.Equal(expected.Split(','), history);
    }

    [Fact]
    public void FailedAbortPreservesBothErrors()
    {
        var error = Assert.Throws<RollbackFailed>(() => WfpTransaction.Run<int>(
            () => { }, () => throw new InvalidOperationException("operation"), () => { },
            () => throw new InvalidOperationException("abort")));
        var causes = Assert.IsType<AggregateException>(error.InnerException);
        Assert.Equal(new[] { "operation", "abort" }, causes.InnerExceptions.Select(cause => cause.Message));
    }

    [Fact]
    public void Matches5157ByRuntimeIdAndRuleLifetimeAndEndpoint()
    {
        const ulong runtimeId = ulong.MaxValue - 1;
        var current = new InstalledFilter("test", Key, runtimeId, DevicePath, "192.0.2.0/28", 443, 6,
            EventTime.AddSeconds(-1));
        string xml = EventXml(runtimeId);
        AuditEvent evt = Assert.IsType<AuditEvent>(Audit5157.Parse(xml));
        Assert.Equal(("27", runtimeId, "{origin}", DevicePath, "192.0.2.7", (ushort)443, (byte)6, EventTime),
            (evt.Record, evt.FilterId, evt.FilterOrigin, evt.Application, evt.DestAddress, evt.DestPort, evt.Protocol, evt.Utc));
        Assert.Equal(Key, Assert.Single(Audit5157.Reconcile([xml], [current])).FilterKey);

        var history = current with { ValidToUtc = EventTime.AddSeconds(1) };
        Assert.Single(Audit5157.Reconcile([EventXml(runtimeId, origin: "")], [history]));
        Assert.Empty(Audit5157.Reconcile([xml], [current with { ValidToUtc = EventTime.AddSeconds(-1) }]));
        Assert.Empty(Audit5157.Reconcile([xml], [current with { ValidFromUtc = EventTime.AddSeconds(1) }]));
        Assert.Empty(Audit5157.Reconcile([xml], [current, current with { FilterKey = Guid.NewGuid() }]));
        Assert.Empty(Audit5157.Reconcile([
            EventXml(30), EventXml(runtimeId, port: 80), EventXml(runtimeId, protocol: 17),
            EventXml(runtimeId, peer: "192.0.2.23"), EventXml(runtimeId, app: @"\Device\Volume\Other.exe"),
            EventXml(runtimeId, direction: "%%14592"), EventXml(runtimeId).Replace(">5157<", ">5156<")
        ], [current]));
    }

    private static string EventXml(ulong id, ushort port = 443, byte protocol = 6,
        string peer = "::ffff:192.0.2.7", string app = DevicePath, string origin = "{origin}", string direction = "%%14593")
    {
        return $"""
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
              <System>
                <Provider Name="Microsoft-Windows-Security-Auditing" />
                <EventID>5157</EventID>
                <EventRecordID>27</EventRecordID>
                <Channel>Security</Channel>
                <TimeCreated SystemTime="2026-12-11T08:00:10.0000000Z" />
              </System>
              <EventData>
                <Data Name="FilterRTID">{id}</Data>
                <Data Name="FilterOrigin">{origin}</Data>
                <Data Name="Application">{app}</Data>
                <Data Name="Direction">{direction}</Data>
                <Data Name="DestAddress">{peer}</Data>
                <Data Name="DestPort">{port}</Data>
                <Data Name="Protocol">{protocol}</Data>
              </EventData>
            </Event>
            """;
    }
}
