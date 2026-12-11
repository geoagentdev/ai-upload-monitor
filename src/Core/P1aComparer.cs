using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace AiUploadMonitor.Core;

public sealed record ExpectedScenario(string Role, string Scenario, string Tag);

/// <summary>一个阶段（etw 或 estats）的全部输入：真值 + 采集器输出。</summary>
public sealed record PhaseInput(
    string Mode,
    List<TruthSend> Sends,
    List<TruthFile> Files,
    List<TruthDns> Dns,
    List<TruthSkipped> Skipped,
    ReceiverContent? Receiver,
    List<WindowRow> Windows,
    List<HealthRow> Health,
    List<EventRecord> Events,
    List<EStatsGapRow> EStatsGaps,
    RunInfo? Run,
    List<ExpectedScenario>? Expected = null,
    DateTime? StoppedUtc = null,
    List<TruthSkipped>? GapSkipped = null,
    string? ExecutionError = null,
    string? RemoteTarget = null,
    RemoteReceiverSummary? RemoteSummary = null,
    string? RemoteRunId = null,
    bool RemoteSummaryUnstable = false)
{
    /// <summary>按 run-p1a.ps1 的目录约定读取：&lt;dir&gt;\truth\ 和 &lt;dir&gt;\collector\。</summary>
    public static PhaseInput Load(string mode, string dir, string? remoteTarget = null)
    {
        var truthDir = Path.Combine(dir, "truth");
        var col = Path.Combine(dir, "collector");
        var sends = new List<TruthSend>();
        var files = new List<TruthFile>();
        var dns = new List<TruthDns>();
        var skipped = new List<TruthSkipped>();
        var gapSkipped = new List<TruthSkipped>();
        // TestSender 的 Skipped 没有 tag，独立目录区分暂停发送与主场景发送。
        foreach (var (sendDir, skips) in new[] { (truthDir, skipped), (Path.Combine(truthDir, "gap"), gapSkipped) })
        {
            if (!Directory.Exists(sendDir)) continue;
            foreach (var f in Directory.GetFiles(sendDir, "truth-*.json"))
            {
                var t = Json.ReadFile<TruthContent>(f);
                if (t is null) continue;
                sends.AddRange(t.Sends);
                files.AddRange(t.Files);
                dns.AddRange(t.Dns);
                skips.AddRange(t.Skipped);
            }
        }
        var errorPath = Path.Combine(truthDir, "phase-error.txt");
        var error = File.Exists(errorPath) ? File.ReadAllText(errorPath).Trim() : null;
        RemoteReceiverSummary? summary = null;
        string? runId = null;
        var summaryUnstable = false;
        if (remoteTarget is not null)
        {
            try { summary = ReadNonEmptyJson<RemoteReceiverSummary>(Path.Combine(truthDir, "summary.json")); }
            catch (JsonException e) { error = $"{error} summary.json 无法解析：{e.Message}".Trim(); }
            var runIdPath = Path.Combine(truthDir, "phase-run-id.txt");
            if (File.Exists(runIdPath)) runId = File.ReadAllText(runIdPath).Trim();
            summaryUnstable = File.Exists(Path.Combine(truthDir, "summary-unstable"));
        }
        return new PhaseInput(mode, sends, files, dns, skipped,
            remoteTarget is null ? ReadNonEmptyJson<ReceiverContent>(Path.Combine(truthDir, "receiver.json")) : null,
            Json.ReadJsonl<WindowRow>(Path.Combine(col, "windows.jsonl")).ToList(),
            Json.ReadJsonl<HealthRow>(Path.Combine(col, "health.jsonl")).ToList(),
            Json.ReadJsonl<EventRecord>(Path.Combine(col, "events.jsonl")).ToList(),
            Json.ReadJsonl<EStatsGapRow>(Path.Combine(col, "estats_gaps.jsonl")).ToList(),
            Json.ReadFile<RunInfo>(Path.Combine(col, "run.json")),
            ReadNonEmptyJson<List<ExpectedScenario>>(Path.Combine(truthDir, "expected.json")),
            ReadNonEmptyJson<DateTime?>(Path.Combine(col, "stopped.json")),
            gapSkipped,
            error, remoteTarget, summary, runId, summaryUnstable);
    }

    private static T? ReadNonEmptyJson<T>(string path)
    {
        if (!File.Exists(path)) return default;
        var text = File.ReadAllText(path);
        return string.IsNullOrWhiteSpace(text) ? default : JsonSerializer.Deserialize<T>(text, Json.Options);
    }
}

public sealed record SendCheck(
    string Scenario, string Role, string Tag, int Pid, string Proto, int RemotePort,
    long SenderBytes, long? ReceiverBytes, long ObservedBytes, double? Ratio,
    bool Observed, bool InstanceOk, bool TrackedFlagOk, bool InGap, int EStatsGaps,
    string Verdict, string Note)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Key { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ReceiverVerdict { get; init; }
}

public sealed record MisattributionRow(string Proto, int RemotePort, int Pid, string Exe, bool Tracked, long SentBytes);

public sealed record ProxyProcessBytes(int Pid, string Exe, long SentBytes);

public sealed record ProxyForwardingCheck(string Proto, int RemotePort, List<ProxyProcessBytes> Processes, long SenderBytes)
{
    public long ProxyBytes => Processes.Sum(p => p.SentBytes);
    public long Difference => ProxyBytes - SenderBytes;
    public string Verdict => Difference == 0 ? "字节吻合" : "字节不符";
}

public sealed record RecvCheck(string Proto, int ListenPort, int SenderPort, long ReceiverBytes, long ObservedRecvBytes, double? Ratio, string Verdict);

public sealed record FileCheck(int Pid, string Path, long BytesRead, bool OpenSeen, bool ReadSeen,
    int ReadEventsForPid, int ReadEventsWithoutName, long ObservedReadBytes, string Verdict);

public sealed record DnsCheck(int Pid, string Name, bool Seen, List<int> EventIds, List<string> PayloadFields, string Verdict);

public sealed record PhaseReport(
    string Mode,
    RunInfo? Run,
    List<SendCheck> Sends,
    List<MisattributionRow> Misattributed,
    List<RecvCheck> Recv,
    List<FileCheck> Files,
    List<DnsCheck> Dns,
    List<TruthSkipped> Skipped,
    long? EtwEventsLost,
    long? EtwBuffersLost,
    long QueueDropped,
    int GapWindows,
    int HealthWindows,
    int UnknownInstanceRows,
    Dictionary<string, int> EStatsGapReasons,
    Dictionary<string, List<int>> EventVersions,
    bool Passed,
    List<string> Failures)
{
    /// <summary>预期场景清单里有、但既没有真值也没有跳过记录的场景。验收表据此把相应协议标为"未测到"。</summary>
    public List<ExpectedScenario> MissingExpected { get; init; } = new();
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RemoteTarget { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Dictionary<string, RemoteReceiverCount>? OtherStageResiduals { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<string>? RemoteSummaryIssues { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<ProxyForwardingCheck>? ProxyForwarding { get; init; }
}

/// <summary>
/// P1a 比对：采集器输出 vs 受控发送的真值。
/// 三种字节分开列：采集到的（ETW 传输字节或 EStats 数据字节）、发送方自己数的、接收方实际收到的，不混为一谈。
/// </summary>
public static class P1aComparer
{
    public const string Pass = "PASS";
    private const string ReceiverLoss = "接收端丢包";
    private const string RetransmitReview = "待查（有重传）";

    public static PhaseReport Compare(PhaseInput input, double tolerance = 0.01, IEnumerable<string>? proxies = null)
    {
        input = input with { Windows = MergeWindows(input.Windows), Health = MergeLateHealth(input.Health) };
        var failures = new List<string>();
        var remote = P1bProtocol.NormalizeEndpoint(input.RemoteTarget) ?? input.RemoteTarget;
        var keys = input.Sends.Where(P1bProtocol.MatchesKey).ToLookup(s => s.Key!, StringComparer.Ordinal);
        Dictionary<string, RemoteReceiverCount>? remoteCounts = null;
        Dictionary<string, RemoteReceiverCount>? residuals = null;
        List<string>? summaryIssues = null;
        string? runId = null;
        if (remote is not null)
        {
            summaryIssues = [];
            residuals = new(StringComparer.Ordinal);
            var runIds = keys.Select(k => P1bProtocol.KeyRunId(k.Key)).Distinct(StringComparer.Ordinal).ToList();
            runId = input.RemoteRunId ?? (runIds.Count == 1 ? runIds[0] : null);
            if (string.IsNullOrEmpty(runId)) summaryIssues.Add("无法确定本阶段 run-id");
            remoteCounts = ValidateRemoteSummary(input, remote, runId, keys, residuals, summaryIssues);
            failures.AddRange(summaryIssues);
        }
        var w = input.Run is { WindowSeconds: > 0 } r ? TimeSpan.FromSeconds(r.WindowSeconds) : TimeSpan.FromSeconds(10);
        var receiver = remote is null && input.Receiver is { Counts.Count: > 0 } rc ? rc : null;
        var receiverCounts = (receiver?.Counts ?? []).ToLookup(c => (c.Proto, c.ListenPort, c.SenderAddr, c.SenderPort));
        var sendsByEndpoint = input.Sends.ToLookup(s => (s.Proto, s.RemotePort, s.LocalAddr, s.LocalPort));
        var skipped = input.Skipped.Select(s => (Record: s, Tag: s.Role == "child" ? "child" : "main"))
            .Concat((input.GapSkipped ?? []).Select(s => (Record: s, Tag: "gap"))).ToList();
        var noiseBytes = input.Mode == "estats"
            ? input.Windows.Where(x => x.SentBytes != 0 || x.RecvBytes != 0).Select(x => x.Pid).ToHashSet()
            : new HashSet<int>();

        // ---- 1. 每次受控发送：有没有采到、归属对不对、字节对不对 ----
        var sendChecks = new List<SendCheck>();
        var sendRows = AssignSendRows(input, remote, w);
        for (var i = 0; i < input.Sends.Count; i++)
        {
            var s = input.Sends[i];
            var rows = sendRows[i];
            var observed = rows.Sum(x => x.SentBytes);
            var instanceOk = rows.Count > 0 && rows.All(x =>
                x.ProcCreateUtc is DateTime c && (c - s.ProcessStartUtc).Duration() <= ProcessTable.DedupeTolerance);
            var shouldTrack = s.Role != "noise";
            var trackedOk = rows.Count > 0 && rows.All(x => x.Tracked == shouldTrack);
            var endpoint = (s.Proto, s.RemotePort, s.LocalAddr, s.LocalPort);
            var counts = receiverCounts[endpoint].ToList();
            var uniqueReceive = counts.Count == 1 && sendsByEndpoint[endpoint].Count() == 1;
            long? recvBytes = uniqueReceive ? counts[0].BytesReceived : null;
            string? recvVerdict = null;
            double? ratio = s.BytesSent > 0 ? (double)observed / s.BytesSent : null;
            var inGap = CoversGap(input.Health, s);
            var esGaps = input.Mode == "estats" ? CountEStatsGaps(input, s, w) : 0;

            string verdict;
            var notes = new List<string>();
            if (input.Mode == "estats" && s.Role == "noise")
            {
                verdict = noiseBytes.Contains(s.Pid) ? "FAIL(采到了无关进程的字节)" : "PASS(不跟踪，不采样)";
            }
            else if (s.Tag == "gap")
            {
                // 故意制造的采集中断：要求的是"中断被标出来"，不要求采到字节
                verdict = inGap ? "PASS(缺口已标出)" : "FAIL(缺口未标出)";
                notes.Add($"中断期间采到 {observed} 字节");
            }
            else if (rows.Count == 0)
            {
                verdict = input.Mode != "estats" ? "FAIL(未观测到)"
                    : esGaps > 0 ? "缺测(全部)"
                    : s.Role == "child" ? "PASS(短命子进程未采样，符合轮询限制)"
                    : "FAIL(未观测到且没有对应缺测记录)";
            }
            else
            {
                var bad = new List<string>();
                if (!instanceOk) bad.Add("进程实例不符");
                if (!trackedOk) bad.Add(shouldTrack ? "该跟踪的没标跟踪" : "无关进程被标成跟踪");
                var ratioOk = remote is null ? ratio is double q && Math.Abs(q - 1) <= tolerance : observed == s.BytesSent;
                if (!ratioOk) bad.Add($"字节偏差 {(ratio is double q2 ? (q2 - 1).ToString("+0.00%;-0.00%", CultureInfo.InvariantCulture) : "?")}");
                if (bad.Count == 0) verdict = Pass;
                else if (input.Mode == "estats" && instanceOk && trackedOk && esGaps > 0 && ratio < 1) verdict = "缺测(部分)";
                else verdict = "FAIL(" + string.Join("、", bad) + ")";
            }
            if (s.Tag != "gap" && receiver is not null && !uniqueReceive)
            {
                var reason = counts.Count == 0 ? "receiver.json 缺少本场景的接收条目"
                    : "receiver.json 缺少分时接收真值，无法逐场景对应同一端点组合";
                verdict = verdict.StartsWith("FAIL") ? $"{verdict}；{reason}" : $"FAIL({reason})";
            }
            if (remote is not null)
            {
                if (P1bProtocol.Remote(s) != remote)
                    failures.Add($"场景 {s.Key ?? s.Scenario} 的发送目标与配置 {remote} 不符");
                else if (s.Proto == "tcp" && s.Tag != "gap" && observed != s.BytesSent &&
                         (rows.Count == 0 || (instanceOk && trackedOk)))
                {
                    var retransmits = CountTcpRetransmits(input, s, rows, remote, w);
                    if (retransmits > 0)
                    {
                        verdict = RetransmitReview;
                        notes.Add($"TCP 重传事件 {retransmits} 个，采集值偏差 {observed - s.BytesSent:+0;-0;0} 字节");
                    }
                }
                (recvBytes, recvVerdict) = CompareRemoteReceive(s, runId, keys, remoteCounts);
                if (recvVerdict.StartsWith("FAIL"))
                    failures.Add($"接收 {s.Scenario}/{s.Role}/{s.Tag} pid={s.Pid}：{recvVerdict}");
            }
            sendChecks.Add(new SendCheck(s.Scenario, s.Role, s.Tag, s.Pid, s.Proto, s.RemotePort, s.BytesSent, recvBytes,
                observed, ratio, rows.Count > 0, instanceOk, trackedOk, inGap, esGaps, verdict, string.Join("；", notes))
                { Key = remote is null ? null : s.Key, ReceiverVerdict = recvVerdict });
        }

        // ---- 2. 核对未分配给场景的出站字节：远端模式区分代理转发和错归 ----
        var mis = new List<MisattributionRow>();
        List<ProxyForwardingCheck>? proxyForwarding = null;
        if (remote is not null)
        {
            var proxyNames = new HashSet<string>(proxies ?? [], StringComparer.OrdinalIgnoreCase);
            var proxyRows = new List<MisattributionRow>();
            var port = Endpoint.Port(remote);
            var assigned = sendRows.SelectMany(rows => rows).ToHashSet();
            foreach (var group in input.Windows.Where(x => x.SentBytes > 0 && !assigned.Contains(x) &&
                         P1bProtocol.NormalizeEndpoint(x.Remote) == remote)
                         .GroupBy(x => (x.Proto, x.Pid, x.Exe, x.Tracked)))
            {
                var (proto, pid, exe, tracked) = group.Key;
                var output = !tracked && proxyNames.Contains(Path.GetFileName(exe)) ? proxyRows : mis;
                output.Add(new(proto, port, pid, exe, tracked, group.Sum(x => x.SentBytes)));
            }

            var skippedSends = skipped.Select(s => (s.Record.Pid, s.Record.Role, s.Record.Scenario, s.Tag)).ToHashSet();
            var normalSends = input.Sends.Where(s => s.Tag != "gap" && P1bProtocol.Remote(s) == remote &&
                !skippedSends.Contains((s.Pid, s.Role, s.Scenario, s.Tag))).ToLookup(s => s.Proto);
            proxyForwarding = proxyRows.GroupBy(row => row.Proto).Select(group => new ProxyForwardingCheck(
                group.Key, port, group.Select(row => new ProxyProcessBytes(row.Pid, row.Exe, row.SentBytes)).ToList(),
                normalSends[group.Key].Sum(s => s.BytesSent))).ToList();
        }
        else foreach (var g in input.Sends.GroupBy(s => (s.Proto, s.RemotePort)))
        {
            var truthPids = g.Select(s => s.Pid).ToHashSet();
            foreach (var row in input.Windows.Where(x =>
                         x.Proto == g.Key.Proto && Endpoint.Port(x.Remote) == g.Key.RemotePort &&
                         Endpoint.IsLoopback(x.Remote) && x.SentBytes > 0 && !truthPids.Contains(x.Pid))
                     .GroupBy(x => (x.Pid, x.Exe, x.Tracked)))
                mis.Add(new MisattributionRow(g.Key.Proto, g.Key.RemotePort, row.Key.Pid, row.Key.Exe, row.Key.Tracked, row.Sum(x => x.SentBytes)));
        }

        // ---- 3. 接收方向：接收端进程的"接收字节"是否记对（顺带验证事件里哪个端点算远端）----
        var recvChecks = receiver is null ? new List<RecvCheck>() : CompareReceives(input, receiver, tolerance, w);

        // ---- 4. 文件：打开和读取分开看 ----
        var fileChecks = new List<FileCheck>();
        foreach (var f in input.Files)
        {
            var suffix = PathSuffix(f.Path);
            var evs = input.Events.Where(e => e.Pid == f.Pid && (e.Type == "file_create" || e.Type == "file_read")).ToList();
            bool Match(EventRecord e) => e.Path is { Length: > 0 } p && p.EndsWith(suffix, StringComparison.OrdinalIgnoreCase);
            var open = evs.Any(e => e.Type == "file_create" && Match(e));
            var reads = evs.Where(e => e.Type == "file_read").ToList();
            var matchedReads = reads.Where(Match).ToList();
            var v = open && matchedReads.Count > 0 ? Pass
                : open ? "部分(看到打开，读事件没关联到文件名)"
                : reads.Count > 0 ? "部分(有读事件，但没关联到该文件)"
                : "未测到";
            fileChecks.Add(new FileCheck(f.Pid, f.Path, f.BytesRead, open, matchedReads.Count > 0, reads.Count,
                reads.Count(e => string.IsNullOrEmpty(e.Path)), matchedReads.Sum(e => e.Bytes ?? 0), v));
        }

        // ---- 5. DNS ----
        var dnsChecks = new List<DnsCheck>();
        foreach (var d in input.Dns)
        {
            var evs = input.Events.Where(e => e.Type == "dns" && e.Pid == d.Pid).ToList();
            var hit = evs.Where(e => e.Payload?.Values.Any(v => v.Contains(d.Name, StringComparison.OrdinalIgnoreCase)) == true).ToList();
            var source = hit.Count > 0 ? hit : evs;
            dnsChecks.Add(new DnsCheck(d.Pid, d.Name, hit.Count > 0,
                source.Select(e => e.EventId ?? -1).Distinct().OrderBy(x => x).ToList(),
                source.SelectMany(e => e.Payload?.Keys ?? Enumerable.Empty<string>()).Distinct().OrderBy(x => x).ToList(),
                hit.Count > 0 ? Pass : evs.Count > 0 ? "部分(该进程有 DNS 事件，但没找到这个名称)" : "未测到"));
        }

        // ---- 6. 汇总丢失与缺口 ----
        long? lost = input.Mode == "etw" ? input.Health.Sum(h => h.EtwEventsLost ?? 0) : null;
        long? buffers = input.Mode == "etw" && input.Health.Any(h => h.EtwBuffersLost is not null)
            ? input.Health.Sum(h => h.EtwBuffersLost ?? 0) : null;
        var dropped = input.Health.Sum(h => h.QueueDropped);
        var gapWindows = input.Health.Count(h => h.CollectorGap);
        var unknownRows = input.Windows.Count(x => x.ProcCreateUtc is null);
        var esReasons = input.EStatsGaps.GroupBy(g => g.Reason).ToDictionary(g => g.Key, g => g.Count());
        var versions = input.Events.Where(e => e.Version is not null)
            .GroupBy(e => e.EventName ?? e.Type)
            .ToDictionary(g => g.Key, g => g.Select(e => e.Version!.Value).Distinct().OrderBy(x => x).ToList());

        // ---- 7. 阶段判定 ----
        foreach (var c in sendChecks.Where(c => !c.Verdict.StartsWith(Pass) && !c.Verdict.StartsWith("缺测")))
            failures.Add($"发送 {c.Scenario}/{c.Role}/{c.Tag} pid={c.Pid}：{c.Verdict}" +
                         (c.Verdict == RetransmitReview ? $"，{c.Note}" : ""));
        foreach (var m in mis)
            failures.Add($"错归：{m.SentBytes} 字节（{m.Proto} → 端口 {m.RemotePort}）记到了 pid={m.Pid} {m.Exe}");
        foreach (var p in (proxyForwarding ?? []).Where(p => p.Difference != 0))
            failures.Add($"代理转发，字节不符（{p.Proto} → 端口 {p.RemotePort}）：代理 {p.ProxyBytes} 字节，发送方合计 {p.SenderBytes} 字节，差值 {p.Difference:+0;-0;0} 字节");
        if (remote is null && receiver is null && (input.Mode == "etw" || input.Sends.Any(s => s.Tag != "gap")))
            failures.Add("receiver.json 缺失或为空（无接收计数）");
        if (input.Health.Count == 0) failures.Add("health.jsonl 缺失或为空（无健康记录）");
        else if (FirstMissingHealthWindow(input, skipped.Select(s => s.Record), w) is DateTime missing)
            failures.Add($"health.jsonl 缺少时间窗 {missing:O} – {missing + w:O} 的健康记录");
        foreach (var reason in input.Health.Select(h => h.GapReason).OfType<string>().Where(s => s.Length > 0).Distinct())
            failures.Add($"采集缺口：{reason}");
        if (input.Mode == "etw")
        {
            foreach (var c in recvChecks.Where(c => c.Verdict.StartsWith("FAIL")))
                failures.Add($"接收方向 {c.Proto} 发送端口 {c.SenderPort} → 监听端口 {c.ListenPort}：{c.Verdict}");
            if (lost > 0) failures.Add($"ETW 丢事件 {lost} 个");
            if (buffers > 0) failures.Add($"ETW 实时缓冲丢失 {buffers} 个");
        }
        if (dropped > 0) failures.Add($"采集器自身队列丢弃 {dropped} 个");
        foreach (var (k, tag) in skipped)
            failures.Add($"场景 {k.Role}/{k.Scenario}/{tag} 未能运行，未测到：{k.Error}");
        if (input.ExecutionError is { Length: > 0 } error) failures.Add($"运行脚本：{error}");
        var missingExpected = CheckExpectedScenarios(input, skipped, failures);
        if (input.Sends.Count == 0) failures.Add("没有真值记录：测试发包程序可能没跑起来");
        if (input.Run is null) failures.Add("没有 run.json：采集器可能没启动");
        if (input.StoppedUtc is not DateTime stopped) failures.Add("stopped.json 缺失：采集器没有记录停止时间");
        else if (stopped < input.Run?.StartUtc ||
                 input.Sends.Any(s => s.EndUtc > stopped) ||
                 input.Files.Any(f => f.EndUtc > stopped) ||
                 input.Dns.Any(d => d.Utc > stopped) ||
                 skipped.Any(s => s.Record.Utc > stopped))
            failures.Add("stopped.json 的停止时间早于启动或场景结束时间");

        return new PhaseReport(input.Mode, input.Run, sendChecks, mis, recvChecks, fileChecks, dnsChecks, skipped.Select(s => s.Record).ToList(),
            lost, buffers, dropped, gapWindows, input.Health.Count, unknownRows, esReasons, versions,
            failures.Count == 0, failures)
        {
            MissingExpected = missingExpected, RemoteTarget = remote,
            OtherStageResiduals = residuals, RemoteSummaryIssues = summaryIssues,
            ProxyForwarding = proxyForwarding,
        };
    }

    private static Dictionary<string, RemoteReceiverCount> ValidateRemoteSummary(PhaseInput input, string target,
        string? runId, ILookup<string, TruthSend> keys, Dictionary<string, RemoteReceiverCount> residuals, List<string> issues)
    {
        var current = new Dictionary<string, RemoteReceiverCount>(StringComparer.Ordinal);
        if (input.RemoteSummaryUnstable) issues.Add("接收汇总未稳定");
        if (input.RemoteSummary?.Counts is not { } counts)
        {
            issues.Add("summary.json 缺失或为空（无远端接收汇总）");
            return current;
        }
        if (input.RemoteSummary.Port != Endpoint.Port(target))
            issues.Add($"summary.json 监听端口 {input.RemoteSummary.Port} 与目标 {target} 不符");
        foreach (var (key, count) in counts)
        {
            var keyRunId = P1bProtocol.KeyRunId(key);
            if (!string.IsNullOrEmpty(runId) && keyRunId is not null && keyRunId != runId)
            {
                residuals.Add(key, count);
                continue;
            }
            if (count is null || count.BytesReceived < 0 || count.TcpConnections < 0 || count.UdpPackets < 0)
                issues.Add($"summary.json 场景键 {key} 的接收计数无效");
            if (key == P1bProtocol.InvalidKey)
            {
                if (count?.BytesReceived > 0)
                    issues.Add($"远端 invalid 收到 {count.BytesReceived} 字节");
            }
            else if (keyRunId is null || keyRunId != runId || !keys.Contains(key))
                issues.Add($"summary.json 有未经发送方记录的场景键 {key}");
            else if (count is not null) current.Add(key, count);
        }
        return current;
    }

    private static (long? Bytes, string Verdict) CompareRemoteReceive(TruthSend send, string? runId, ILookup<string, TruthSend> keys,
        Dictionary<string, RemoteReceiverCount>? counts)
    {
        if (!P1bProtocol.MatchesKey(send) || keys[send.Key!].Count() != 1)
            return (null, "FAIL(发送真值的场景键缺失、格式不符或重复)");
        if (runId is null || P1bProtocol.KeyRunId(send.Key!) != runId)
            return (null, "FAIL(发送真值的场景键不属于本阶段 run-id)");
        var count = counts?.GetValueOrDefault(send.Key!);
        if (send.Tag == "gap") return (count?.BytesReceived, "不检查(采集中断期间)");
        if (count is null) return (null, "FAIL(summary.json 缺少本场景的接收条目)");
        var (proto, bytes, tcp, udp, _, _) = count;
        if (proto != send.Proto || (proto == "tcp" ? tcp != 1 || udp != 0 : udp < 1 || tcp != 0))
            return (bytes, "FAIL(接收协议或连接/包数不符)");
        if (bytes == send.BytesSent) return (bytes, Pass);
        if (proto == "udp" && bytes >= 0 && bytes < send.BytesSent) return (bytes, ReceiverLoss);
        return (bytes, "FAIL(发送与接收字节不符)");
    }

    private static List<ExpectedScenario> CheckExpectedScenarios(PhaseInput input, IEnumerable<(TruthSkipped Record, string Tag)> skipped, List<string> failures)
    {
        if (input.Expected is not { Count: > 0 })
        {
            failures.Add("expected.json 缺失或为空（无预期场景清单）");
            return new();
        }

        var seen = input.Sends.Select(s => new ExpectedScenario(s.Role, s.Scenario, s.Tag)).ToHashSet();
        // TestSender 只在 tracked/main 执行文件和 DNS 场景，并将两者分别写入 Files 和 Dns。
        if (input.Files.Count > 0) seen.Add(new("tracked", "file", "main"));
        if (input.Dns.Count > 0) seen.Add(new("tracked", "dns", "main"));
        foreach (var (s, tag) in skipped)
        {
            var entry = new ExpectedScenario(s.Role, s.Scenario, tag);
            seen.Add(entry);
            // 子进程启动失败由父进程记下；已启动则由子进程记录 tcp4/child。
            if (entry == new ExpectedScenario("tracked", "child", "main")) seen.Add(new("child", "tcp4", "child"));
        }
        var missing = input.Expected.Distinct().Where(e => !seen.Contains(e)).ToList();
        foreach (var e in missing)
            failures.Add($"expected.json 场景 {e.Role}/{e.Scenario}/{e.Tag} 缺少真值或跳过记录");
        return missing;
    }

    private static int CountEStatsGaps(PhaseInput input, TruthSend send, TimeSpan window)
    {
        var local = Endpoint.Format(IPAddress.Parse(send.LocalAddr), send.LocalPort);
        var remote = Endpoint.Format(IPAddress.Parse(send.RemoteAddr), send.RemotePort);
        if (input.RemoteTarget is not null)
            return input.EStatsGaps.Count(g => g.Pid == send.Pid && g.Proto == send.Proto &&
                P1bProtocol.NormalizeEndpoint(g.Local) == P1bProtocol.NormalizeEndpoint(local) &&
                P1bProtocol.NormalizeEndpoint(g.Remote) == P1bProtocol.NormalizeEndpoint(remote) &&
                g.Utc >= send.StartUtc && g.Utc - send.EndUtc <= window);
        return input.EStatsGaps.Count(g => g.Pid == send.Pid && g.Proto == send.Proto &&
            g.Local == local && g.Remote == remote && g.Utc >= send.StartUtc && g.Utc - send.EndUtc <= window);
    }

    private static int CountTcpRetransmits(PhaseInput input, TruthSend send, List<WindowRow> rows, string remote, TimeSpan window)
    {
        // events.jsonl 以 Proc 标识实例，PID 相同的重传也可能来自重用该 PID 的另一进程。
        var instances = rows.Select(row => row.Proc).ToHashSet(StringComparer.Ordinal);
        if (instances.Count == 0 && input.Run is { } run)
            instances.Add(ProcessTable.MakeKey(run.BootId, send.Pid, send.ProcessStartUtc));
        return input.Events.Count(e => e.Type == "tcp_retransmit" && e.Pid == send.Pid &&
            e.Proc is { } proc && instances.Contains(proc) && P1bProtocol.NormalizeEndpoint(e.Remote) == remote &&
            send.StartUtc - e.Utc <= window && e.Utc - send.EndUtc <= window);
    }

    private static List<WindowRow> MergeWindows(List<WindowRow> rows)
    {
        // 旧文件可能没有 late 标志。PID 保留独立核对，避免进程标识冲突时混合字节。
        return rows.GroupBy(r => (r.WindowStart, r.WindowEnd, r.Proc, r.Pid, r.Proto, r.Remote))
            .Select(group => group.First() with
            {
                SentBytes = group.Sum(r => r.SentBytes),
                RecvBytes = group.Sum(r => r.RecvBytes),
                Events = group.Sum(r => r.Events),
            }).ToList();
    }

    private static List<HealthRow> MergeLateHealth(List<HealthRow> rows)
    {
        if (!rows.Any(r => r.Late)) return rows;
        return rows.GroupBy(r => (r.WindowStart, r.WindowEnd, r.Mode)).Select(group =>
        {
            var first = group.First();
            var reasons = string.Join("；", group.Select(r => r.GapReason).OfType<string>().Distinct());
            return first with
            {
                EtwEventsLost = group.Any(r => r.EtwEventsLost.HasValue) ? group.Sum(r => r.EtwEventsLost) : null,
                EtwBuffersLost = group.Any(r => r.EtwBuffersLost.HasValue) ? group.Sum(r => r.EtwBuffersLost) : null,
                QueueDropped = group.Sum(r => r.QueueDropped),
                CollectorGap = group.Any(r => r.CollectorGap),
                GapReason = reasons.Length > 0 ? reasons : null,
            };
        }).ToList();
    }

    private static bool InSendWindow(WindowRow row, TruthSend send, TimeSpan margin) =>
        row.WindowStart - send.EndUtc < margin && send.StartUtc - row.WindowEnd < margin;

    private static List<WindowRow>[] AssignSendRows(PhaseInput input, string? remote, TimeSpan window)
    {
        var assigned = input.Sends.Select(_ => new List<WindowRow>()).ToArray();
        var sends = input.Sends.Select((send, index) => (Send: send, Index: index));
        if (remote is not null) sends = sends.Where(x => P1bProtocol.Remote(x.Send) == remote);
        var candidates = sends.ToLookup(x => (x.Send.Pid, x.Send.Proto, x.Send.RemotePort));
        foreach (var row in input.Windows.Where(x => x.SentBytes != 0 &&
                     (remote is null ? Endpoint.IsLoopback(x.Remote) : P1bProtocol.NormalizeEndpoint(x.Remote) == remote)))
        {
            var matches = candidates[(row.Pid, row.Proto, Endpoint.Port(row.Remote))]
                .Where(x => InSendWindow(row, x.Send, window));
            // 每行只归一个场景。优先匹配实际相交的区间，再考虑相邻窗口。
            long Overlap((TruthSend Send, int Index) x) =>
                Math.Min(row.WindowEnd.Ticks, x.Send.EndUtc.Ticks) - Math.Max(row.WindowStart.Ticks, x.Send.StartUtc.Ticks);
            long Separation((TruthSend Send, int Index) x) =>
                Math.Max(row.WindowStart.Ticks - x.Send.EndUtc.Ticks, x.Send.StartUtc.Ticks - row.WindowEnd.Ticks);
            var owner = matches.OrderByDescending(x => remote is not null && row.ProcCreateUtc is DateTime created &&
                    (created - x.Send.ProcessStartUtc).Duration() <= ProcessTable.DedupeTolerance)
                .ThenByDescending(x => Math.Max(0, Overlap(x)))
                .ThenBy(x => Math.Max(0, Separation(x)))
                .ThenBy(x => row.ProcCreateUtc is DateTime c ? (c - x.Send.ProcessStartUtc).Duration() : TimeSpan.MaxValue)
                .ThenBy(x => x.Send.StartUtc)
                .FirstOrDefault();
            if (owner.Send is not null) assigned[owner.Index].Add(row);
        }
        return assigned;
    }

    private static DateTime? FirstMissingHealthWindow(PhaseInput input, IEnumerable<TruthSkipped> skipped, TimeSpan window)
    {
        var intervals = input.Sends.Select(s => (Start: s.StartUtc, End: s.EndUtc))
            .Concat(input.Files.Select(f => (Start: f.StartUtc, End: f.EndUtc)))
            .Concat(input.Dns.Select(d => (Start: d.Utc, End: d.Utc.AddTicks(1))))
            .Concat(skipped.Select(s => (Start: s.Utc, End: s.Utc.AddTicks(1))))
            .ToList();
        if (intervals.Count == 0) return null;

        var first = WindowAggregator.Floor(intervals.Min(i => i.Start), window);
        var end = intervals.Max(i => i.End);
        if (input.StoppedUtc is DateTime stopped)
        {
            // 采集器停止时（Pipeline.FlushAll）会把停止时刻所在的那个窗口也写出来，
            // 所以要一直核对到这个窗口为止，否则最后一行整行丢失也发现不了。
            var lastWindowEnd = WindowAggregator.Floor(stopped, window) + window;
            if (lastWindowEnd > end) end = lastWindowEnd;
        }
        var covered = input.Health.Where(h => h.WindowEnd - h.WindowStart == window).Select(h => h.WindowStart).ToHashSet();
        for (var start = first; start < end; start += window)
            if (!covered.Contains(start)) return start;
        return null;
    }

    private static bool CoversGap(List<HealthRow> health, TruthSend send)
    {
        if (send.EndUtc <= send.StartUtc) return false;
        var coveredThrough = send.StartUtc;
        foreach (var h in health.Where(h => h.WindowStart < send.EndUtc && h.WindowEnd > send.StartUtc)
                     .OrderBy(h => h.WindowStart))
        {
            if (!h.CollectorGap || h.WindowStart > coveredThrough) return false;
            if (h.WindowEnd > coveredThrough) coveredThrough = h.WindowEnd;
        }
        return coveredThrough >= send.EndUtc;
    }

    private static List<RecvCheck> CompareReceives(PhaseInput input, ReceiverContent receiver, double tolerance, TimeSpan window)
    {
        var checks = new List<RecvCheck>();
        var sendsBySource = input.Sends.ToLookup(s => (s.Proto, s.LocalAddr, s.LocalPort));
        var receiverRows = input.Windows.Where(x => x.Pid == receiver.Pid && x.RecvBytes != 0)
            .ToLookup(x => (x.Proto, x.Remote));
        var receiverEvents = input.Events.Where(e => e.Pid == receiver.Pid && e.Type == "net" && e.Direction == "recv")
            .ToLookup(e => (e.Proto, e.Remote, e.Proc, WindowAggregator.Floor(e.Utc, window)));
        foreach (var source in receiver.Counts.GroupBy(c => (c.Proto, c.SenderAddr, c.SenderPort)))
        {
            var (proto, address, port) = source.Key;
            var sendsByPort = sendsBySource[source.Key].ToLookup(s => s.RemotePort);
            var ports = source.Select(c => c.ListenPort).Concat(sendsByPort.Select(g => g.Key)).ToHashSet();
            var remote = IPAddress.TryParse(address, out var senderIp) ? Endpoint.Format(senderIp, port) : "";
            var rows = receiverRows[(proto, remote)];
            var observedByPort = new Dictionary<int, long>();
            var outsideWindow = false;
            var ambiguous = false;

            foreach (var row in rows)
            {
                void AddBytes(int listenPort, long bytes) => observedByPort[listenPort] = observedByPort.GetValueOrDefault(listenPort) + bytes;

                bool InWindow(int listenPort) => !sendsByPort.Contains(listenPort) ||
                    sendsByPort[listenPort].Any(s => InSendWindow(row, s, TimeSpan.Zero));

                if (ports.Count == 1)
                {
                    var listenPort = ports.Single();
                    // 有正常发送时，接收行也只认发送区间相交窗口及前后各一窗（与发送字节同一口径），
                    // 否则落错时间窗的接收字节会被照单全收
                    var regularOk = sendsByPort[listenPort].Any(s => s.Tag != "gap" && InSendWindow(row, s, window));
                    if (regularOk || InWindow(listenPort))
                        AddBytes(listenPort, row.RecvBytes);
                    else outsideWindow = true;
                    continue;
                }

                // 聚合行只含发送方端点。共享端点时，用同窗原始事件的监听端口拆字节，并核对合计。
                var events = receiverEvents[(row.Proto, row.Remote, row.Proc, row.WindowStart)].ToList();
                if (events.Count > 0)
                {
                    if (events.Sum(e => e.Bytes) != row.RecvBytes)
                    {
                        ambiguous = true;
                        continue;
                    }
                    foreach (var group in events.GroupBy(e => e.Local is string local ? Endpoint.Port(local) : -1))
                    {
                        if (ports.Contains(group.Key) && InWindow(group.Key)) AddBytes(group.Key, group.Sum(e => e.Bytes ?? 0));
                        else outsideWindow = true;
                    }
                    continue;
                }

                // 早期采集文件未输出回环接收事件，只有时间窗能唯一定位端口时才能使用其汇总。
                var candidates = ports.Where(InWindow).ToList();
                if (candidates.Count == 1) AddBytes(candidates[0], row.RecvBytes);
                else if (candidates.Count == 0) outsideWindow = true;
                else ambiguous = true;
            }

            var hasRegularCount = source.Any(c => !sendsByPort.Contains(c.ListenPort) || sendsByPort[c.ListenPort].Any(s => s.Tag != "gap"));
            foreach (var c in source)
            {
                var matchingSends = sendsByPort[c.ListenPort];
                var hasGap = matchingSends.Any(s => s.Tag == "gap");
                var gapOnly = hasGap && !matchingSends.Any(s => s.Tag != "gap");
                var observed = gapOnly ? 0 : observedByPort.GetValueOrDefault(c.ListenPort);
                double? ratio = !gapOnly && c.BytesReceived > 0 ? (double)observed / c.BytesReceived : null;
                string verdict;
                if ((!gapOnly || !hasRegularCount) && ambiguous)
                    verdict = "FAIL(无法按监听端口拆分同窗接收字节)";
                else if ((!gapOnly || !hasRegularCount) && outsideWindow)
                    verdict = "FAIL(场景时间窗之外或未知监听端口有接收字节)";
                else if (gapOnly)
                    verdict = "不检查(采集中断期间)";
                else if (hasGap)
                    verdict = "FAIL(receiver.json 缺少分时接收真值，无法拆分同一端点组合的正常与中断场景)";
                else
                    verdict = ratio is double q && Math.Abs(q - 1) <= tolerance ? Pass
                        : observed == 0 ? "FAIL(未观测到；可能远端/本地端点约定与假设相反)" : "FAIL(字节不符)";
                checks.Add(new RecvCheck(c.Proto, c.ListenPort, c.SenderPort, c.BytesReceived, observed, ratio, verdict));
            }
        }
        return checks;
    }

    /// <summary>去掉盘符，只比较后半段路径：内核事件里的路径可能是 \Device\HarddiskVolumeN\... 形式。</summary>
    public static string PathSuffix(string path)
    {
        var i = path.IndexOf(':');
        return i >= 0 ? path[(i + 1)..] : path;
    }

    // ================= 报告 =================

    public static bool AllPhasesPassed(IReadOnlyList<PhaseReport> phases) => phases.Count > 0 && phases.All(p => p.Passed);

    public static string RenderMarkdown(IReadOnlyList<PhaseReport> phases)
    {
        var sb = new StringBuilder();
        var remote = phases.FirstOrDefault()?.RemoteTarget;
        sb.AppendLine(remote is null ? "# P1a 验收报告：采集准确性" : $"# P1b 验收报告：远端（非回环）{remote}");
        sb.AppendLine();
        sb.AppendLine($"**总判定：{(AllPhasesPassed(phases) ? "通过" : "未通过")}**");
        sb.AppendLine();
        foreach (var p in phases)
            sb.AppendLine($"- {(p.Mode == "etw" ? "ETW" : "EStats")}：{(p.Passed ? "通过" : "未通过")}");
        sb.AppendLine();
        var run = phases.FirstOrDefault()?.Run;
        if (run is not null)
            sb.AppendLine($"系统：{run.OsVersion}（{run.DisplayVersion ?? "?"}），TraceEvent {run.TraceEventVersion ?? "?"}，时间窗 {run.WindowSeconds} 秒，开机标识 {run.BootId}。");
        sb.AppendLine();
        sb.AppendLine("字节说明：**采集值**是 ETW 传输字节（降级模式下是 EStats 数据字节），**发送方值**是发包程序自己数的，**接收方值**是接收端实际收到的。三者分开列，不混用。");
        sb.AppendLine();

        foreach (var p in phases)
        {
            sb.AppendLine($"## {(p.Mode == "etw" ? "主模式：ETW" : "降级模式：TCP 表 + EStats")} —— {(p.Passed ? "通过" : "未通过")}");
            sb.AppendLine();
            if (p.Failures.Count > 0)
            {
                sb.AppendLine("问题：");
                foreach (var f in p.Failures) sb.AppendLine($"- {f}");
                sb.AppendLine();
            }

            if (p.OtherStageResiduals is { Count: > 0 } residuals)
            {
                sb.AppendLine("### 其他阶段残留");
                sb.AppendLine();
                foreach (var (key, count) in residuals)
                    sb.AppendLine($"- `{key}`，{count?.Proto ?? "未知协议"}，{count?.BytesReceived.ToString("N0") ?? "未知"} 字节");
                sb.AppendLine();
            }

            sb.AppendLine("### 受控发送");
            sb.AppendLine();
            var remoteColumn = p.RemoteTarget is not null;
            sb.AppendLine("| 场景 | 角色 | 标记 | PID | 协议 | 采集值 | 发送方值 | 接收方值 | 采集/发送 | 实例正确 | 跟踪标记正确 | 结论 | 备注 |" +
                          (remoteColumn ? " 接收方结论 |" : ""));
            sb.AppendLine("|---|---|---|---|---|---|---|---|---|---|---|---|---|" + (remoteColumn ? "---|" : ""));
            foreach (var c in p.Sends)
                sb.AppendLine($"| {c.Scenario} | {c.Role} | {c.Tag} | {c.Pid} | {c.Proto} | {c.ObservedBytes:N0} | {c.SenderBytes:N0} | {(c.ReceiverBytes is long rb ? rb.ToString("N0") : "—")} | {Pct(c.Ratio)} | {Yn(c.InstanceOk)} | {Yn(c.TrackedFlagOk)} | {c.Verdict} | {c.Note} |" +
                              (remoteColumn ? $" {c.ReceiverVerdict} |" : ""));
            sb.AppendLine();

            if (p.Sends.Where(c => c.ReceiverVerdict == ReceiverLoss).ToList() is { Count: > 0 } losses)
            {
                sb.AppendLine("### 接收端丢包（UDP）");
                sb.AppendLine();
                foreach (var c in losses)
                    sb.AppendLine($"- {c.Scenario}/{c.Role}/{c.Tag} PID {c.Pid}，发送 {c.SenderBytes:N0} 字节，接收 {c.ReceiverBytes:N0} 字节，少 {c.SenderBytes - c.ReceiverBytes:N0} 字节。");
                sb.AppendLine();
            }

            sb.AppendLine("### 错归");
            sb.AppendLine();
            if (p.Misattributed.Count == 0) sb.AppendLine("无。");
            else
            {
                sb.AppendLine("| 协议 | 目标端口 | 被记到的 PID | 程序 | 跟踪 | 字节 |");
                sb.AppendLine("|---|---|---|---|---|---|");
                foreach (var m in p.Misattributed)
                    sb.AppendLine($"| {m.Proto} | {m.RemotePort} | {m.Pid} | {m.Exe} | {Yn(m.Tracked)} | {m.SentBytes:N0} |");
            }
            sb.AppendLine();

            if (p.ProxyForwarding is { } forwarding)
            {
                sb.AppendLine("### 代理转发");
                sb.AppendLine();
                if (forwarding.Count == 0) sb.AppendLine("无。");
                else
                {
                    sb.AppendLine("| 协议 | 目标端口 | 代理 PID | 程序 | 代理字节 | 被转发场景发送方值之和 | 差值（代理 − 发送方） | 结论 |");
                    sb.AppendLine("|---|---|---|---|---|---|---|---|");
                    foreach (var check in forwarding)
                    {
                        var pids = string.Join("<br>", check.Processes.Select(process => process.Pid));
                        var exes = string.Join("<br>", check.Processes.Select(process => process.Exe));
                        var bytes = check.ProxyBytes.ToString("N0");
                        if (check.Processes.Count > 1)
                            bytes += "（分进程：" + string.Join(" / ", check.Processes.Select(process => process.SentBytes.ToString("N0"))) + "）";
                        sb.AppendLine($"| {check.Proto} | {check.RemotePort} | {pids} | {exes} | {bytes} | {check.SenderBytes:N0} | {check.Difference:+#,0;-#,0;0} | {check.Verdict} |");
                    }
                }
                sb.AppendLine();
            }

            if (p.Recv.Count > 0 && p.Mode == "etw")
            {
                sb.AppendLine("### 接收方向（接收端进程）");
                sb.AppendLine();
                sb.AppendLine("| 协议 | 监听端口 | 发送端口 | 接收方值 | 采集接收值 | 比例 | 结论 |");
                sb.AppendLine("|---|---|---|---|---|---|---|");
                foreach (var c in p.Recv)
                    sb.AppendLine($"| {c.Proto} | {c.ListenPort} | {c.SenderPort} | {c.ReceiverBytes:N0} | {c.ObservedRecvBytes:N0} | {Pct(c.Ratio)} | {c.Verdict} |");
                sb.AppendLine();
            }

            if (p.Files.Count > 0)
            {
                sb.AppendLine("### 文件");
                sb.AppendLine();
                sb.AppendLine("| PID | 文件 | 读取字节(真值) | 看到打开 | 看到读取 | 该进程读事件数 | 其中无文件名 | 采集读请求长度合计 | 结论 |");
                sb.AppendLine("|---|---|---|---|---|---|---|---|---|");
                foreach (var f in p.Files)
                    sb.AppendLine($"| {f.Pid} | `{f.Path}` | {f.BytesRead:N0} | {Yn(f.OpenSeen)} | {Yn(f.ReadSeen)} | {f.ReadEventsForPid} | {f.ReadEventsWithoutName} | {f.ObservedReadBytes:N0} | {f.Verdict} |");
                sb.AppendLine();
            }

            if (p.Dns.Count > 0)
            {
                sb.AppendLine("### DNS");
                sb.AppendLine();
                sb.AppendLine("| PID | 名称 | 看到 | 事件 ID | 字段 | 结论 |");
                sb.AppendLine("|---|---|---|---|---|---|");
                foreach (var d in p.Dns)
                    sb.AppendLine($"| {d.Pid} | {d.Name} | {Yn(d.Seen)} | {string.Join(",", d.EventIds)} | {string.Join(", ", d.PayloadFields)} | {d.Verdict} |");
                sb.AppendLine();
            }

            sb.AppendLine("### 采集健康");
            sb.AppendLine();
            sb.AppendLine($"- 时间窗 {p.HealthWindows} 个，其中标为采集中断 {p.GapWindows} 个");
            sb.AppendLine($"- ETW 丢事件：{p.EtwEventsLost?.ToString() ?? "不适用"}；实时缓冲丢失：{p.EtwBuffersLost?.ToString() ?? "未取到/不适用"}；采集器队列丢弃：{p.QueueDropped}");
            sb.AppendLine($"- 归属未知（占位实例）的窗口行：{p.UnknownInstanceRows}");
            if (p.EStatsGapReasons.Count > 0)
                sb.AppendLine($"- 降级模式缺测记录：{string.Join("，", p.EStatsGapReasons.Select(kv => $"{kv.Key} {kv.Value} 条"))}");
            sb.AppendLine();
        }

        sb.AppendLine(RenderAcceptanceTable(phases));
        return sb.ToString();
    }

    /// <summary>数据源验收表的实测草稿。</summary>
    public static string RenderAcceptanceTable(IReadOnlyList<PhaseReport> phases)
    {
        var etw = phases.FirstOrDefault(p => p.Mode == "etw");
        var es = phases.FirstOrDefault(p => p.Mode == "estats");
        var remote = phases.FirstOrDefault()?.RemoteTarget;
        var build = etw?.Run is { } r ? $"{r.OsVersion}（{r.DisplayVersion}）" : "未测到";
        var sb = new StringBuilder();
        sb.AppendLine(remote is null ? "## 数据源验收表（实测草稿）" : $"## 数据源验收表（远端（非回环）{remote}）");
        sb.AppendLine();
        sb.AppendLine("| 数据源 | 目标 build / 事件版本 | 归属字段及是否准确 | 字节口径 | 缺失时的表现 | 降级方案 | 结论 |");
        sb.AppendLine("|---|---|---|---|---|---|---|");

        string V(params string[] names) => etw is null ? "未测到" :
            string.Join("；", names.Where(n => etw.EventVersions.ContainsKey(n)).Select(n => $"{n} v{string.Join("/", etw.EventVersions[n])}")) is { Length: > 0 } s ? s : "未测到";

        string SendSummary(PhaseReport? p, Func<SendCheck, bool> pick, Func<TruthSkipped, bool> pickSkipped)
        {
            if (p is null) return "未测到";
            var cs = p.Sends.Where(pick).ToList();
            var parts = cs.Select(c => $"{c.Scenario}/{c.Role}: {c.Verdict}（{Pct(c.Ratio)}）").ToList();
            parts.AddRange(p.Skipped.Where(pickSkipped)
                .Select(k => $"{k.Scenario}/{k.Role}: 未测到（场景未能运行）"));
            return parts.Count == 0 ? "未测到" : string.Join("；", parts);
        }

        static bool SkippedProtocol(TruthSkipped skipped, string proto) =>
            skipped.Scenario.StartsWith(proto, StringComparison.Ordinal) || (proto == "tcp" && skipped.Scenario == "child");

        static bool RemoteProtocol(string scenario, string proto) =>
            scenario == proto + "4" || (proto == "tcp" && scenario == "child");

        string ProtocolVerdict(string proto)
        {
            if (etw?.Recv.Any(c => c.Proto == proto && c.Verdict.StartsWith("FAIL")) == true) return "待查";
            if (etw is null || etw.Skipped.Any(k => SkippedProtocol(k, proto))) return "未测到";
            // 清单要求的场景没留下任何记录（比如缺了 tcp6，或暂停期间的 tcp4/gap），不能只凭剩下通过的场景给整条协议"可承诺"；
            // 与显式跳过同样处理
            if (etw.MissingExpected.Any(e => SkippedProtocol(new TruthSkipped(0, e.Role, e.Scenario, "", default), proto)))
                return "未测到";
            var sends = etw.Sends.Where(c => c.Proto == proto && c.Tag != "gap").ToList();
            if (sends.Count == 0) return "未测到";
            return sends.All(c => c.Verdict == Pass && c.ReceiverBytes.HasValue) ? "可承诺" : "待查";
        }

        // 进程
        var procSends = etw?.Sends.Where(c => c.Tag != "gap").ToList();
        // 子进程或无关进程的场景被跳过、或清单里有却没留下记录时，"子进程、无关进程归属均正确"这句话没有依据
        bool ProcRole(string role, string scenario) => role is "child" or "noise" || scenario == "child";
        var childSkipped = etw?.Skipped.Any(k => ProcRole(k.Role, k.Scenario)) == true ||
                           etw?.MissingExpected.Any(e => ProcRole(e.Role, e.Scenario)) == true;
        bool? procOk = !childSkipped && procSends?.Any(c => c.Role == "child") == true && procSends.Any(c => c.Role == "noise")
            ? procSends.All(c => c.Observed && c.InstanceOk && c.TrackedFlagOk) : null;
        sb.AppendLine($"| Kernel-Process | {build}；{V("Process/Start", "ProcessStart")} | " +
                      $"{(procOk is null ? "未测到" : procOk.Value ? "子进程、无关进程归属均正确" : "有归属错误，见上文")} | — | " +
                      $"占位实例行 {etw?.UnknownInstanceRows.ToString() ?? "?"} | 按秒轮询：{SendSummary(es, c => c.Role == "child", k => k.Role == "child" || k.Scenario == "child")} | " +
                      $"{(procOk is null ? "未测到" : procOk.Value ? "可承诺" : "待查")} |");

        if (remote is null)
        {
            sb.AppendLine($"| Kernel-Network TCP v4/v6 | {V("TcpIp/Send", "TcpIp/Recv", "TcpIp/SendIPV6", "TcpIp/RecvIPV6")} | {SendSummary(etw, c => c.Proto == "tcp" && c.Tag != "gap", k => SkippedProtocol(k, "tcp"))} | " +
                          $"采集值/发送方值见左列 | 丢事件 {etw?.EtwEventsLost?.ToString() ?? "?"} | EStats：{SendSummary(es, c => c.Proto == "tcp", k => SkippedProtocol(k, "tcp"))} | " +
                          $"{ProtocolVerdict("tcp")} |");
            sb.AppendLine($"| Kernel-Network UDP（含 QUIC） | {V("UdpIp/Send", "UdpIp/Recv", "UdpIp/SendIPV6", "UdpIp/RecvIPV6")} | {SendSummary(etw, c => c.Proto == "udp" && c.Tag != "gap", k => SkippedProtocol(k, "udp"))} | " +
                          $"采集值/发送方值见左列 | 丢事件 {etw?.EtwEventsLost?.ToString() ?? "?"} | 无 | {ProtocolVerdict("udp")} |");
        }
        else
        {
            var summaryIssues = string.Join("；", phases.SelectMany(p => (p.RemoteSummaryIssues ?? [])
                .Select(issue => $"{p.Mode}：{issue.Replace("|", "\\|")}")));
            string Conclusion(string verdict) => summaryIssues.Length > 0 ? $"待查（{summaryIssues}）" : verdict;

            foreach (var (proto, label, evt) in new[] { ("tcp", "TCP", "TcpIp/Send"), ("udp", "UDP", "UdpIp/Send") })
            {
                var sends = etw?.Sends.Where(c => c.Proto == proto && c.Tag != "gap").ToList() ?? [];
                bool SkippedV4(TruthSkipped k) => RemoteProtocol(k.Scenario, proto);
                var untested = sends.Count == 0 || etw?.Skipped.Any(SkippedV4) == true ||
                    etw?.MissingExpected.Any(e => RemoteProtocol(e.Scenario, proto)) == true;
                var forwarding = phases.SelectMany(p => (p.ProxyForwarding ?? []).Where(c => c.Proto == proto)
                    .Select(c => (Mode: p.Mode, Check: c))).ToList();
                var proxyNotes = forwarding.Select(f =>
                {
                    var exes = string.Join("、", f.Check.Processes.Select(p => Path.GetFileName(p.Exe))
                        .Distinct(StringComparer.OrdinalIgnoreCase));
                    var note = $"经本机代理 {exes} 转发，{f.Check.Verdict}";
                    return forwarding.Count == 1 ? note : $"{(f.Mode == "etw" ? "ETW" : "EStats")}：{note}";
                });
                var sourceSummary = string.Join("；", new[] { SendSummary(etw, c => c.Proto == proto && c.Tag != "gap", SkippedV4) }
                    .Concat(proxyNotes));
                var retransmitReview = phases.Any(p => p.Sends.Any(c => c.Proto == proto && c.Verdict == RetransmitReview));
                var conclusion = retransmitReview || forwarding.Any(f => f.Check.Difference != 0) ? "待查" : untested ? "未测到" :
                    sends.Any(c => c.Verdict.Contains("字节偏差", StringComparison.Ordinal)) ? "不一致" :
                    sends.Any(c => c.Verdict != Pass || (c.ReceiverVerdict != Pass && c.ReceiverVerdict != ReceiverLoss)) ||
                    etw?.Misattributed.Any(m => m.Proto == proto) == true ? "待查" :
                    sends.Any(c => c.ReceiverVerdict == ReceiverLoss) ? "发送采集一致，接收端丢包" : "三方一致";
                var fallback = proto == "tcp" ? SendSummary(es, c => c.Proto == proto, SkippedV4) : "不适用";
                sb.AppendLine($"| Kernel-Network {label} v4 发送 | {V(evt)} | {sourceSummary} | 三列字节见受控发送 | 丢事件 {etw?.EtwEventsLost?.ToString() ?? "?"} | {fallback} | {Conclusion(conclusion)} |");
                sb.AppendLine($"| Kernel-Network {label} v4 接收 | — | 服务器实收用于核对本机发送 | — | — | — | {Conclusion("未测到本机接收")} |");
                sb.AppendLine($"| Kernel-Network {label} v6 发送 | — | IPv4 目标 | — | — | — | {Conclusion("未测到")} |");
                sb.AppendLine($"| Kernel-Network {label} v6 接收 | — | IPv4 目标 | — | — | — | {Conclusion("未测到")} |");
            }
        }

        // DNS
        var dnsSeen = etw?.Dns.Any(d => d.Seen);
        var dnsDesc = etw is null || etw.Dns.Count == 0 ? "未测到"
            : string.Join("；", etw.Dns.Select(d => $"{d.Name}: {d.Verdict}，ID {string.Join(",", d.EventIds)}，字段 {string.Join("/", d.PayloadFields)}"));
        sb.AppendLine($"| DNS-Client 3008 | {build} | {dnsDesc} | — | 未看到时显示\"域名未知\" | SNI（P4） | {(dnsSeen == true ? "可用于候选域名" : "待查")} |");

        // 文件
        var fileDesc = etw is null || etw.Files.Count == 0 ? "未测到"
            : string.Join("；", etw.Files.Select(f => $"{f.Verdict}，读事件 {f.ReadEventsForPid} 个（无文件名 {f.ReadEventsWithoutName}）"));
        var fileOk = etw?.Files.All(f => f.Verdict == Pass);
        sb.AppendLine($"| Kernel-File Create/Read | {V("FileIO/Create", "FileIO/Read")} | {fileDesc} | IoSize 是**请求读取的长度**，不是实际读到的字节（读到文件末尾的那次请求也计入） | 关联不到文件名时记\"未知文件\" | 无 | {(fileOk == true && etw!.Files.Count > 0 ? "可承诺打开与读请求" : "待查")} |");

        // 丢事件
        var gapSends = etw?.Sends.Where(c => c.Tag == "gap").ToList();
        bool? gapOk = gapSends is { Count: > 0 } ? gapSends.All(c => c.InGap) : null;
        sb.AppendLine($"| 丢事件计数 | {build} | — | — | ETW 丢事件 {etw?.EtwEventsLost?.ToString() ?? "?"}，缓冲丢失 {etw?.EtwBuffersLost?.ToString() ?? "未取到"}，队列丢弃 {etw?.QueueDropped.ToString() ?? "?"}；人为中断{(gapOk is null ? "未测到" : gapOk.Value ? "已标出" : "未标出")} | — | {(gapOk is null ? "未测到" : gapOk.Value ? "缺口可见" : "待查")} |");
        return sb.ToString();
    }

    private static string Pct(double? r) => r is double q ? q.ToString("0.00%", CultureInfo.InvariantCulture) : "—";
    private static string Yn(bool b) => b ? "是" : "否";
}
