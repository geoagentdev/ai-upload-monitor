using AiUploadMonitor.Core;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;

namespace AiUploadMonitor.Collector;

/// <summary>命令行参数。</summary>
internal sealed class Options
{
    public const int DefaultProxyPollMilliseconds = 250;

    public string Mode = "etw";
    public string Out = "";
    public int WindowSeconds = 10;
    public int? FlushGraceSeconds;
    public int DurationSeconds; // 0 = 一直跑，直到出现 control\stop 文件或 Ctrl+C
    public string? Config;
    public string Proxies = Path.Combine(AppContext.BaseDirectory, "proxies.json");
    public string Netguard = Path.Combine(AppContext.BaseDirectory, "netguard.json");
    public List<int> TrackPids = new();
    public List<string> TrackNames = new();
    public List<string> TrackCmds = new();
    public bool FileEvents = true;
    // 只记元数据：命令行仍在内存里用于识别工具，但不写进 events.jsonl，避免把提示词或令牌落盘
    public bool MetadataOnly;
    public bool RecordUntracked;
    public bool Proxy = true;
    public int ProxyPollMilliseconds = DefaultProxyPollMilliseconds;
    public int QueueCapacity = 200_000;

    public static Options Parse(string[] args)
    {
        var o = new Options();
        for (var i = 0; i < args.Length; i++)
        {
            // 取下一个参数作为值。值本身可能以 -- 开头（例如 --track-cmd "--role tracked"），所以不做判断直接取
            string Next() => i + 1 < args.Length ? args[++i] : throw new ArgumentException($"{args[i]} 缺少参数值");
            switch (args[i])
            {
                case "--mode": o.Mode = Next(); break;
                case "--out": o.Out = Next(); break;
                case "--window": o.WindowSeconds = int.Parse(Next()); break;
                case "--flush-grace": o.FlushGraceSeconds = int.Parse(Next()); break;
                case "--duration": o.DurationSeconds = int.Parse(Next()); break;
                case "--config": o.Config = Next(); break;
                case "--proxies": o.Proxies = Next(); break;
                case "--netguard": o.Netguard = Next(); break;
                case "--track-pid": o.TrackPids.Add(int.Parse(Next())); break;
                case "--track-name": o.TrackNames.Add(Next()); break;
                case "--track-cmd": o.TrackCmds.Add(Next()); break;
                case "--no-file": o.FileEvents = false; break;
                case "--metadata-only": o.MetadataOnly = true; break;
                case "--record-untracked": o.RecordUntracked = true; break;
                case "--proxy": o.Proxy = true; break;
                case "--no-proxy": o.Proxy = false; break;
                case "--proxy-poll-ms": o.ProxyPollMilliseconds = int.Parse(Next()); break;
                case "--queue": o.QueueCapacity = int.Parse(Next()); break;
                default: throw new ArgumentException($"不认识的参数：{args[i]}");
            }
        }
        if (o.Mode is not ("etw" or "estats")) throw new ArgumentException("--mode 只能是 etw 或 estats");
        if (string.IsNullOrEmpty(o.Out)) throw new ArgumentException("必须指定 --out <目录>");
        if (o.WindowSeconds <= 0) throw new ArgumentException("--window 必须大于 0");
        if (o.FlushGraceSeconds < 0) throw new ArgumentException("--flush-grace 不能小于 0");
        if (o.ProxyPollMilliseconds <= 0) throw new ArgumentException("--proxy-poll-ms 必须大于 0");
        return o;
    }

    public ToolRules BuildRules() => ToolRules.Load(Config,
        TrackNames.Select(n => new ToolRule { Tool = "name:" + n, Exe = new[] { n } })
            .Concat(TrackCmds.Select(c => new ToolRule { Tool = "cmd:" + c, CmdContains = new[] { c } })),
        TrackPids,
        exclude: new[] { Environment.ProcessId }); // 采集器自己永不跟踪，原因见 ToolRules 构造函数注释
}

/// <summary>
/// 两种模式共用的后半段：进程表、时间窗聚合、健康记录、输出文件、控制文件。
/// 只在处理线程里使用（ProcessTable 不是线程安全的）。
/// </summary>
internal sealed class Pipeline : IDisposable
{
    public readonly Options O;
    public readonly string BootId;
    public readonly ProcessTable Table;
    public readonly WindowAggregator Agg;
    public readonly HealthTracker Health;
    public readonly TimeSpan W;
    private readonly HashSet<string> _proxyNames;
    private readonly string? _displayVersion;
    private readonly JsonlWriter _windows, _health, _events;
    private readonly MihomoCollector? _mihomo;
    private readonly ProcessTable? _proxyProcesses;
    private readonly ProxyEtwConnections? _proxyEtw;
    private readonly Dictionary<DateTime, long> _netguardSuppressed = new();
    private readonly HashSet<string> _snapshotRecorded = new();
    private JsonlWriter? _gaps;
    private string StopTimePath => Path.Combine(O.Out, "stopped.json");

    public Pipeline(Options o, DateTime startUtc, string bootId, string? displayVersion = null,
        string mihomoPipePrefix = MihomoCollector.PipePrefix)
    {
        O = o;
        var proxies = Json.ReadFile<string[]>(o.Proxies) ??
            throw new InvalidOperationException($"缺少有效的代理进程名单：{o.Proxies}");
        _proxyNames = new HashSet<string>(proxies, StringComparer.OrdinalIgnoreCase);
        W = TimeSpan.FromSeconds(o.WindowSeconds);
        BootId = bootId;
        _displayVersion = displayVersion;
        var rules = o.BuildRules();
        Table = new ProcessTable(BootId, rules);
        Agg = new WindowAggregator(W, o.FlushGraceSeconds is int grace ? TimeSpan.FromSeconds(grace) : null);
        Health = new HealthTracker(W, startUtc, o.Mode);
        Directory.CreateDirectory(o.Out);
        Directory.CreateDirectory(ControlDir);
        File.Delete(StopTimePath);
        _windows = new JsonlWriter(Path.Combine(o.Out, "windows.jsonl"));
        _health = new JsonlWriter(Path.Combine(o.Out, "health.jsonl"));
        var eventResolver = new DefaultJsonTypeInfoResolver();
        eventResolver.Modifiers.Add(info =>
        {
            if (info.Type == typeof(EventRecord))
                info.Properties.Single(property => property.Name == "elevated").ShouldSerialize =
                    (row, _) => ((EventRecord)row).Type is "process_start" or "process_snapshot";
        });
        _events = new JsonlWriter(Path.Combine(o.Out, "events.jsonl"),
            new JsonSerializerOptions(Json.Sparse) { TypeInfoResolver = eventResolver });
        if (o.Proxy)
        {
            // 代理记录含目标地址，只有配置文件里的工具规则可以授权写入。
            var proxyRules = ToolRules.Load(o.Config, [], [], exclude: [Environment.ProcessId]);
            if (o.Mode == "etw")
            {
                _proxyProcesses = new ProcessTable(BootId, proxyRules);
                _proxyEtw = new ProxyEtwConnections();
            }
            _mihomo = new MihomoCollector(o.Out, o.ProxyPollMilliseconds, proxyRules, _proxyEtw,
                WriteProxyHealth, mihomoPipePrefix);
        }
    }

    public string ControlDir => Path.Combine(O.Out, "control");
    public bool ControlExists(string name) => File.Exists(Path.Combine(ControlDir, name));
    public void Touch(string name) => File.WriteAllText(Path.Combine(O.Out, name), DateTime.UtcNow.ToString("O"));
    public void Untouch(string name) { try { File.Delete(Path.Combine(O.Out, name)); } catch { } }

    public bool IsProxy(string? exe) => exe is not null && _proxyNames.Contains(exe);

    public bool RecordsTrackedDetails(bool tracked, string? exe) =>
        tracked && (O.RecordUntracked || !IsProxy(exe));

    // 默认名单内的代理只写 ETW 窗口，父链归属不扩大明细的落盘范围。
    public void WriteEvent(EventRecord e, bool previouslyRecordedUntracked = false)
    {
        if (RecordsTrackedDetails(e.Tracked, e.Exe) || (O.RecordUntracked && previouslyRecordedUntracked))
            _events.Write(e);
    }

    public void WriteNetguard(EventRecord e)
    {
        if (e.Type == "netguard_route" ||
            RecordsTrackedDetails(e.Tracked, e.Exe) || O.RecordUntracked)
            _events.Write(e);
        else
        {
            var start = WindowAggregator.Floor(e.Utc, W);
            _netguardSuppressed[start] = _netguardSuppressed.GetValueOrDefault(start) + 1;
        }
    }

    public void NetguardStatus(string message)
    {
        var start = WindowAggregator.Floor(DateTime.UtcNow, W);
        _health.Write(new HealthRow(start, start + W, O.Mode, null, null, 0, false,
            Late: true, NetguardStatus: message));
        _health.Flush();
    }

    // 缺测可能在进程退出后才发现。EStats 在连接进入跟踪器时已按实例筛选。
    public void WriteGap(EStatsGapRow g) =>
        (_gaps ??= new JsonlWriter(Path.Combine(O.Out, "estats_gaps.jsonl"))).Write(g);

    /// <summary>把进程快照灌进进程表（重复的会被进程表去重）。拿不到创建时间的进程不入表，事件来时归为占位实例。</summary>
    public void ApplySnapshot(IEnumerable<Native.ProcInfo> snapshot)
    {
        foreach (var p in snapshot)
        {
            if (p.CreateUtc is not DateTime c) continue;
            var inst = OnProcessStart(p.Pid, p.ParentPid, c, p.Exe, p.CommandLine,
                ProcessStartSource.Snapshot, p.ImagePath, p.Elevated);
            if (RecordsTrackedDetails(inst.Tracked, inst.Exe) && _snapshotRecorded.Add(inst.Key))
                WriteProcess(inst, DateTime.UtcNow, "process_snapshot");
        }
    }

    public ProcInstance OnProcessStart(int pid, int ppid, DateTime utc, string exe, string? cmd,
        ProcessStartSource source, string? imagePath = null, bool? elevated = null)
    {
        var inst = Table.OnStart(pid, ppid, utc, exe, cmd, source);
        inst.ImagePath ??= imagePath;
        inst.Elevated ??= elevated;
        _proxyProcesses?.OnStart(pid, ppid, utc, exe, cmd, source);
        return inst;
    }

    public void WriteProcess(ProcInstance inst, DateTime utc, string type, string? eventName = null, int? version = null,
        string? provider = null) =>
        WriteEvent(new EventRecord
        {
            Utc = utc, Type = type, Proc = inst.Key, Pid = inst.Pid, Exe = inst.Exe, Tool = inst.Tool,
            Tracked = inst.Tracked, Provider = provider ?? (type == "process_start" ? "Kernel" : "snapshot"),
            EventName = eventName, Version = version, ParentPid = inst.ParentPid, ParentProc = inst.ParentKey,
            Elevated = inst.Elevated, CommandLine = O.MetadataOnly ? null : inst.CommandLine,
        });

    public void OnProcessStop(int pid, DateTime utc)
    {
        Table.OnStop(pid, utc);
        _proxyProcesses?.OnStop(pid, utc);
    }

    public void ObserveProxyTraffic(DateTime utc, int pid, string proto, string remote, int localPort)
    {
        if (_proxyProcesses is null || !Endpoint.NeedsLocalPort(remote)) return;
        var process = _proxyProcesses.FindAlive(pid, utc, TimeSpan.Zero);
        if (process is { Tracked: true, Tool: string tool } && process.CreateUtc <= utc)
            _proxyEtw!.Observe(utc, process.Exe, proto, localPort, tool);
    }

    /// <summary>按等待时间输出已结束的窗口。先发布原始事件，最后发布健康窗口供规则端确认批次。</summary>
    public void FlushDue(DateTime nowUtc)
    {
        FlushRows(Agg.DueThrough(nowUtc));
        _proxyProcesses?.Prune(nowUtc - TimeSpan.FromMinutes(10));
    }

    public void FlushAll(DateTime nowUtc)
    {
        // 等待轮询退出并写完代理收尾，再发布最后的窗口。
        _mihomo?.Stop();
        FlushRows(WindowAggregator.Floor(nowUtc, W) + W, all: true);
        Json.WriteFile(StopTimePath, nowUtc);
    }

    private void WriteProxyHealth(DateTime utc, string status, string? reason)
    {
        var start = WindowAggregator.Floor(utc, W);
        // 代理是独立数据源。可用性变化单独补记，留给 ETW 的丢失及缺口字段原值。
        _health.Write(new HealthRow(start, start + W, O.Mode, null, null, 0, false,
            Late: true, ProxyStatus: status, ProxyReason: reason));
        _health.Flush();
    }

    private void FlushRows(DateTime through, bool all = false)
    {
        _events.Flush();
        foreach (var r in all ? Agg.FlushAll() : Agg.Flush(through))
            if (O.RecordUntracked || (IsProxy(r.Exe) ? O.Mode == "etw" : r.Tracked))
                _windows.Write(r);
        _windows.Flush();
        foreach (var h in Health.Flush(through)) _health.Write(h);
        foreach (var start in _netguardSuppressed.Keys.Where(start => all || start + W <= through).ToArray())
        {
            _health.Write(new HealthRow(start, start + W, O.Mode, null, null, 0, false,
                Late: true, NetguardSuppressed: _netguardSuppressed[start]));
            _netguardSuppressed.Remove(start);
        }
        _health.Flush();
        _gaps?.Flush();
    }

    public void WriteRunInfo(string? kernelSession, List<string> notes, DateTime? startedUtc = null)
    {
        var info = new RunInfo(O.Mode, startedUtc ?? DateTime.UtcNow, Environment.OSVersion.VersionString, _displayVersion,
            BootId, O.WindowSeconds, kernelSession,
            typeof(Microsoft.Diagnostics.Tracing.Session.TraceEventSession).Assembly.GetName().Version?.ToString(),
            O.Mode == "etw" && O.FileEvents, notes, O.RecordUntracked);
        Json.WriteFile(Path.Combine(O.Out, "run.json"), info);
    }

    public void Dispose()
    {
        _mihomo?.Dispose();
        _windows.Dispose(); _health.Dispose(); _events.Dispose(); _gaps?.Dispose();
    }
}
