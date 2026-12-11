using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using AiUploadMonitor.Core;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;

namespace AiUploadMonitor.Collector;

/// <summary>
/// 主模式：ETW 实时会话。
/// 内核会话收进程、TCP/UDP、文件事件；另开一个会话收 DNS-Client 事件。
/// 回调线程只做"拷贝字段 + 放进有界队列"，所有处理都在处理线程里做。
/// </summary>
internal sealed class EtwCollector
{
    // ---- 回调线程放进队列的事件（TraceEvent 会复用事件对象，所以必须先拷贝出需要的字段）----
    internal abstract record Item(DateTime Utc, int Pid);
    internal sealed record ProcStart(DateTime Utc, int Pid, int ParentPid, string Exe, string? Cmd, string Name, int Ver,
        string? ImagePath = null, bool? Elevated = null) : Item(Utc, Pid);
    internal sealed record ProcStop(DateTime Utc, int Pid, string Name, int Ver) : Item(Utc, Pid);
    internal sealed record Net(DateTime Utc, int Pid, string Proto, bool Send, IPAddress? Saddr, int Sport, IPAddress? Daddr, int Dport, long Size, string Name, int Ver, bool Retransmit) : Item(Utc, Pid);
    internal sealed record Dns(DateTime Utc, int Pid, int Id, int Ver, string Name, Dictionary<string, string> Payload) : Item(Utc, Pid);
    internal sealed record FileEv(DateTime Utc, int Pid, string Type, string? Path, ulong FileObject, ulong FileKey, long? Bytes, string Name, int Ver, ulong Irp = 0) : Item(Utc, Pid);
    internal sealed record FileName(DateTime Utc, ulong FileKey, string? Path) : Item(Utc, 0);
    internal sealed record FileRelease(DateTime Utc, ulong FileObject) : Item(Utc, 0);
    internal sealed record FileEnd(DateTime Utc, ulong Irp, ulong ExtraInfo, int Status, string Name, int Ver) : Item(Utc, 0);
    internal sealed record RegistryWrite(DateTime Utc, int Pid, ProxyWrite Change) : Item(Utc, Pid);
    internal sealed record ProcessElevation(DateTime Utc, int Pid, int ParentPid, DateTime Created, bool Value) : Item(Utc, Pid);
    internal sealed record HostsWrite(DateTime Utc, int Pid, ulong Irp, long Requested, string Path) : Item(Utc, Pid);
    private sealed record SessionEnd(DateTime Utc, string Reason);

    private static readonly HashSet<int> DnsIds = new() { 3006, 3008, 3020 };
    private const string DnsProvider = "Microsoft-Windows-DNS-Client";

    private readonly Pipeline _p;
    private readonly BoundedQueue<Item> _q;
    private readonly FileEventPaths _filePaths = new();
    private readonly Dictionary<ulong, EventRecord> _reads = new();
    private readonly Dictionary<ulong, (HostsWrite Request, ProcInstance? Actor)> _hostsWrites = new();
    private readonly FileEventPaths _hostsPaths = new();
    private readonly NetguardConfig _netguardConfig;
    internal readonly Netguard Netguard;
    private readonly Dictionary<(string Key, string Setting), object> _proxyValues = new();
    private readonly List<RegistryWrite> _pendingProxyWrites = [];
    private readonly List<ProcessElevation> _pendingElevation = [];
    private readonly Lazy<Dictionary<string, string>> _driveDevices = new(Native.DriveDevices);
    private static readonly TimeSpan ReadCompletionLimit = TimeSpan.FromMinutes(2);
    private const int MaxPendingReads = 8192;
    private readonly List<string> _notes = new();
    private TraceEventSession? _kernel, _dns;
    private NetguardSources? _netguardSources;
    private Task<SessionEnd>? _kernelTask, _dnsTask;
    private string? _kernelName;
    private long _prevLostKernel, _prevLostDns, _prevBufKernel, _prevBufDns;
    private DateTime? _previousLossSample;

    public EtwCollector(Pipeline p)
    {
        _p = p;
        _q = new BoundedQueue<Item>(p.O.QueueCapacity);
        _netguardConfig = Json.ReadFile<NetguardConfig>(p.O.Netguard) ??
            throw new InvalidOperationException($"缺少有效的网络防护配置：{p.O.Netguard}");
        Netguard = new Netguard(p, _netguardConfig);
    }

    public int Run(CancellationToken ct)
    {
        // 先开订阅，再枚举已有进程：这样两者之间新起的进程两边都能看到，由进程表去重，不会漏
        StartSessions();
        var started = DateTime.UtcNow;
        _p.Health.StartEtwCoverage(started);
        SampleLoss(started);
        using var netguardSources = new NetguardSources(_p, _netguardConfig, Enq);
        _netguardSources = netguardSources;
        netguardSources.Start();
        _p.ApplySnapshot(Native.SnapshotProcesses());
        netguardSources.Tick(DateTime.UtcNow, Netguard);
        SampleLoss(DateTime.UtcNow);
        _p.WriteRunInfo(_kernelName, _notes, started);
        _p.Touch("ready");
        Console.WriteLine($"[collector] ETW 采集中，内核会话：{_kernelName}，输出：{_p.O.Out}");

        var sw = Stopwatch.StartNew();
        var lastTick = TimeSpan.Zero;
        var tickInterval = TimeSpan.FromMilliseconds(_p.O.FlushGraceSeconds.HasValue ? 500 : 1000);
        var paused = false;
        while (!ct.IsCancellationRequested)
        {
            Drain(maxItems: 50_000, waitMs: 100);

            if (sw.Elapsed - lastTick < tickInterval) continue;
            lastTick = sw.Elapsed;
            var now = DateTime.UtcNow;

            if (!paused) SampleLoss(now);
            SampleQueueLoss(now);
            SettleNetguardEvents(now);
            foreach (var irp in _reads.Keys.Where(irp => now - _reads[irp].Utc > ReadCompletionLimit).ToArray())
                _reads.Remove(irp);
            CheckSessions();
            if (!paused) netguardSources.Tick(now, Netguard);
            _p.FlushDue(now);
            _p.Table.Prune(now - TimeSpan.FromMinutes(10));

            // 控制文件：验收脚本用它来制造"采集中断"和停止采集
            if (!paused && _p.ControlExists("pause"))
            {
                _p.Health.BeginGap(DateTime.UtcNow);
                SampleLoss(DateTime.UtcNow);
                StopSessions();
                Drain(int.MaxValue, 0);
                netguardSources.Tick(DateTime.UtcNow, Netguard, final: true);
                netguardSources.Dispose();
                Drain(int.MaxValue, 0);
                SettleNetguardEvents(DateTime.UtcNow, final: true);
                ClearFileState();
                paused = true;
                _p.Untouch("resumed");
                _p.Touch("paused");
                Console.WriteLine("[collector] 已暂停（人为中断）");
            }
            else if (paused && !_p.ControlExists("pause"))
            {
                StartSessions();
                SampleLoss(DateTime.UtcNow);
                _p.ApplySnapshot(Native.SnapshotProcesses()); // 中断期间起停的进程靠快照补回
                netguardSources.Start();
                netguardSources.Tick(DateTime.UtcNow, Netguard);
                _p.Health.EndGap(DateTime.UtcNow);
                paused = false;
                _p.Untouch("paused");
                _p.Touch("resumed");
                Console.WriteLine("[collector] 已恢复");
            }

            if (_p.ControlExists("stop")) break;
            if (_p.O.DurationSeconds > 0 && sw.Elapsed.TotalSeconds >= _p.O.DurationSeconds) break;
        }

        var end = DateTime.UtcNow;
        if (!paused) SampleLoss(end);
        StopSessions();
        Drain(int.MaxValue, 0);
        if (!paused) netguardSources.Tick(end, Netguard, final: true);
        netguardSources.Dispose();
        Drain(int.MaxValue, 0);
        SettleNetguardEvents(end, final: true);
        SampleQueueLoss(end);
        if (paused) _p.Health.EndGap(end);
        _p.FlushAll(end);
        _p.Touch("done");
        Console.WriteLine("[collector] 已停止");
        return 0;
    }

    // ================= 会话 =================

    private void StartSessions()
    {
        _kernel = CreateKernelSession();
        _previousLossSample = null;
        _prevLostKernel = 0; _prevBufKernel = 0;
        var kernelSource = _kernel.Source;
        HookKernel(new KernelTraceEventParser(kernelSource));
        _kernelTask = RunSession("内核", () => kernelSource.Process());

        try
        {
            _dns = new TraceEventSession("AiUploadMonitor-Dns") { StopOnDispose = true, BufferSizeMB = 8 };
            _dns.EnableProvider(DnsProvider);
            _prevLostDns = 0; _prevBufDns = 0;
            var dnsSource = _dns.Source;
            var reg = new RegisteredTraceEventParser(dnsSource);
            reg.All += OnDns;
            _dnsTask = RunSession("DNS-Client", () => dnsSource.Process());
        }
        catch (Exception ex)
        {
            _dns?.Dispose(); _dns = null;
            MarkSessionGap(new SessionEnd(DateTime.UtcNow, $"DNS-Client 会话启动失败：{ex.Message}"));
        }
    }

    private static Task<SessionEnd> RunSession(string name, Action process) => Task.Run(() =>
    {
        try
        {
            process();
            return new SessionEnd(DateTime.UtcNow, $"{name} ETW 采集意外结束");
        }
        catch (Exception ex)
        {
            return new SessionEnd(DateTime.UtcNow, $"{name} ETW 采集故障：{ex.GetType().Name}：{ex.Message}");
        }
    });

    private void CheckSessions(DateTime? stopUtc = null)
    {
        Check(ref _kernelTask);
        Check(ref _dnsTask);

        void Check(ref Task<SessionEnd>? task)
        {
            if (task?.IsCompletedSuccessfully != true) return;
            var ended = task.Result;
            task = null;
            if (stopUtc is null || ended.Utc < stopUtc)
                MarkSessionGap(ended);
        }
    }

    private void MarkSessionGap(SessionEnd ended)
    {
        var reason = ended.Reason.ReplaceLineEndings(" ");
        _p.Health.MarkGap(ended.Utc, DateTime.MaxValue, reason);
        Note(reason);
    }

    /// <summary>
    /// 优先用自己命名的内核会话（Windows 8 起支持），避免占用全系统唯一的 "NT Kernel Logger"；
    /// 不行再退回 "NT Kernel Logger"。
    /// </summary>
    private TraceEventSession CreateKernelSession()
    {
        var kw = KernelTraceEventParser.Keywords.Process | KernelTraceEventParser.Keywords.NetworkTCPIP;
        if (_p.O.FileEvents)
            kw |= KernelTraceEventParser.Keywords.FileIOInit | KernelTraceEventParser.Keywords.FileIO | KernelTraceEventParser.Keywords.DiskFileIO;
        foreach (var name in new[] { "AiUploadMonitor-Kernel", KernelTraceEventParser.KernelSessionName })
        {
            TraceEventSession? s = null;
            try
            {
                s = new TraceEventSession(name) { BufferSizeMB = 64, StopOnDispose = true };
                s.EnableKernelProvider(kw);
                _kernelName = name;
                return s;
            }
            catch (Exception ex)
            {
                s?.Dispose();
                Note($"内核会话 {name} 启动失败：{ex.Message}");
            }
        }
        throw new InvalidOperationException("无法启动 ETW 内核会话，详见上面的提示");
    }

    private void StopSessions()
    {
        CheckSessions();
        var stopUtc = DateTime.UtcNow;
        try { _kernel?.Dispose(); } catch (Exception ex) { Note($"停止内核会话出错：{ex.Message}"); }
        try { _dns?.Dispose(); } catch (Exception ex) { Note($"停止 DNS 会话出错：{ex.Message}"); }
        try { Task.WaitAll(new[] { _kernelTask, _dnsTask }.Where(t => t is not null).Cast<Task>().ToArray(), 5000); } catch { }
        CheckSessions(stopUtc);
        _kernel = null; _dns = null; _kernelTask = null; _dnsTask = null;
    }

    /// <summary>每秒读一次各会话累计丢失数，按增量记到当前窗口。</summary>
    private void SampleLoss(DateTime now)
    {
        long lost = 0, buffers = 0;
        var kernelKnown = Sample(_kernel, ref _prevLostKernel, ref _prevBufKernel);
        var dnsKnown = _dns is null || Sample(_dns, ref _prevLostDns, ref _prevBufDns);
        var complete = kernelKnown && dnsKnown;
        _p.Health.AddEtwSample(now, lost, complete || buffers > 0 ? buffers : null,
            complete ? _previousLossSample : null);
        if (complete) _previousLossSample = now;
        if (lost > 0 || buffers > 0) ClearFileState();

        bool Sample(TraceEventSession? session, ref long previousEvents, ref long previousBuffers)
        {
            if (session is null || Native.QueryEtwLoss(session.SessionName) is not { } counters) return false;
            lost += Math.Max(0, counters.Events - previousEvents);
            buffers += Math.Max(0, counters.Buffers - previousBuffers);
            previousEvents = counters.Events;
            previousBuffers = counters.Buffers;
            return true;
        }
    }

    private void SampleQueueLoss(DateTime now)
    {
        var dropped = _q.TakeDroppedDelta();
        _p.Health.AddQueueDropped(now, dropped);
        if (dropped > 0) ClearFileState();
    }

    private void ClearFileState()
    {
        _filePaths.Clear();
        _reads.Clear();
        lock (_hostsPaths) _hostsPaths.Clear();
        _hostsWrites.Clear();
    }

    // ================= 回调（ETW 线程）=================

    private static DateTime U(TraceEvent e) => e.TimeStamp.ToUniversalTime();

    internal void Enq(Item i) => _q.TryEnqueue(i);

    private void HookKernel(KernelTraceEventParser k)
    {
        k.ProcessStart += d =>
        {
            var utc = U(d);
            var exe = d.ImageFileName;
            var identity = Native.Identity(d.ProcessID, utc, exe);
            Enq(new ProcStart(utc, d.ProcessID, d.ParentID, exe, d.CommandLine, d.EventName, d.Version,
                identity.Path, identity.Elevated));
        };
        k.ProcessStop += d => Enq(new ProcStop(U(d), d.ProcessID, d.EventName, d.Version));

        k.TcpIpSend += d => Enq(new Net(U(d), d.ProcessID, "tcp", true, d.saddr, d.sport, d.daddr, d.dport, d.size, d.EventName, d.Version, false));
        k.TcpIpRecv += d => Enq(new Net(U(d), d.ProcessID, "tcp", false, d.saddr, d.sport, d.daddr, d.dport, d.size, d.EventName, d.Version, false));
        k.TcpIpSendIPV6 += d => Enq(new Net(U(d), d.ProcessID, "tcp", true, d.saddr, d.sport, d.daddr, d.dport, d.size, d.EventName, d.Version, false));
        k.TcpIpRecvIPV6 += d => Enq(new Net(U(d), d.ProcessID, "tcp", false, d.saddr, d.sport, d.daddr, d.dport, d.size, d.EventName, d.Version, false));
        k.TcpIpRetransmit += d => Enq(new Net(U(d), d.ProcessID, "tcp", true, d.saddr, d.sport, d.daddr, d.dport, d.size, d.EventName, d.Version, true));
        k.TcpIpRetransmitIPV6 += d => Enq(new Net(U(d), d.ProcessID, "tcp", true, d.saddr, d.sport, d.daddr, d.dport, d.size, d.EventName, d.Version, true));
        k.UdpIpSend += d => Enq(new Net(U(d), d.ProcessID, "udp", true, d.saddr, d.sport, d.daddr, d.dport, d.size, d.EventName, d.Version, false));
        k.UdpIpRecv += d => Enq(new Net(U(d), d.ProcessID, "udp", false, d.saddr, d.sport, d.daddr, d.dport, d.size, d.EventName, d.Version, false));
        k.UdpIpSendIPV6 += d => Enq(new Net(U(d), d.ProcessID, "udp", true, d.saddr, d.sport, d.daddr, d.dport, d.size, d.EventName, d.Version, false));
        k.UdpIpRecvIPV6 += d => Enq(new Net(U(d), d.ProcessID, "udp", false, d.saddr, d.sport, d.daddr, d.dport, d.size, d.EventName, d.Version, false));

        if (!_p.O.FileEvents) return;
        // 不在回调里查看跟踪状态。队列里的 ProcessStart 可能还没应用，PID 也可能刚被复用。
        k.FileIOCreate += d =>
        {
            var utc = U(d);
            lock (_hostsPaths) _hostsPaths.Open(d.FileObject, utc, WatchHosts(d.FileName));
            Enq(new FileEv(utc, d.ProcessID, "file_create", d.FileName, d.FileObject, 0, null, d.EventName, d.Version, d.IrpPtr));
        };
        k.FileIORead += d => Enq(new FileEv(U(d), d.ProcessID, "file_read", null, d.FileObject, d.FileKey, d.IoSize, d.EventName, d.Version, d.IrpPtr));
        // The classic kernel FileIO flags are already enabled for reads. Select the exact
        // monitored path in the callback, before allocating or queueing any Write record.
        k.FileIOWrite += d =>
        {
            var utc = U(d);
            string? path;
            lock (_hostsPaths) path = _hostsPaths.Resolve(d.FileObject, d.FileKey, utc);
            if (path is not null && d.IrpPtr != 0 && d.IoSize > 0)
                Enq(new HostsWrite(utc, d.ProcessID, d.IrpPtr, d.IoSize, path));
        };
        k.FileIOName += d => RememberFileName(U(d), d.FileKey, d.FileName);
        k.FileIOFileCreate += d => RememberFileName(U(d), d.FileKey, d.FileName);
        k.FileIOFileRundown += d => RememberFileName(U(d), d.FileKey, d.FileName);
        k.FileIOFileDelete += d => RememberFileName(U(d), d.FileKey, null);
        k.FileIOCleanup += d => ForgetFileObject(U(d), d.FileObject);
        k.FileIOClose += d => ForgetFileObject(U(d), d.FileObject);
        k.FileIOOperationEnd += d => { if (d.IrpPtr != 0) Enq(new FileEnd(U(d), d.IrpPtr, d.ExtraInfo, d.NtStatus, d.EventName, d.Version)); };
    }

    private string? WatchHosts(string? raw)
    {
        if (raw is null || !raw.EndsWith(@"\drivers\etc\hosts", StringComparison.OrdinalIgnoreCase)) return null;
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var known = Path.Combine(windows, @"System32\drivers\etc\hosts");
        var path = raw.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)
            ? Path.Combine(windows, raw[12..]) : Native.NormalizeFilePath(raw, _driveDevices.Value);
        return path.Equals(known, StringComparison.OrdinalIgnoreCase) ? known : null;
    }

    private void RememberFileName(DateTime utc, ulong key, string? path)
    {
        if (key == 0) return;
        lock (_hostsPaths) _hostsPaths.Name(key, utc, WatchHosts(path));
        Enq(new FileName(utc, key, path));
    }

    private void ForgetFileObject(DateTime utc, ulong fileObject)
    {
        if (fileObject == 0) return;
        lock (_hostsPaths) _hostsPaths.ForgetObject(fileObject, utc);
        Enq(new FileRelease(utc, fileObject));
    }

    private void OnDns(TraceEvent d)
    {
        if (d.ProviderName != DnsProvider || !DnsIds.Contains((int)d.ID)) return;
        var payload = new Dictionary<string, string>();
        try
        {
            var names = d.PayloadNames;
            for (var i = 0; i < names.Length; i++) payload[names[i]] = d.PayloadString(i) ?? "";
        }
        catch (Exception ex) { payload["_parse_error"] = ex.Message; }
        Enq(new Dns(U(d), d.ProcessID, (int)d.ID, d.Version, d.EventName, payload));
    }

    // ================= 处理（处理线程）=================

    internal void Drain(int maxItems, int waitMs)
    {
        var n = 0;
        while (n < maxItems && _q.TryDequeue(out var item, n == 0 ? waitMs : 0))
        {
            Handle(item);
            n++;
        }
    }

    internal void Handle(Item item)
    {
        switch (item)
        {
            case ProcStart s:
            {
                var inst = _p.OnProcessStart(s.Pid, s.ParentPid, s.Utc, s.Exe, s.Cmd, ProcessStartSource.Event,
                    s.ImagePath, s.Elevated);
                _pendingElevation.RemoveAll(elevation => elevation.Pid == s.Pid &&
                    ApplyElevation(elevation, alreadyWritten: false));
                _netguardSources?.PublishProxyState(s.Utc, inst);
                if (inst.Tracked) _p.WriteProcess(inst, s.Utc, "process_start", s.Name, s.Ver);
                Netguard.Command(s.Utc, inst);
                break;
            }
            case ProcStop s:
            {
                var inst = _p.Table.FindAlive(s.Pid, s.Utc, TimeSpan.Zero);
                _p.OnProcessStop(s.Pid, s.Utc);
                if (inst?.Tracked == true)
                    _p.WriteEvent(new EventRecord
                    {
                        Utc = s.Utc, Type = "process_stop", Proc = inst.Key, Pid = s.Pid, Exe = inst.Exe, Tool = inst.Tool,
                        Tracked = true, Provider = "Kernel", EventName = s.Name, Version = s.Ver,
                    });
                break;
            }
            case Net n:
            {
                var inst = _p.Table.Resolve(n.Pid, n.Utc);
                if (n.Send && !n.Retransmit && n.Size > 0)
                    _netguardSources?.PublishProxyState(n.Utc, inst);
                // 哪一端算远端，TCP 和 UDP 的约定不同，见 NetOrientation 注释（P1a 实测得出）
                var (la, lp, ra, rp) = NetOrientation.Orient(n.Proto, n.Send, n.Saddr, n.Sport, n.Daddr, n.Dport);
                var local = Endpoint.Format(la, lp);
                var remote = Endpoint.Format(ra, rp);
                if (!n.Retransmit)
                {
                    var proxyLoopbackReceive = !n.Send && _p.IsProxy(inst.Exe) && ra is not null &&
                        IPAddress.IsLoopback(ra.IsIPv4MappedToIPv6 ? ra.MapToIPv4() : ra);
                    var localRecvAddress = proxyLoopbackReceive ? la?.ToString() : null;
                    _p.Agg.Add(n.Utc, inst, n.Proto, remote, n.Send ? n.Size : 0, n.Send ? 0 : n.Size, lp, localRecvAddress);
                    _p.ObserveProxyTraffic(n.Utc, n.Pid, n.Proto, remote, lp);
                }
                // 兼容受控验收：未跟踪的回环接收端仍需按本地监听端口拆分接收汇总。
                var loopbackReceive = !n.Send && !n.Retransmit && ra is not null && IPAddress.IsLoopback(ra);
                if (inst.Tracked || (_p.O.RecordUntracked && loopbackReceive))
                    _p.WriteEvent(new EventRecord
                    {
                        Utc = n.Utc, Type = n.Retransmit ? "tcp_retransmit" : "net", Proc = inst.Key, Pid = n.Pid,
                        Exe = inst.Exe, Tool = inst.Tool, Tracked = inst.Tracked, Provider = "Kernel", EventName = n.Name,
                        Version = n.Ver, Proto = n.Proto, Direction = n.Send ? "send" : "recv",
                        Local = local, Remote = remote, Bytes = n.Size, ParentProc = inst.Tracked ? inst.ParentKey : null,
                    }, previouslyRecordedUntracked: loopbackReceive);
                break;
            }
            case Dns d:
            {
                var inst = _p.Table.Resolve(d.Pid, d.Utc);
                _p.WriteEvent(new EventRecord
                {
                    Utc = d.Utc, Type = "dns", Proc = inst.Key, Pid = d.Pid, Exe = inst.Exe, Tool = inst.Tool,
                    Tracked = inst.Tracked, Provider = DnsProvider, EventId = d.Id, EventName = d.Name, Version = d.Ver,
                    Payload = d.Payload,
                }, previouslyRecordedUntracked: true);
                break;
            }
            case FileEv f:
                HandleFile(f);
                break;
            case FileName n:
                _filePaths.Name(n.FileKey, n.Utc, n.Path);
                break;
            case FileRelease c:
                _filePaths.ForgetObject(c.FileObject, c.Utc);
                break;
            case FileEnd e:
                CompleteRead(e);
                CompleteHostsWrite(e);
                break;
            case HostsWrite w:
                if (_reads.TryGetValue(w.Irp, out var read) && read.Utc <= w.Utc) _reads.Remove(w.Irp);
                if (_hostsWrites.Count >= MaxPendingReads) _hostsWrites.Clear();
                _hostsWrites[w.Irp] = (w, _p.Table.FindAlive(w.Pid, w.Utc, TimeSpan.Zero));
                break;
            case RegistryWrite w:
                _pendingProxyWrites.Add(w);
                break;
            case ProcessElevation e:
                if (!ApplyElevation(e, alreadyWritten: true)) _pendingElevation.Add(e);
                break;
        }
    }

    internal static ProcessElevation? ReadElevation(DateTime utc, int version, ReadOnlySpan<byte> data)
    {
        // Kernel-Process ProcessStart v3/v4 share this header, including ProcessTokenIsElevated.
        if (version is not (3 or 4) || data.Length < 48) return null;
        var created = BinaryPrimitives.ReadInt64LittleEndian(data[12..]);
        var elevated = BinaryPrimitives.ReadUInt32LittleEndian(data[44..]);
        if (created <= 0 || created > DateTime.MaxValue.ToFileTimeUtc() || elevated > 1) return null;
        return new ProcessElevation(utc, BinaryPrimitives.ReadInt32LittleEndian(data),
            BinaryPrimitives.ReadInt32LittleEndian(data[20..]), DateTime.FromFileTimeUtc(created), elevated != 0);
    }

    private bool ApplyElevation(ProcessElevation elevation, bool alreadyWritten)
    {
        var process = _p.Table.FindStart(elevation.Pid, elevation.ParentPid, elevation.Created, elevation.Utc);
        if (process is null) return false;
        if (process.Elevated is not null) return true;
        process.Elevated = elevation.Value;
        if (alreadyWritten && process.Tracked)
            _p.WriteProcess(process, elevation.Utc, "process_snapshot", "Kernel-Process/Start",
                provider: "Microsoft-Windows-Kernel-Process");
        return true;
    }

    internal void SettleNetguardEvents(DateTime now, bool final = false)
    {
        var cutoff = now.AddSeconds(-2);
        var expired = now.AddSeconds(-10);
        _pendingElevation.RemoveAll(e => final || e.Utc < expired);
        // Registry and classic process notifications are delivered on separate ETW readers.
        // Keep writes in event order and allow the process table to catch up before attribution.
        _pendingProxyWrites.Sort((a, b) => a.Utc.CompareTo(b.Utc));
        var consumed = 0;
        foreach (var write in _pendingProxyWrites)
        {
            if (!final && write.Utc > cutoff) break;
            HandleRegistryWrite(write);
            consumed++;
        }
        _pendingProxyWrites.RemoveRange(0, consumed);
    }

    private void HandleRegistryWrite(RegistryWrite write)
    {
        var change = write.Change;
        var key = (change.Key.ToUpperInvariant(), change.Setting);
        var before = change.Before ?? _proxyValues.GetValueOrDefault(key);
        if (_proxyValues.Count >= 256) _proxyValues.Clear();
        if (change.After is null) _proxyValues.Remove(key);
        else _proxyValues[key] = change.After;
        var actor = _p.Table.FindAlive(write.Pid, write.Utc, TimeSpan.Zero);
        if (actor?.CreateUtc > write.Utc) actor = null;
        Netguard.Emit(write.Utc, "netguard_proxy", new NetguardDetail(change.Operation,
            Netguard.Unknown, Setting: change.Setting, Before: before, After: change.After), actor, RegistryNetguard.Provider);
    }

    private void CompleteHostsWrite(FileEnd complete)
    {
        if (!_hostsWrites.TryGetValue(complete.Irp, out var pending) || complete.Utc < pending.Request.Utc) return;
        _hostsWrites.Remove(complete.Irp);
        if (complete.Status != 0 || complete.ExtraInfo == 0 || complete.ExtraInfo > (ulong)pending.Request.Requested ||
            complete.Utc - pending.Request.Utc > ReadCompletionLimit) return;
        Netguard.Emit(complete.Utc, "netguard_hosts", new NetguardDetail("write", Netguard.Unknown), pending.Actor,
            "Kernel", path: pending.Request.Path, bytes: (long)complete.ExtraInfo);
    }

    private void HandleFile(FileEv f)
    {
        var inst = _p.Table.FindAlive(f.Pid, f.Utc, TimeSpan.Zero);
        var tracked = inst?.Tracked == true && !_p.IsProxy(inst.Exe);
        if (f.Irp != 0 && _reads.TryGetValue(f.Irp, out var previous) && previous.Utc <= f.Utc)
            _reads.Remove(f.Irp);
        if (f.Irp != 0 && _hostsWrites.TryGetValue(f.Irp, out var write) && write.Request.Utc <= f.Utc)
            _hostsWrites.Remove(f.Irp);
        var open = f.Type == "file_create";
        if (open) _filePaths.Open(f.FileObject, f.Utc, tracked ? f.Path : null);
        if (!tracked || inst is null) return;
        var raw = f.Path ?? (open ? null : _filePaths.Resolve(f.FileObject, f.FileKey, f.Utc)) ?? "";
        var path = raw.Length == 0 ? "" : Native.NormalizeFilePath(raw, _driveDevices.Value);
        var row = new EventRecord
        {
            Utc = f.Utc, Type = f.Type, Proc = inst.Key, Pid = f.Pid, Exe = inst.Exe, Tool = inst.Tool,
            ParentProc = inst.ParentKey, Tracked = true, Provider = "Kernel", EventName = f.Name, Version = f.Ver,
            Path = path, RawPath = path == raw ? null : raw, FileObject = f.FileObject, Bytes = f.Bytes,
            FileKey = f.FileKey == 0 ? null : f.FileKey, Irp = f.Irp == 0 ? null : f.Irp,
        };
        _p.WriteEvent(row);
        if (!open && f.Irp != 0 && f.Bytes > 0 && !_reads.ContainsKey(f.Irp))
        {
            if (_reads.Count == MaxPendingReads) _reads.Clear();
            _reads.Add(f.Irp, row);
        }
    }

    private void CompleteRead(FileEnd e)
    {
        if (!_reads.TryGetValue(e.Irp, out var read) || e.Utc < read.Utc) return;
        _reads.Remove(e.Irp);
        // 完成线程可能属于别的进程。只用刚关联到的 Read 的归属，并验证完成状态与返回长度。
        if (e.Status != 0 || e.ExtraInfo == 0 || e.ExtraInfo > (ulong)read.Bytes!.Value ||
            e.Utc - read.Utc > ReadCompletionLimit) return;
        _p.WriteEvent(read with
        {
            Utc = e.Utc, Type = "file_read_done", EventName = e.Name, Version = e.Ver,
            Bytes = (long)e.ExtraInfo, ReadRequestUtc = read.Utc,
        });
    }

    private void Note(string msg)
    {
        _notes.Add(msg);
        Console.Error.WriteLine("[collector] " + msg);
    }
}
