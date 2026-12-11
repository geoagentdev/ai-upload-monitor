using System.ComponentModel;
using System.Net.NetworkInformation;
using System.Security;
using System.Text.RegularExpressions;
using System.Xml;
using AiUploadMonitor.Core;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;
using Microsoft.Win32;

namespace AiUploadMonitor.Collector;

internal sealed class NetguardSources(Pipeline pipeline, NetguardConfig config, Action<EtwCollector.Item> enqueue)
    : IDisposable
{
    private readonly Queue<(DateTime Due, FirewallChange Change)> _firewallEvents = new();
    private readonly List<RegistryNetguard.Watch> _registryWatches = [];
    private readonly Regex[] _tunPatterns = config.TunInterfacePatterns.Select(pattern =>
        new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking,
            TimeSpan.FromMilliseconds(50))).ToArray();
    private FirewallSubscription? _firewall;
    private TraceEventSession? _registry;
    private Task? _registryTask;
    private static readonly Guid ProcessProviderId = new("22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716");
    private const ulong ProcessKeyword = 0x10;
    private long _registryLoss;
    private NetworkConfiguration.Summary? _routes, _dns;
    private NetguardProxyState? _proxyState;
    private long _proxyGeneration, _publishedGeneration;
    private DateTime _nextSample;
    private readonly HashSet<string> _reported = [];

    public void Start()
    {
        try { _firewall = new FirewallSubscription(); }
        catch (Win32Exception ex) { Report("Firewall 日志订阅失败", ex); }

        try
        {
            _registry = new TraceEventSession("AiUploadMonitor-Netguard-Registry") { StopOnDispose = true, BufferSizeMB = 8 };
            var source = _registry.Source;
            source.AllEvents += OnManifestEvent;
            _registry.EnableProvider(RegistryNetguard.ProviderId, TraceEventLevel.Informational, RegistryNetguard.Keywords);
            try
            {
                _registry.EnableProvider(ProcessProviderId, TraceEventLevel.Informational, ProcessKeyword,
                    new TraceEventProviderOptions { EventIDsToEnable = [1] });
            }
            catch (Exception ex) { Report("Kernel-Process 提升状态订阅失败", ex); }
            _registryTask = Task.Run(() => source.Process());
            _registryLoss = 0;
        }
        catch (Exception ex)
        {
            Report("Kernel-Registry 启动失败，切换注册表通知", ex);
            StopRegistry();
            StartRegistryWatches();
        }
    }

    private void OnManifestEvent(TraceEvent data)
    {
        // Filter the raw provider and event IDs. Decoding does not require TDH to discover a template.
        var id = (int)data.ID;
        if (data.ProviderGuid == RegistryNetguard.ProviderId && id is 5 or 6)
        {
            var write = RegistryNetguard.ReadEvent(id, data.Version, data.EventData());
            if (write is not null)
                enqueue(new EtwCollector.RegistryWrite(data.TimeStamp.ToUniversalTime(), data.ProcessID, write));
        }
        else if (data.ProviderGuid == ProcessProviderId && id == 1 &&
                 EtwCollector.ReadElevation(data.TimeStamp.ToUniversalTime(), data.Version, data.EventData()) is { } elevation)
        {
            enqueue(elevation);
        }
    }

    private void StartRegistryWatches()
    {
        AddWatch(Registry.CurrentUser, RegistryNetguard.InternetSettings, false);
        AddWatch(Registry.LocalMachine, RegistryNetguard.Connections, true);
    }

    private void AddWatch(RegistryKey root, string path, bool machine)
    {
        try { _registryWatches.Add(new RegistryNetguard.Watch(root, path, machine)); }
        catch (Exception ex) when (ex is Win32Exception or UnauthorizedAccessException or SecurityException or InvalidOperationException)
        {
            Report($"注册表通知不可用 ({(machine ? "HKLM" : "HKCU")})", ex);
        }
    }

    public void Tick(DateTime now, Netguard netguard, bool final = false)
    {
        try
        {
            _firewall?.Read(xml =>
            {
                try
                {
                    if (FirewallChange.Parse(xml) is { } change)
                        _firewallEvents.Enqueue((now + TimeSpan.FromSeconds(Math.Clamp(config.FirewallCorrelationSeconds, 1, 5)), change));
                }
                catch (Exception ex) when (ex is XmlException or ArgumentException)
                { Report("Firewall XML 解析失败", ex); }
            });
        }
        catch (Win32Exception ex)
        {
            Report("Firewall 读取中断", ex);
            _firewall?.Dispose();
            _firewall = null;
        }
        while (_firewallEvents.TryPeek(out var entry) && (final || entry.Due <= now))
        {
            _firewallEvents.Dequeue();
            netguard.Firewall(entry.Change);
        }
        if (!final && _registryTask?.IsCompleted == true)
        {
            Report("Kernel-Registry 会话中断，切换注册表通知", _registryTask.Exception);
            StopRegistry();
            StartRegistryWatches();
        }
        if (_registry is not null)
        {
            var lost = _registry.EventsLost;
            if (lost > _registryLoss) pipeline.Health.AddEtwLost(now, lost - _registryLoss, null);
            _registryLoss = lost;
        }
        foreach (var watch in _registryWatches.ToArray())
        {
            try
            {
                watch.Read(write => netguard.Emit(now, "netguard_proxy",
                    new NetguardDetail(write.Operation, Netguard.Unknown, Setting: write.Setting,
                        Before: write.Before, After: write.After), null, "RegNotifyChangeKeyValue"));
            }
            catch (Exception ex) when (ex is Win32Exception or UnauthorizedAccessException or SecurityException or IOException)
            {
                Report("注册表通知中断", ex);
                _registryWatches.Remove(watch);
                watch.Dispose();
            }
        }

        if (final) return;
        netguard.Prune(now);
        if (now < _nextSample) return;
        _nextSample = now.AddSeconds(1);
        try
        {
            var adapters = NetworkConfiguration.ActiveInterfaces();
            UpdateSummary(now, netguard, "dns", ref _dns, NetworkConfiguration.Dns(adapters));
            SetProxyState(NetworkConfiguration.ProxyState(adapters, _tunPatterns));
        }
        catch (Exception ex) when (ex is NetworkInformationException or UnauthorizedAccessException or SecurityException or IOException)
        {
            Report("DNS 或代理状态读取失败", ex);
            SetProxyState(new([], []));
        }
        try { UpdateSummary(now, netguard, "route", ref _routes, NetworkConfiguration.Routes()); }
        catch (Win32Exception ex) { Report("路由表读取失败", ex); }
    }

    private void SetProxyState(NetguardProxyState state)
    {
        if (_proxyState is { } previous && previous.TunAddresses.SequenceEqual(state.TunAddresses) &&
            previous.LoopbackEndpoints.SequenceEqual(state.LoopbackEndpoints)) return;
        _proxyState = state with { Generation = ++_proxyGeneration };
    }

    public void PublishProxyState(DateTime utc, ProcInstance process)
    {
        if (!process.Tracked || pipeline.IsProxy(process.Exe) || _proxyState is not { } state) return;
        if (_publishedGeneration == state.Generation) return;
        pipeline.WriteNetguard(new EventRecord
        {
            Utc = utc, Type = "netguard_proxy_state", ProxyState = state, Tracked = true,
            Proc = process.Key, Pid = process.Pid, Tool = process.Tool, Exe = process.Exe,
        });
        _publishedGeneration = state.Generation;
    }

    private static void UpdateSummary(DateTime utc, Netguard netguard, string setting,
        ref NetworkConfiguration.Summary? previous, NetworkConfiguration.Summary current)
    {
        if (previous is not null && previous.Sha256 != current.Sha256)
            netguard.Emit(utc, "netguard_route", new NetguardDetail("setting", Netguard.Unknown,
                Setting: setting, Before: previous, After: current), null);
        previous = current;
    }

    private void Report(string message, Exception? exception)
    {
        if (_reported.Add(message)) pipeline.NetguardStatus(exception is null ? message : $"{message}：{exception.Message}");
    }

    private void StopRegistry()
    {
        _registry?.Dispose();
        try { _registryTask?.Wait(2000); } catch (AggregateException) { }
        _registry = null;
        _registryTask = null;
    }

    public void Dispose()
    {
        _firewall?.Dispose();
        _firewall = null;
        StopRegistry();
        foreach (var watch in _registryWatches) watch.Dispose();
        _registryWatches.Clear();
        _nextSample = default;
        _dns = _routes = null;
        _proxyState = null;
    }
}
