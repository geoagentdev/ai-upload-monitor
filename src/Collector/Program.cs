using AiUploadMonitor.Collector;
using Microsoft.Diagnostics.Tracing.Session;

// 采集器入口。用法见 README-P1a.md。
Options o;
try
{
    o = Options.Parse(args);
}
catch (Exception ex)
{
    Console.Error.WriteLine($"参数错误：{ex.Message}");
    Console.Error.WriteLine($"用法：Collector --out <目录> [--mode etw|estats] [--window 10] [--flush-grace 秒] [--duration 秒] [--config tools.json] [--netguard netguard.json] [--proxies proxies.json] [--track-name x.exe] [--track-cmd 关键字] [--track-pid N] [--record-untracked] [--no-file] [--metadata-only] [--proxy|--no-proxy] [--proxy-poll-ms {Options.DefaultProxyPollMilliseconds}]");
    return 1;
}

// ETW 内核会话和 EStats 都要管理员权限；没有就直接说清楚并退出，不要等到半路崩
var elevated = o.Mode == "etw" ? TraceEventSession.IsElevated() == true : Native.IsAdmin();
if (!elevated)
{
    Console.Error.WriteLine("需要管理员权限：请在\"以管理员身份运行\"的 PowerShell 里启动。");
    return 2;
}

using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); }; // Ctrl+C：干净停止并刷盘

try
{
    using var pipeline = new Pipeline(o, DateTime.UtcNow, Native.BootId(), Native.DisplayVersion());
    return o.Mode == "etw"
        ? new EtwCollector(pipeline).Run(cts.Token)
        : new EStatsCollector(pipeline).Run(cts.Token);
}
catch (Exception ex)
{
    Console.Error.WriteLine($"采集器出错：{ex}");
    return 3;
}
