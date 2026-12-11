using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using AiUploadMonitor.Core;

// 比对程序：读各阶段的真值和采集器输出，写 P1a 或 P1b 报告。
// 退出码：0 = 所有指定阶段通过；1 = 参数错误；4 = 任一阶段未通过（报告照样写出）。

var phases = new List<(string Mode, string Dir)>();
string? outDir = null;
string? remote = null;
string? proxiesPath = null;
var tolerance = 0.01;
for (var i = 0; i < args.Length; i++)
{
    switch (args[i])
    {
        case "--phase":
            var kv = args[++i].Split('=', 2);
            if (kv.Length != 2) { Console.Error.WriteLine("--phase 格式：模式=目录"); return 1; }
            phases.Add((kv[0], kv[1]));
            break;
        case "--out": outDir = args[++i]; break;
        case "--target":
            try
            {
                var target = P1bProtocol.NormalizeEndpoint(args[++i])
                    ?? throw new ArgumentException("Compare --target 需要已解析的 IPv4 地址和端口");
                var (host, port) = P1bProtocol.ParseTarget(target);
                if (!IPAddress.TryParse(host, out var address) || address.AddressFamily != AddressFamily.InterNetwork)
                    throw new ArgumentException("Compare --target 需要已解析的 IPv4 地址和端口");
                remote = Endpoint.Format(address, port);
            }
            catch (ArgumentException e) { Console.Error.WriteLine(e.Message); return 1; }
            break;
        case "--tolerance": tolerance = double.Parse(args[++i], CultureInfo.InvariantCulture); break;
        case "--proxies":
            if (i + 1 == args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal))
            {
                Console.Error.WriteLine("--proxies 需要代理清单文件路径");
                return 1;
            }
            proxiesPath = args[++i];
            break;
        default: Console.Error.WriteLine($"不认识的参数：{args[i]}"); return 1;
    }
}
if (phases.Count == 0 || outDir is null)
{
    Console.Error.WriteLine("用法：Compare --phase etw=<目录> [--phase estats=<目录>] --out <目录> [--target <IPv4>:<端口>] [--proxies <文件>]");
    return 1;
}

string[]? proxies = null;
if (proxiesPath is not null)
{
    try
    {
        proxies = Json.ReadFile<string[]>(proxiesPath);
        if (proxies is null || proxies.Any(string.IsNullOrWhiteSpace))
        {
            Console.Error.WriteLine($"--proxies 清单不存在或格式无效（应为 exe 名称的 JSON 数组）：{proxiesPath}");
            return 1;
        }
    }
    catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
    {
        Console.Error.WriteLine($"--proxies 无法读取 {proxiesPath}：{e.Message}");
        return 1;
    }
}

var reports = phases.Select(p => P1aComparer.Compare(PhaseInput.Load(p.Mode, p.Dir, remote), tolerance, proxies)).ToList();
Directory.CreateDirectory(outDir);
var prefix = remote is null ? "p1a-report" : "p1b-report";
var md = Path.Combine(outDir, prefix + ".md");
File.WriteAllText(md, P1aComparer.RenderMarkdown(reports));
Json.WriteFile(Path.Combine(outDir, prefix + ".json"), reports);

foreach (var r in reports)
    Console.WriteLine($"{r.Mode}: {(r.Passed ? "通过" : $"未通过（{r.Failures.Count} 个问题）")}");
Console.WriteLine($"报告：{md}");

return P1aComparer.AllPhasesPassed(reports) ? 0 : 4;
