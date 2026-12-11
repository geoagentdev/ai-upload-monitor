namespace AiUploadMonitor.Core;

/// <summary>一条 AI 工具识别规则。进程名和命令行关键字都写了的，两者要同时满足。</summary>
public sealed class ToolRule
{
    public string Tool { get; set; } = "";
    /// <summary>可执行文件名（不分大小写），如 codex.exe。为空表示不限。</summary>
    public string[]? Exe { get; set; }
    /// <summary>命令行里任意一个关键字出现即可。为空表示不限。</summary>
    public string[]? CmdContains { get; set; }
    /// <summary>true 表示这是多插件共用的宿主（如 Code.exe），只能归到宿主一级。</summary>
    public bool HostLevel { get; set; }
}

public sealed class ToolConfig
{
    public List<ToolRule> Tools { get; set; } = new();
}

/// <summary>
/// 判断一个新进程是不是要跟踪的 AI 工具根进程。
/// 子孙进程的跟踪靠 ProcessTable 沿父子链继承，这里只管"根"。
/// </summary>
public sealed class ToolRules
{
    private readonly List<ToolRule> _rules;
    private readonly HashSet<int> _pids;
    private readonly HashSet<int> _exclude;

    /// <param name="excludePids">永不跟踪的 PID。采集器把自己放进来：它的命令行里带着 --track-cmd 的关键字，
    /// 不排除就会跟踪到自己，自己写输出文件产生的文件事件又被写进输出文件，循环放大。</param>
    public ToolRules(IEnumerable<ToolRule> rules, IEnumerable<int>? extraPids = null, IEnumerable<int>? excludePids = null)
    {
        _rules = rules.ToList();
        _pids = new HashSet<int>(extraPids ?? Array.Empty<int>());
        _exclude = new HashSet<int>(excludePids ?? Array.Empty<int>());
    }

    public static ToolRules Load(string? path, IEnumerable<ToolRule> extra, IEnumerable<int> pids, IEnumerable<int>? exclude = null)
    {
        var cfg = path is null ? null : Json.ReadFile<ToolConfig>(path);
        return new ToolRules((cfg?.Tools ?? new()).Concat(extra), pids, exclude);
    }

    public bool IsExcluded(int pid) => _exclude.Contains(pid);

    public IReadOnlyList<ToolRule> Rules => _rules;

    /// <summary>返回命中的工具名；不命中返回 null。</summary>
    public string? Match(int pid, string exe, string? commandLine)
    {
        if (_exclude.Contains(pid)) return null;
        if (_pids.Contains(pid)) return $"pid:{pid}";
        return MatchRules(exe, commandLine);
    }

    /// <summary>只有可执行文件信息时，应用不要求 PID 或命令行的规则。</summary>
    public string? MatchExe(string exe) => MatchRules(exe, null);

    private string? MatchRules(string exe, string? commandLine)
    {
        var name = System.IO.Path.GetFileName(exe ?? "");
        foreach (var r in _rules)
        {
            if (r.Exe is { Length: > 0 } &&
                !r.Exe.Any(e => string.Equals(e, name, StringComparison.OrdinalIgnoreCase)))
                continue;
            if (r.CmdContains is { Length: > 0 } &&
                (commandLine is null ||
                 !r.CmdContains.Any(k => commandLine.Contains(k, StringComparison.OrdinalIgnoreCase))))
                continue;
            if (r.Exe is not { Length: > 0 } && r.CmdContains is not { Length: > 0 }) continue; // 空规则不匹配任何东西
            return r.Tool;
        }
        return null;
    }
}
