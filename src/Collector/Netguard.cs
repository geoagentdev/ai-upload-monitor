using System.Text.RegularExpressions;
using System.Xml.Linq;
using AiUploadMonitor.Core;

namespace AiUploadMonitor.Collector;

internal sealed class NetguardConfig
{
    public int FirewallCorrelationSeconds { get; init; } = 5;
    public string[] TunInterfacePatterns { get; init; } = [];
    public CommandPattern[] CommandPatterns { get; init; } = [];
    public sealed record CommandPattern(string Name, string Regex, string? FirewallOperation);
}

internal sealed record FirewallChange(DateTime Utc, int EventId, NetguardDetail Detail)
{
    public const string Provider = "Microsoft-Windows-Windows Firewall With Advanced Security";
    public static readonly int[] Ids = [2002, 2003, 2004, 2005, 2006, 2010, 2052, 2097, 2099];

    public static FirewallChange? Parse(string xml)
    {
        var root = XElement.Parse(xml);
        var ns = root.Name.Namespace;
        var system = root.Element(ns + "System");
        if ((string?)system?.Element(ns + "Provider")?.Attribute("Name") != Provider ||
            !int.TryParse((string?)system?.Element(ns + "EventID"), out var id) ||
            !DateTimeOffset.TryParse((string?)system?.Element(ns + "TimeCreated")?.Attribute("SystemTime"), out var time))
            return null;
        var operation = id switch
        {
            2004 or 2097 => "add",
            2005 or 2099 => "modify",
            2006 or 2052 => "delete",
            2002 or 2003 or 2010 => "setting",
            _ => null,
        };
        if (operation is null) return null;
        var data = root.Element(ns + "EventData")?.Elements(ns + "Data")
            .Where(item => item.Attribute("Name") is not null)
            .ToDictionary(item => (string)item.Attribute("Name")!, item => item.Value, StringComparer.Ordinal);
        if (data is null || data.GetValueOrDefault("ErrorCode") is string error && error is not ("0" or "0x0"))
            return null;
        string? Get(string key) => data.GetValueOrDefault(key) is { Length: > 0 } value ? value : null;
        return new FirewallChange(time.UtcDateTime, id, new NetguardDetail(operation, Netguard.Unknown,
            RuleId: Get("RuleId"), RuleName: Get("RuleName"), ApplicationPath: Get("ApplicationPath"),
            ModifyingApplication: Get("ModifyingApplication"), ModifyingUser: Get("ModifyingUser"),
            Direction: Get("Direction") switch { "1" => "inbound", "2" => "outbound", var value => value },
            Action: Get("Action") switch { "2" => "block", "3" => "allow", var value => value },
            Enabled: Get("Active") switch { "0" => false, "1" => true, _ => null },
            RemoteAddresses: Get("RemoteAddresses"), RemotePorts: Get("RemotePorts"), Profiles: Get("Profiles"),
            Setting: id == 2010 ? "network_profile" : Get("SettingType"),
            Before: id == 2010 ? Get("OldProfile") : null,
            After: Get("SettingValueString") ?? Get("SettingValueDisplay") ?? Get("SettingValue") ?? Get("NewProfile")));
    }
}

internal sealed class Netguard(Pipeline pipeline, NetguardConfig config)
{
    public const string Unknown = "改动者未知";
    public const string Attributed = "跟踪进程";
    public const string SystemCreated = "系统代建";
    public const string Untracked = "未跟踪进程";
    private static readonly HashSet<string> Brokers = new(StringComparer.OrdinalIgnoreCase)
        { "svchost.exe", "wmiprvse.exe", "mpssvc.exe", "dllhost.exe", "system" };
    private readonly TimeSpan _correlation = TimeSpan.FromSeconds(Math.Clamp(config.FirewallCorrelationSeconds, 1, 5));
    private readonly (NetguardConfig.CommandPattern Pattern, Regex Regex)[] _patterns = config.CommandPatterns
        .Select(pattern => (pattern, new Regex(pattern.Regex, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant |
            RegexOptions.NonBacktracking, TimeSpan.FromMilliseconds(500)))).ToArray();
    private readonly List<(DateTime Utc, ProcInstance Process, NetguardConfig.CommandPattern Pattern)> _commands = [];
    private readonly ToolRules _toolRules = pipeline.O.BuildRules();
    private readonly Dictionary<string, NetguardDetail> _rules = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, object> _settings = new(StringComparer.OrdinalIgnoreCase);
    private readonly Lazy<Dictionary<string, string>> _driveDevices = new(Native.DriveDevices);

    private string Normalize(string path) => Native.NormalizeFilePath(
        Environment.ExpandEnvironmentVariables(path.Trim('"')), _driveDevices.Value);

    public void Command(DateTime utc, ProcInstance process)
    {
        if (string.IsNullOrEmpty(process.CommandLine)) return;
        var matchedFirewall = false;
        foreach (var (pattern, regex) in _patterns)
        {
            if (pattern.Name == "netsh_firewall_context" && matchedFirewall) continue;
            if (!regex.IsMatch(process.CommandLine)) continue;
            if (pattern.FirewallOperation is not null)
            {
                _commands.Add((utc, process, pattern));
                matchedFirewall = true;
            }
            Emit(utc, "netguard_command", new NetguardDetail("start", Unknown, Pattern: pattern.Name), process);
        }
    }

    public void Prune(DateTime now) => _commands.RemoveAll(command =>
        command.Process.ExitUtc is DateTime exit && now - exit > _correlation * 3);

    private bool MatchesCommand(DateTime changeUtc, NetguardDetail detail, DateTime start, ProcInstance process)
    {
        if (string.IsNullOrEmpty(detail.RuleName)) return (changeUtc - start).Duration() <= _correlation;
        // CIM can take several seconds to initialize before a live PowerShell process makes its change.
        return changeUtc >= start - _correlation &&
            (process.ExitUtc is not DateTime exit || changeUtc <= exit + ProcessTable.ExitGrace) &&
            process.CommandLine!.Contains(detail.RuleName, StringComparison.OrdinalIgnoreCase);
    }

    public void Firewall(FirewallChange change)
    {
        var detail = change.Detail;
        var modifier = detail.ModifyingApplication;
        var application = detail.ApplicationPath;
        if (detail.RuleId is { Length: > 0 } ruleId)
        {
            if (_rules.TryGetValue(ruleId, out var previous))
            {
                application ??= previous.ApplicationPath;
                detail = detail with { ApplicationPath = application, Before = RuleValues(previous) };
            }
            if (detail.Operation == "delete") _rules.Remove(ruleId);
            else
            {
                if (_rules.Count >= 8192) _rules.Clear();
                _rules[ruleId] = detail with { Before = null, After = null };
                detail = detail with { After = RuleValues(detail) };
            }
        }
        if (detail.Operation == "setting" && detail.Setting is { } setting && detail.After is { } value &&
            change.EventId is 2002 or 2003)
        {
            var key = $"{detail.Profiles}/{setting}";
            detail = detail with { Before = _settings.GetValueOrDefault(key) };
            _settings[key] = value;
        }
        ProcInstance? actor = null;
        string? tool = null;
        var attribution = Unknown;
        if (!string.IsNullOrWhiteSpace(modifier))
        {
            var modifierPath = Normalize(modifier);
            if (Brokers.Contains(Path.GetFileName(modifierPath)))
            {
                var candidates = _commands.Where(command =>
                    (command.Pattern.FirewallOperation == detail.Operation || command.Pattern.FirewallOperation == "*") &&
                    MatchesCommand(change.Utc, detail, command.Utc, command.Process))
                    .Select(command => command.Process).Distinct().Take(2).ToArray();
                if (candidates.Length == 1) actor = candidates[0];
                if (candidates.Length == 0 && detail.Operation != "setting" && application is { Length: > 0 })
                {
                    var path = Normalize(application);
                    actor = UniqueImage(path, change.Utc, trackedOnly: true);
                    tool = actor?.Tool ?? _toolRules.MatchExe(path);
                    if (tool is not null && !pipeline.IsProxy(Path.GetFileName(path)))
                        attribution = SystemCreated;
                }
            }
            else
            {
                actor = UniqueImage(modifierPath, change.Utc);
                if (actor is null && detail.RuleName is { Length: > 0 })
                {
                    // A short-lived command can exit before QueryFullProcessImageName.
                    // Require matching command syntax, rule name, image name and time.
                    var candidates = _commands.Where(command => command.Process.ImagePath is null &&
                        command.Pattern.FirewallOperation == detail.Operation &&
                        string.Equals(command.Process.Exe, Path.GetFileName(modifierPath), StringComparison.OrdinalIgnoreCase) &&
                        MatchesCommand(change.Utc, detail, command.Utc, command.Process))
                        .Select(command => command.Process).Distinct().Take(2).ToArray();
                    if (candidates.Length == 1) actor = candidates[0];
                }
            }
        }
        Emit(change.Utc, "netguard_firewall", detail with { Attribution = attribution }, actor,
            FirewallChange.Provider, change.EventId, tool);
    }

    private ProcInstance? UniqueImage(string path, DateTime utc, bool trackedOnly = false)
    {
        if (!Path.IsPathFullyQualified(path)) return null;
        var matches = pipeline.Table.Instances.Where(process => (!trackedOnly || process.Tracked) &&
            process.CreateUtc <= utc && (process.ExitUtc is null || process.ExitUtc >= utc - ProcessTable.ExitGrace) &&
            process.ImagePath is { } image && string.Equals(Normalize(image), path, StringComparison.OrdinalIgnoreCase))
            .Take(2).ToArray();
        return matches.Length == 1 ? matches[0] : null;
    }

    private static object RuleValues(NetguardDetail detail) => new
    {
        detail.RuleName, detail.Direction, detail.Action, detail.Enabled,
        detail.ApplicationPath, detail.Profiles, detail.RemoteAddresses, detail.RemotePorts,
    };

    public void Emit(DateTime utc, string type, NetguardDetail detail, ProcInstance? actor,
        string? provider = null, int? id = null, string? tool = null, string? path = null, long? bytes = null)
    {
        var system = detail.Attribution == SystemCreated;
        if (!system && actor is not null)
            detail = detail with { Attribution = actor.Tracked ? Attributed : Untracked };
        var cmd = actor?.CommandLine;
        pipeline.WriteNetguard(new EventRecord
        {
            Utc = utc, Type = type, Pid = actor?.Pid ?? 0, Proc = actor?.Key, ParentProc = actor?.Tracked == true ? actor.ParentKey : null,
            Exe = actor?.Exe, Tool = tool ?? actor?.Tool, Tracked = system || actor?.Tracked == true,
            Netguard = detail, Provider = provider, EventId = id, Path = path, Bytes = bytes,
            CommandLine = pipeline.O.MetadataOnly || system || cmd is null ? null : cmd[..Math.Min(512, cmd.Length)],
        });
    }
}
