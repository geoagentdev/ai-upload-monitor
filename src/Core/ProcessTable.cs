namespace AiUploadMonitor.Core;

public enum ProcessStartSource { Snapshot, Event }

/// <summary>
/// 进程实例表：记录每个 PID 先后出现过的进程实例，按"事件发生时间"找到当时那个实例。
/// 不是线程安全的——采集器只在一个处理线程里调用它。
/// </summary>
public sealed class ProcessTable
{
    /// <summary>订阅和枚举重复看到同一个进程时，允许创建时间有这么大的偏差。</summary>
    public static readonly TimeSpan DedupeTolerance = TimeSpan.FromSeconds(2);

    /// <summary>进程退出后，内核还可能稍晚送来它的网络事件，这段宽限期内仍归给它。</summary>
    public static readonly TimeSpan ExitGrace = TimeSpan.FromSeconds(2);

    private readonly string _boot;
    private readonly ToolRules _rules;
    private readonly Dictionary<int, List<ProcInstance>> _byPid = new();
    private readonly Dictionary<ProcInstance, (DateTime? Snapshot, DateTime? Event)> _startTimes = new();
    private readonly Dictionary<int, ProcInstance> _placeholders = new();

    public ProcessTable(string bootId, ToolRules rules)
    {
        _boot = bootId;
        _rules = rules;
    }

    public static string MakeKey(string boot, int pid, DateTime? createUtc) =>
        createUtc is null ? $"{boot}:{pid}:?" : $"{boot}:{pid}:{createUtc.Value.Ticks}";

    public int Count => _byPid.Values.Sum(l => l.Count);
    public IEnumerable<ProcInstance> Instances => _byPid.Values.SelectMany(list => list);

    /// <summary>
    /// 记一个进程启动。返回该实例；若与已有实例重复（订阅与枚举都看到了同一个进程），返回已有的那个。
    /// </summary>
    public ProcInstance OnStart(int pid, int parentPid, DateTime createUtc, string exe, string? commandLine, ProcessStartSource source)
    {
        if (!_byPid.TryGetValue(pid, out var list)) _byPid[pid] = list = new();
        exe ??= "";
        var exeName = Path.GetFileName(exe);

        DateTime? StartFromSource(ProcInstance p) => source == ProcessStartSource.Snapshot ? _startTimes[p].Snapshot : _startTimes[p].Event;
        var existing = list.Find(p => StartFromSource(p) == createUtc) ?? list.Where(p =>
                StartFromSource(p) is null && p.CreateUtc is DateTime c &&
                (c == createUtc || ((c - createUtc).Duration() <= DedupeTolerance &&
                    (p.ExitUtc is null || createUtc < p.ExitUtc) &&
                    string.Equals(p.Exe, exeName, StringComparison.OrdinalIgnoreCase))))
            .MinBy(p => (p.CreateUtc!.Value - createUtc).Duration());
        if (existing is not null)
        {
            var (snapshot, evt) = _startTimes[existing];
            _startTimes[existing] = source == ProcessStartSource.Snapshot ? (createUtc, evt) : (snapshot, createUtc);
            existing.CommandLine ??= commandLine; // 枚举时可能没读到命令行，用事件里的补上
            return existing;
        }

        // 同一 PID 的上一个实例还没收到退出事件，就被新实例顶替了：说明退出事件丢了，用新实例的创建时间当它的退出时间
        foreach (var old in list)
            if (old.ExitUtc is null && old.CreateUtc is DateTime oc && oc < createUtc)
                old.ExitUtc = createUtc;

        var parent = FindParent(parentPid, createUtc);
        var matched = _rules.Match(pid, exe, commandLine);
        var tracked = !_rules.IsExcluded(pid) && (parent?.Tracked == true || matched is not null);
        // 子进程继承父进程的工具名：AI 工具常借子进程（node、git、curl）去发数据
        var tool = parent?.Tracked == true ? parent.Tool : matched;

        var inst = new ProcInstance
        {
            Key = MakeKey(_boot, pid, createUtc),
            Pid = pid,
            CreateUtc = createUtc,
            ParentPid = parentPid,
            ParentKey = parent?.Key,
            Exe = exeName,
            CommandLine = commandLine,
            Tool = tool,
            Tracked = tracked,
        };
        _startTimes.Add(inst, source == ProcessStartSource.Snapshot ? (createUtc, null) : (null, createUtc));
        list.Add(inst);
        list.Sort((a, b) => Nullable.Compare(a.CreateUtc, b.CreateUtc));
        return inst;
    }

    public void OnStop(int pid, DateTime utc)
    {
        var inst = FindAlive(pid, utc, grace: TimeSpan.Zero);
        if (inst is not null) inst.ExitUtc = utc;
    }

    /// <summary>Associate a separate Kernel-Process start event without guessing across PID reuse.</summary>
    public ProcInstance? FindStart(int pid, int parentPid, DateTime created, DateTime eventUtc)
    {
        if (!_byPid.TryGetValue(pid, out var list)) return null;
        ProcInstance? match = null;
        foreach (var process in list)
        {
            if (process.ParentPid != parentPid) continue;
            var times = _startTimes[process];
            if (times.Snapshot == created) return process;
            if (times.Event is not DateTime start ||
                (start - eventUtc).Duration() > TimeSpan.FromMilliseconds(100) ||
                (start - created).Duration() > TimeSpan.FromSeconds(1)) continue;
            if (match is not null) return null;
            match = process;
        }
        return match;
    }

    /// <summary>
    /// 父进程按"子进程创建那一刻还活着、且比子进程早创建"的实例来找，
    /// 防止父进程 PID 已被别的进程重用时把子进程挂错。
    /// </summary>
    public ProcInstance? FindParent(int parentPid, DateTime childCreateUtc)
    {
        if (!_byPid.TryGetValue(parentPid, out var list)) return null;
        ProcInstance? best = null;
        foreach (var p in list)
        {
            if (p.CreateUtc is not DateTime c || c > childCreateUtc) continue;
            if (p.ExitUtc is DateTime e && e < childCreateUtc) continue;
            if (best is null || c > best.CreateUtc) best = p;
        }
        return best;
    }

    /// <summary>找到在 utc 时刻持有该 PID 的实例。找不到返回 null。</summary>
    public ProcInstance? FindAlive(int pid, DateTime utc, TimeSpan? grace = null)
    {
        if (!_byPid.TryGetValue(pid, out var list)) return null;
        var g = grace ?? ExitGrace;
        ProcInstance? best = null;
        ProcInstance? early = null;
        foreach (var p in list)
        {
            if (p.CreateUtc is not DateTime c || c > utc + TimeSpan.FromMilliseconds(500)) continue;
            if (p.ExitUtc is DateTime e && e + g < utc) continue;
            // 有符合时间的旧实例时，不能用创建时间的宽限把事件提前归给新实例。
            if (c > utc) early ??= p;
            else if (best is null || c > best.CreateUtc) best = p;
        }
        return best ?? early;
    }

    /// <summary>
    /// 给事件找归属实例；找不到时返回该 PID 的占位实例（不跟踪、创建时间未知），
    /// 让比对报告能看出"归属未知"，而不是悄悄丢掉。
    /// </summary>
    public ProcInstance Resolve(int pid, DateTime utc)
    {
        var found = FindAlive(pid, utc);
        if (found is not null) return found;
        if (!_placeholders.TryGetValue(pid, out var ph))
        {
            ph = new ProcInstance
            {
                Key = MakeKey(_boot, pid, null),
                Pid = pid,
                CreateUtc = null,
                Exe = "?",
                Tracked = false,
            };
            _placeholders[pid] = ph;
        }
        return ph;
    }

    /// <summary>当前存活进程的 PID 和跟踪状态。</summary>
    public IEnumerable<(int Pid, bool Tracked)> AlivePids() =>
        _byPid.Where(kv => kv.Value.Any(p => p.ExitUtc is null))
              .Select(kv => (kv.Key, kv.Value.Last(p => p.ExitUtc is null).Tracked));

    /// <summary>清掉早已退出的实例，防止长时间运行时表越来越大。</summary>
    public void Prune(DateTime exitedBeforeUtc)
    {
        foreach (var list in _byPid.Values)
            list.RemoveAll(p =>
            {
                if (p.ExitUtc is not DateTime e || e >= exitedBeforeUtc) return false;
                _startTimes.Remove(p);
                return true;
            });
        foreach (var pid in _byPid.Where(kv => kv.Value.Count == 0).Select(kv => kv.Key).ToList())
            _byPid.Remove(pid);
    }
}
