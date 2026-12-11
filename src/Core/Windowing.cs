namespace AiUploadMonitor.Core;

/// <summary>
/// 按固定时间窗累计"进程实例 × 协议 × 远端"的收发字节。回环及 TUN 假 IP 额外按本机端口区分。
/// 长连接不等断开才结算，每个窗口各出一行，这样连接一直开着也能实时看到发送量。
/// </summary>
public sealed class WindowAggregator
{
    private sealed class Acc
    {
        public required ProcInstance P;
        public long Sent, Recv, Events;
        public HashSet<string>? LocalRecvAddresses;
    }

    private readonly TimeSpan _w;
    private readonly TimeSpan _flushGrace;
    private DateTime _flushedThrough = DateTime.MinValue;
    private readonly record struct Key(DateTime Start, string Proc, string Proto, string Remote, int? LocalPort);
    private readonly Dictionary<Key, Acc> _acc = new();

    public WindowAggregator(TimeSpan window, TimeSpan? flushGrace = null)
    {
        if (window <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(window));
        _w = window;
        _flushGrace = flushGrace ?? window;
        if (_flushGrace < TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(flushGrace));
    }

    public TimeSpan Window => _w;
    public DateTime DueThrough(DateTime nowUtc) => nowUtc - _flushGrace;

    /// <summary>把时间向下取整到所在窗口的起点（UTC）。</summary>
    public static DateTime Floor(DateTime utc, TimeSpan w) =>
        new(utc.Ticks - utc.Ticks % w.Ticks, DateTimeKind.Utc);

    public void Add(DateTime utc, ProcInstance p, string proto, string remote, long sent, long recv,
        int? localPort = null, string? localRecvAddress = null)
    {
        var key = new Key(Floor(utc, _w), p.Key, proto, remote, Endpoint.NeedsLocalPort(remote) ? localPort : null);
        if (!_acc.TryGetValue(key, out var a)) _acc[key] = a = new Acc { P = p };
        a.Sent += sent;
        a.Recv += recv;
        a.Events++;
        if (recv > 0 && localRecvAddress is not null)
            (a.LocalRecvAddresses ??= new HashSet<string>(StringComparer.Ordinal)).Add(localRecvAddress);
    }

    /// <summary>输出所有"窗口结束时间 ≤ upToUtc"的窗口并从内存里移除。</summary>
    public List<WindowRow> Flush(DateTime upToUtc)
    {
        var done = _acc.Where(kv => kv.Key.Start + _w <= upToUtc).ToList();
        foreach (var kv in done) _acc.Remove(kv.Key);
        var rows = done.OrderBy(kv => kv.Key.Start).ThenBy(kv => kv.Key.Proc).Select(ToRow).ToList();
        if (upToUtc > _flushedThrough) _flushedThrough = upToUtc;
        return rows;
    }

    public List<WindowRow> FlushAll() => Flush(DateTime.MaxValue - _w);

    private WindowRow ToRow(KeyValuePair<Key, Acc> kv)
    {
        var (start, _, proto, remote, localPort) = kv.Key;
        var a = kv.Value;
        return new WindowRow(start, start + _w, a.P.Key, a.P.Pid, a.P.CreateUtc, a.P.Exe, a.P.Tool, a.P.Tracked,
            proto, remote, a.Sent, a.Recv, a.Events, start + _w <= _flushedThrough, localPort,
            a.LocalRecvAddresses?.Order(StringComparer.Ordinal).ToArray());
    }
}

/// <summary>
/// 每个时间窗一行健康记录：丢了多少事件、采集有没有中断。
/// 没有任何网络事件的窗口也照样出一行，这样"采集中断"在时间线上一定看得到。
/// </summary>
public sealed class HealthTracker
{
    private sealed class Acc
    {
        public long Lost, Buffers, Dropped;
        public bool BuffersKnown, Gap;
        public List<string> GapReasons = new();
    }

    private readonly TimeSpan _w;
    private readonly string _mode;
    private readonly bool _etwFields;
    private DateTime _first;
    private readonly SortedDictionary<DateTime, Acc> _acc = new();
    private readonly List<(DateTime From, DateTime? To, string? Reason)> _gaps = new();
    private DateTime _next;

    public HealthTracker(TimeSpan window, DateTime startUtc, string mode)
    {
        _w = window;
        _mode = mode;
        _etwFields = mode == "etw";
        _first = _next = WindowAggregator.Floor(startUtc, window);
    }

    private Acc At(DateTime utc)
    {
        var s = WindowAggregator.Floor(utc, _w);
        if (!_acc.TryGetValue(s, out var a)) _acc[s] = a = new Acc();
        return a;
    }

    public void AddEtwLost(DateTime utc, long eventsLost, long? buffersLost)
    {
        var a = At(utc);
        a.Lost += eventsLost;
        if (buffersLost is long b) { a.Buffers += b; a.BuffersKnown = true; }
    }

    // Call once when the initial ETW session becomes available, before the first flush.
    public void StartEtwCoverage(DateTime utc) => _first = _next = WindowAggregator.Floor(utc, _w);

    public void AddEtwSample(DateTime utc, long eventsLost, long? buffersLost, DateTime? previousSuccess)
    {
        AddEtwLost(utc, eventsLost, buffersLost);
        if (buffersLost is null || previousSuccess is null) return;
        // A successful cumulative sample covers the elapsed running windows even if a periodic tick was delayed.
        // Keep the observed delta in the sample's own window.
        var start = WindowAggregator.Floor(previousSuccess.Value, _w);
        for (start = start < _next ? _next : start; start + _w <= utc; start += _w)
            At(start).BuffersKnown = true;
    }

    public void AddQueueDropped(DateTime utc, long n) => At(utc).Dropped += n;

    /// <summary>采集中断开始。结束时调用 EndGap；未结束的缺口一直算到现在。</summary>
    public void BeginGap(DateTime utc)
    {
        RecordLateGap(utc, DateTime.MaxValue, null);
        _gaps.Add((utc, null, null));
    }

    public void EndGap(DateTime utc)
    {
        for (var i = _gaps.Count - 1; i >= 0; i--)
            if (_gaps[i].To is null) { _gaps[i] = (_gaps[i].From, utc, null); return; }
    }

    public void MarkGap(DateTime fromUtc, DateTime toUtc, string? reason = null)
    {
        if (toUtc <= fromUtc) return;
        RecordLateGap(fromUtc, toUtc, reason);
        _gaps.Add((fromUtc, toUtc, reason));
    }

    private void RecordLateGap(DateTime fromUtc, DateTime toUtc, string? reason)
    {
        var start = WindowAggregator.Floor(fromUtc < _first ? _first : fromUtc, _w);
        for (; start < _next && start < toUtc; start += _w)
        {
            var a = At(start);
            a.Gap = true;
            if (reason is not null) a.GapReasons.Add(reason);
        }
    }

    /// <summary>输出迟到补记及从上次输出位置到 upToUtc 之间的每一个完整窗口。</summary>
    public List<HealthRow> Flush(DateTime upToUtc)
    {
        var rows = new List<HealthRow>();
        foreach (var start in _acc.Keys.TakeWhile(s => s < _next).ToList())
        {
            var a = _acc[start];
            _acc.Remove(start);
            rows.Add(ToRow(start, a, late: true));
        }
        while (_next + _w <= upToUtc)
        {
            var end = _next + _w;
            _acc.Remove(_next, out var a);
            a ??= new Acc();
            var gaps = _gaps.Where(g => g.From < end && (g.To ?? DateTime.MaxValue) > _next).ToList();
            a.Gap = gaps.Count > 0;
            a.GapReasons.AddRange(gaps.Select(g => g.Reason).OfType<string>());
            rows.Add(ToRow(_next, a));
            _next = end;
        }
        if (rows.Count > 0) _gaps.RemoveAll(g => g.To <= _next);
        return rows;
    }

    private HealthRow ToRow(DateTime start, Acc a, bool late = false)
    {
        var reason = string.Join("；", a.GapReasons.Distinct());
        return new HealthRow(start, start + _w, _mode,
            _etwFields ? a.Lost : null,
            _etwFields && a.BuffersKnown ? a.Buffers : null,
            a.Dropped, a.Gap, reason.Length > 0 ? reason : null, late);
    }
}

/// <summary>
/// 有界队列：ETW 回调线程只往里放，处理线程往外取。满了就丢弃并计数，
/// 绝不阻塞回调（阻塞会让内核缓冲区溢出，丢得更多、还不知道丢了多少）。
/// </summary>
public sealed class BoundedQueue<T>
{
    private readonly Queue<T> _q = new();
    private readonly int _cap;
    private readonly object _lock = new();
    private readonly SemaphoreSlim _signal = new(0);
    private long _dropped;
    private long _droppedReported;

    public BoundedQueue(int capacity)
    {
        if (capacity <= 0) throw new ArgumentOutOfRangeException(nameof(capacity));
        _cap = capacity;
    }

    public long Dropped => Interlocked.Read(ref _dropped);

    public int Count { get { lock (_lock) return _q.Count; } }

    public bool TryEnqueue(T item)
    {
        lock (_lock)
        {
            if (_q.Count >= _cap)
            {
                _dropped++;
                return false;
            }
            _q.Enqueue(item);
        }
        _signal.Release();
        return true;
    }

    public bool TryDequeue(out T item, int timeoutMs)
    {
        if (!_signal.Wait(timeoutMs)) { item = default!; return false; }
        lock (_lock) item = _q.Dequeue();
        return true;
    }

    /// <summary>自上次调用以来新丢弃的数量，用于按窗口记账。</summary>
    public long TakeDroppedDelta()
    {
        var now = Dropped;
        var d = now - _droppedReported;
        _droppedReported = now;
        return d;
    }
}
