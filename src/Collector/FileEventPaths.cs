namespace AiUploadMonitor.Collector;

/// <summary>FileObject 标识打开实例，FileKey 标识名称。两者可能取到相同数值，不能混用。</summary>
internal sealed class FileEventPaths
{
    private const int Capacity = 32_768;
    private const int PathCapacity = 4096;
    private readonly Dictionary<ulong, (DateTime Utc, string Path)> _objects = new();
    private readonly Dictionary<ulong, (DateTime Utc, string Path)> _names = new();
    private readonly HashSet<string> _paths = new(StringComparer.Ordinal);

    public void Open(ulong fileObject, DateTime utc, string? path)
    {
        ForgetObject(fileObject, utc);
        if (fileObject != 0 && !string.IsNullOrEmpty(path))
            Remember(_objects, fileObject, utc, SharedPath(path));
    }

    public void Name(ulong key, DateTime utc, string? path)
    {
        if (key == 0) return;
        if (string.IsNullOrEmpty(path)) Forget(_names, key, utc);
        else Remember(_names, key, utc, SharedPath(path));
    }

    public void ForgetObject(ulong fileObject, DateTime utc) => Forget(_objects, fileObject, utc);

    public string? Resolve(ulong fileObject, ulong key, DateTime utc) =>
        Get(_objects, fileObject, utc) ?? Get(_names, key, utc);

    public void Clear()
    {
        _objects.Clear();
        _names.Clear();
        _paths.Clear();
    }

    private string SharedPath(string path)
    {
        if (_paths.TryGetValue(path, out var existing)) return existing;
        // Do not keep a second long-lived copy of every path on a busy machine.
        if (_paths.Count == PathCapacity) _paths.Clear();
        _paths.Add(path);
        return path;
    }

    private static string? Get(Dictionary<ulong, (DateTime Utc, string Path)> entries, ulong key, DateTime utc) =>
        entries.TryGetValue(key, out var entry) && entry.Utc <= utc ? entry.Path : null;

    private static void Forget(Dictionary<ulong, (DateTime Utc, string Path)> entries, ulong key, DateTime utc)
    {
        if (entries.TryGetValue(key, out var entry) && entry.Utc <= utc) entries.Remove(key);
    }

    private static void Remember(Dictionary<ulong, (DateTime Utc, string Path)> entries, ulong key, DateTime utc, string path)
    {
        if (entries.TryGetValue(key, out var previous) && previous.Utc > utc) return;
        if (entries.Count == Capacity && !entries.ContainsKey(key)) entries.Clear();
        entries[key] = (utc, path);
    }
}
