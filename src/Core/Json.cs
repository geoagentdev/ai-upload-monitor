using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace AiUploadMonitor.Core;

/// <summary>全工程统一的 JSON 设置：字段名一律 snake_case，中文不转义。</summary>
public static class Json
{
    /// <summary>windows.jsonl / health.jsonl 用：值为 null 也照写，保证契约字段始终存在。</summary>
    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
        PropertyNameCaseInsensitive = true,
    };

    /// <summary>events.jsonl 用：事件种类多、空字段多，省略 null 让文件小一些。</summary>
    public static readonly JsonSerializerOptions Sparse = new(Options)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public static readonly JsonSerializerOptions Indented = new(Options) { WriteIndented = true };

    public static IEnumerable<T> ReadJsonl<T>(string path)
    {
        if (!File.Exists(path)) yield break;
        foreach (var line in File.ReadLines(path))
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            var item = JsonSerializer.Deserialize<T>(line, Options);
            if (item is not null) yield return item;
        }
    }

    public static T? ReadFile<T>(string path) =>
        File.Exists(path) ? JsonSerializer.Deserialize<T>(File.ReadAllText(path), Options) : default;

    public static void WriteFile<T>(string path, T value) =>
        File.WriteAllText(path, JsonSerializer.Serialize(value, Indented));
}

/// <summary>线程安全的 JSON Lines 追加写入器。每行一个对象。</summary>
public sealed class JsonlWriter : IDisposable
{
    private readonly StreamWriter _w;
    private readonly JsonSerializerOptions _opt;
    private readonly object _lock = new();

    public JsonlWriter(string path, JsonSerializerOptions? options = null)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        _w = new StreamWriter(path, append: true, new System.Text.UTF8Encoding(false));
        _opt = options ?? Json.Options;
    }

    public void Write<T>(T item)
    {
        var line = JsonSerializer.Serialize(item, _opt);
        lock (_lock) _w.WriteLine(line);
    }

    public void Flush() { lock (_lock) _w.Flush(); }

    public void Dispose() { lock (_lock) _w.Dispose(); }
}
