using System.IO.Pipes;
using System.Net;
using System.Text.Json;
using AiUploadMonitor.Core;

namespace AiUploadMonitor.Collector;

internal sealed class MihomoCollector : IDisposable
{
    private const string PipeDirectory = @"\\.\pipe\";
    internal const string PipePrefix = "verge-mihomo-";
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _worker;

    public MihomoCollector(string output, int pollMilliseconds, ToolRules rules, ProxyEtwConnections? etw,
        Action<DateTime, string, string?> health, string pipePrefix)
    {
        _worker = Task.Run(() => Run(output, TimeSpan.FromMilliseconds(pollMilliseconds), rules, etw, health, pipePrefix, _stop.Token));
    }

    private static async Task Run(string output, TimeSpan interval, ToolRules rules, ProxyEtwConnections? etw,
        Action<DateTime, string, string?> health, string pipePrefix, CancellationToken stop)
    {
        var tracker = new ProxyConnectionTracker(rules, etw);
        using var timer = new PeriodicTimer(interval);
        using var client = new HttpClient(new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            ConnectCallback = (_, token) => Connect(pipePrefix, token),
        })
        {
            Timeout = TimeSpan.FromSeconds(2),
            MaxResponseContentBufferSize = 16 * 1024 * 1024,
        };
        JsonlWriter? writer = null;
        string? previousReason = null;
        bool reported = false;
        try
        {
            do
            {
                string? reason;
                try
                {
                    var json = await ReadSnapshot(client, stop);
                    var observedUtc = DateTime.UtcNow;
                    writer ??= new JsonlWriter(Path.Combine(output, "proxy.jsonl"));
                    var (rows, presence) = tracker.Observe(json, observedUtc);
                    foreach (var row in rows) writer.Write(row);
                    writer.Write(presence);
                    writer.Flush();
                    reason = null;
                }
                catch (OperationCanceledException) when (stop.IsCancellationRequested) { break; }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or HttpRequestException
                                           or OperationCanceledException or JsonException)
                {
                    tracker.PrunePending(DateTime.UtcNow);
                    // 错误文本不引用代理响应，避免把未跟踪程序的数据带进健康文件。
                    reason = ex switch
                    {
                        HttpRequestException { InnerException: FileNotFoundException } => "未找到 verge-mihomo 命名管道",
                        OperationCanceledException => "读取 /connections 超时",
                        HttpRequestException { StatusCode: { } code } => $"读取 /connections 返回 HTTP {(int)code}",
                        HttpRequestException => "无法连接命名管道或读取 HTTP 响应",
                        JsonException => "/connections JSON 无效",
                        UnauthorizedAccessException => "命名管道或代理输出无访问权限",
                        _ => $"管道或代理输出读写失败（{ex.GetType().Name}）",
                    };
                }
                if (!reported || reason != previousReason)
                {
                    health(DateTime.UtcNow, reason is null ? "代理记录可用" : "代理记录不可用", reason);
                    reported = true;
                    previousReason = reason;
                }
            } while (await timer.WaitForNextTickAsync(stop));
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally
        {
            if (writer is not null)
            {
                try
                {
                    using (writer)
                        foreach (var row in tracker.Finish(DateTime.UtcNow)) writer.Write(row);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    health(DateTime.UtcNow, "代理记录不可用", $"代理收尾写入失败（{ex.GetType().Name}）");
                }
            }
        }
    }

    private static async Task<string> ReadSnapshot(HttpClient client, CancellationToken stop)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "http://localhost/connections")
        {
            Version = HttpVersion.Version10,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        request.Headers.ConnectionClose = true;
        using var response = await client.SendAsync(request, stop);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsStringAsync(stop);
    }

    private static async ValueTask<Stream> Connect(string pipePrefix, CancellationToken stop)
    {
        var found = false;
        foreach (var path in Directory.EnumerateFiles(PipeDirectory, pipePrefix + "*"))
        {
            found = true;
            var name = Path.GetFileName(path);
            var pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
            try
            {
                await pipe.ConnectAsync(500, stop);
                return pipe;
            }
            catch (Exception ex) when (ex is IOException or TimeoutException or UnauthorizedAccessException)
            {
                pipe.Dispose();
                continue;
            }
            catch
            {
                pipe.Dispose();
                throw;
            }
        }
        if (found) throw new IOException();
        throw new FileNotFoundException();
    }

    public void Stop()
    {
        _stop.Cancel();
        _worker.GetAwaiter().GetResult();
    }

    public void Dispose()
    {
        try { Stop(); }
        finally { _stop.Dispose(); }
    }
}
