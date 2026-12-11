using System.Text;
using System.Text.Json;

namespace AiUploadMonitor.Wfp;

internal static class Program
{
    private const string Recovery = "Persistent filters survive exit. To remove them run: " +
        "WfpBlocker.exe clear --persistent --sublayer ac20637d-c437-4a26-8614-d9c1343f4e9a";
    private static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };

    private sealed record Command(string? Op, RuleRequest[]? Rules, Guid[]? FilterKeys,
        InstalledFilter[]? Filters, string[]? Events, DateTimeOffset? Since);

    private static int Main(string[] args)
    {
        Console.InputEncoding = new UTF8Encoding(false);
        Console.OutputEncoding = new UTF8Encoding(false);
        try
        {
            if (args is ["audit"] or ["reconcile"])
            {
                Command request = ReadCommand(Console.In.ReadLine());
                WriteAudit(request, fromLog: args[0] == "audit");
                return 0;
            }
            if (args is ["list"])
            {
                using var observer = new WfpEngine(persistent: false, observer: true);
                Write(new { ok = true, filters = observer.List() });
                return 0;
            }
            if (args is ["serve"] or ["serve", "--persistent"])
            {
                bool persistent = args.Length == 2;
                if (persistent)
                    Console.Error.WriteLine(Recovery);
                bool quit;
                using (var engine = new WfpEngine(persistent))
                    quit = Serve(engine);
                if (quit)
                    Write(new { ok = true });
                return 0;
            }
            if (args is ["clear", "--persistent"] ||
                (args is ["clear", "--persistent", "--sublayer", var value] &&
                 Guid.TryParse(value, out Guid key) && key == WfpEngine.SublayerKey))
            {
                using var engine = new WfpEngine(persistent: true);
                Write(new { ok = true, filters = engine.Remove() });
                return 0;
            }
            throw new ArgumentException("Usage: WfpBlocker.exe serve [--persistent] | list | " +
                "clear --persistent [--sublayer <tool GUID>] | audit | reconcile");
        }
        catch (Exception error)
        {
            WriteError(error, fatal: true);
            return 1;
        }
    }

    private static bool Serve(WfpEngine engine)
    {
        string? line;
        while ((line = Console.In.ReadLine()) is not null)
        {
            try
            {
                Command request = ReadCommand(line);
                switch (request.Op)
                {
                    case "install":
                        Write(new { ok = true, filters = engine.Install(request.Rules ?? []) });
                        break;
                    case "list":
                        Write(new { ok = true, filters = engine.List() });
                        break;
                    case "remove":
                        Write(new { ok = true, filters = engine.Remove(request.FilterKeys ?? []) });
                        break;
                    case "clear":
                        Write(new { ok = true, filters = engine.Remove() });
                        break;
                    case "quit":
                        return true;
                    default:
                        throw new ArgumentException("Unknown WfpBlocker command.");
                }
            }
            catch (RollbackFailed) { throw; }
            catch (Exception error)
            {
                WriteError(error, fatal: false);
            }
        }
        return false;
    }

    private static Command ReadCommand(string? line) =>
        JsonSerializer.Deserialize<Command>(line ?? "null", Json) ??
        throw new ArgumentException("Expected one JSON object.");

    private static void WriteAudit(Command request, bool fromLog)
    {
        int scanned = 0;
        IEnumerable<string> events = fromLog
            ? Audit5157.ReadSecurityLog(request.Since ?? throw new ArgumentException("audit needs since (UTC)."))
            : request.Events ?? [];
        var matches = Audit5157.Reconcile(events.Select(xml => { scanned++; return xml; }), request.Filters ?? []);
        Write(new { ok = true, scanned, matches });
    }

    private static void WriteError(Exception error, bool fatal) => Write(new { ok = false, error = error.Message, fatal });

    private static void Write<T>(T result)
    {
        Console.Out.WriteLine(JsonSerializer.Serialize(result, Json));
        Console.Out.Flush();
    }
}
