using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

namespace AiUploadMonitor.Collector;

// Native Event Log pull subscription. Wait for a new notification after an empty result set.
internal sealed class FirewallSubscription : IDisposable
{
    // Prime the first request before waiting for notifications from the Event Log service.
    private readonly EventWaitHandle _signal = new(true, EventResetMode.AutoReset);
    private readonly IntPtr _subscription;
    private readonly IntPtr[] _events = new IntPtr[32];
    private readonly DrainState _drain = new();

    public FirewallSubscription()
    {
        var query = "*[System[" + string.Join(" or ", FirewallChange.Ids.Select(id => $"EventID={id}")) + "]]";
        _subscription = EvtSubscribe(IntPtr.Zero, _signal.SafeWaitHandle.DangerousGetHandle(),
            FirewallChange.Provider + "/Firewall", query, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 1);
        if (_subscription != IntPtr.Zero) return;
        var error = Marshal.GetLastWin32Error();
        _signal.Dispose();
        throw Error("EvtSubscribe", error);
    }

    public void Read(Action<string> accept) => _drain.Read(_signal, () => ReadBatch(accept));

    internal sealed class DrainState
    {
        private bool _hasMore;

        public void Read(EventWaitHandle signal, Func<bool> readBatch)
        {
            if (!_hasMore && !signal.WaitOne(0)) return;
            // Keep draining on the next tick if the batch budget runs out.
            for (var batch = 0; batch < 16; batch++)
                if (!(_hasMore = readBatch())) break;
        }
    }

    private bool ReadBatch(Action<string> accept)
    {
        if (!EvtNext(_subscription, _events.Length, _events, 0, 0, out var count))
        {
            var code = Marshal.GetLastWin32Error();
            if (code is 259 or 1460) return false;
            throw Error("EvtNext", code);
        }
        try
        {
            for (var i = 0; i < count; i++) accept(Render(_events[i]));
        }
        finally
        {
            for (var i = 0; i < count; i++) EvtClose(_events[i]);
        }
        return true;
    }

    private static string Render(IntPtr item)
    {
        _ = EvtRender(IntPtr.Zero, item, 1, 0, null, out var bytes, out _);
        var code = Marshal.GetLastWin32Error();
        if (code != 122) throw Error("EvtRender(size)", code);
        var output = new StringBuilder(bytes / 2);
        if (!EvtRender(IntPtr.Zero, item, 1, bytes, output, out _, out _))
            throw Error("EvtRender(XML)", Marshal.GetLastWin32Error());
        return output.ToString();
    }

    private static Win32Exception Error(string api, int code) =>
        new(code, $"{api} ({code}): {new Win32Exception(code).Message}");

    public void Dispose()
    {
        EvtClose(_subscription);
        _signal.Dispose();
    }

    [DllImport("wevtapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr EvtSubscribe(IntPtr session, IntPtr signal, string channel, string query,
        IntPtr bookmark, IntPtr context, IntPtr callback, int flags);

    [DllImport("wevtapi.dll", SetLastError = true)]
    private static extern bool EvtNext(IntPtr resultSet, int count, [Out] IntPtr[] events, int timeout, int flags, out int returned);

    [DllImport("wevtapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool EvtRender(IntPtr context, IntPtr fragment, int flags, int capacity,
        StringBuilder? buffer, out int used, out int propertyCount);

    [DllImport("wevtapi.dll")]
    private static extern bool EvtClose(IntPtr handle);
}
