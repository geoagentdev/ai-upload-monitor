using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;

namespace AiUploadMonitor.Collector;

internal sealed record ProxyWrite(string Key, string Setting, string Operation, object? Before, object? After);

internal static class RegistryNetguard
{
    public const string Provider = "Microsoft-Windows-Kernel-Registry";
    public static readonly Guid ProviderId = new("70eb4f03-c1de-4f73-a051-33d13d5413bd");
    public const ulong Keywords = 0x300; // SetValueKey / DeleteValueKey on the local manifest
    public const string InternetSettings = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    public const string Connections = InternetSettings + @"\Connections";
    private static readonly string[] UserValues = ["ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL"];
    private static readonly string[] MachineValues = ["WinHttpSettings"];

    public static ProxyWrite? ReadEvent(int id, int version, ReadOnlySpan<byte> data)
    {
        // Windows x64 version 0, KeyObject pointer and NTSTATUS precede the payload.
        var set = id == 5;
        if (version != 0 || id is not (5 or 6) || data.Length < (set ? 20 : 12) ||
            BinaryPrimitives.ReadUInt32LittleEndian(data[8..]) != 0)
            return null;
        var tail = data[(set ? 20 : 12)..];
        if (!TakeString(ref tail, out var key) || !TakeString(ref tail, out var valueName)) return null;
        var scope = key.StartsWith(@"\REGISTRY\USER\S-1-", StringComparison.OrdinalIgnoreCase) &&
            string.Equals(key[(key.IndexOf('\\', 15) + 1)..], InternetSettings, StringComparison.OrdinalIgnoreCase)
            ? "HKCU" : string.Equals(key, @"\REGISTRY\MACHINE\" + Connections, StringComparison.OrdinalIgnoreCase)
                ? "HKLM" : null;
        if (scope is null) return null;
        var value = (scope == "HKCU" ? UserValues : MachineValues)
            .FirstOrDefault(name => name.Equals(valueName, StringComparison.OrdinalIgnoreCase));
        if (value is null) return null;
        var setting = $"{scope}\\{value}";
        if (!set) return new ProxyWrite(key, setting, "delete", null, null);

        var after = TakeData(ref tail, BinaryPrimitives.ReadUInt32LittleEndian(data[12..]),
            BinaryPrimitives.ReadUInt32LittleEndian(data[16..]));
        object? before = null;
        if (tail.Length >= 8)
        {
            var previous = tail[8..];
            before = TakeData(ref previous, BinaryPrimitives.ReadUInt32LittleEndian(tail),
                BinaryPrimitives.ReadUInt32LittleEndian(tail[4..]));
        }
        return new ProxyWrite(key, setting, "set", before, after);
    }

    private static bool TakeString(ref ReadOnlySpan<byte> data, out string value)
    {
        for (var i = 0; i + 1 < data.Length; i += 2)
        {
            if (data[i] != 0 || data[i + 1] != 0) continue;
            value = Encoding.Unicode.GetString(data[..i]);
            data = data[(i + 2)..];
            return true;
        }
        value = "";
        return false;
    }

    private static object? TakeData(ref ReadOnlySpan<byte> tail, uint type, uint size)
    {
        if (tail.Length < 2) return null;
        var captured = BinaryPrimitives.ReadUInt16LittleEndian(tail);
        if (tail.Length < captured + 2)
        {
            tail = [];
            return null;
        }
        var bytes = tail.Slice(2, captured);
        tail = tail[(captured + 2)..];
        if (captured != size) return null;
        return type switch
        {
            1 or 2 when bytes.Length % 2 == 0 => Encoding.Unicode.GetString(bytes).TrimEnd('\0'),
            4 when bytes.Length == 4 => BinaryPrimitives.ReadUInt32LittleEndian(bytes),
            3 => Convert.ToHexString(bytes),
            _ => null,
        };
    }

    public static object? Value(RegistryKey key, string name) =>
        key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) switch
        {
            byte[] bytes => Convert.ToHexString(bytes),
            var other => other,
        };

    internal sealed class Watch : IDisposable
    {
        private readonly RegistryKey _key;
        private readonly EventWaitHandle _changed = new(false, EventResetMode.AutoReset);
        private readonly Dictionary<string, object?> _values;
        private readonly string _scope;

        public Watch(RegistryKey root, string path, bool machine)
        {
            _scope = machine ? "HKLM" : "HKCU";
            try
            {
                _key = root.OpenSubKey(path, RegistryKeyPermissionCheck.ReadSubTree,
                    System.Security.AccessControl.RegistryRights.ReadKey)
                    ?? throw new InvalidOperationException($"找不到 {_scope}\\{path}");
                Arm();
                _values = (machine ? MachineValues : UserValues).ToDictionary(name => name, name => Value(_key, name));
            }
            catch
            {
                _key?.Dispose();
                _changed.Dispose();
                throw;
            }
        }

        public void Read(Action<ProxyWrite> accept)
        {
            if (!_changed.WaitOne(0)) return;
            Arm();
            foreach (var name in _values.Keys.ToArray())
            {
                var before = _values[name];
                var after = Value(_key, name);
                if (Equals(before, after)) continue;
                _values[name] = after;
                accept(new ProxyWrite("", $"{_scope}\\{name}", after is null ? "delete" : "set", before, after));
            }
        }

        private void Arm()
        {
            const int notifyLastSet = 4;
            const int threadAgnostic = 0x10000000;
            var code = RegNotifyChangeKeyValue(_key.Handle, false, notifyLastSet | threadAgnostic, _changed.SafeWaitHandle, true);
            if (code != 0) throw new Win32Exception(code);
        }

        public void Dispose()
        {
            _key.Dispose();
            _changed.Dispose();
        }
    }

    [DllImport("advapi32.dll")]
    private static extern int RegNotifyChangeKeyValue(Microsoft.Win32.SafeHandles.SafeRegistryHandle key,
        bool subtree, int filter, Microsoft.Win32.SafeHandles.SafeWaitHandle signal, bool asynchronous);
}
