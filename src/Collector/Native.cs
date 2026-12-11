using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;

namespace AiUploadMonitor.Collector;

/// <summary>
/// Windows 原生接口封装。每个函数失败时返回 null / 空，不抛异常——
/// 读不到某个进程的信息（权限不够、进程刚退出）是常态，不能让采集器因此崩掉。
/// </summary>
internal static class Native
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint QueryDosDeviceW(string name, StringBuilder target, int capacity);

    internal static Dictionary<string, string> DriveDevices()
    {
        var devices = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var target = new StringBuilder(4096);
        foreach (var root in Environment.GetLogicalDrives().Order(StringComparer.OrdinalIgnoreCase))
        {
            var drive = root.TrimEnd('\\');
            if (QueryDosDeviceW(drive, target, target.Capacity) != 0)
                devices.TryAdd(target.ToString().Split('\0')[0], drive);
        }
        return devices;
    }

    internal static string NormalizeFilePath(string path, IReadOnlyDictionary<string, string> devices)
    {
        if (path.StartsWith(@"\??\", StringComparison.Ordinal) || path.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            path = path[4..];
            if (path.StartsWith(@"UNC\", StringComparison.OrdinalIgnoreCase)) return @"\\" + path[4..];
        }
        const string device = @"\Device\";
        if (!path.StartsWith(device, StringComparison.OrdinalIgnoreCase)) return path;
        var end = path.IndexOf('\\', device.Length);
        var prefix = end < 0 ? path : path[..end];
        if (prefix.Equals(@"\Device\Mup", StringComparison.OrdinalIgnoreCase) && end >= 0)
            return @"\" + path[end..];
        return devices.TryGetValue(prefix, out var drive) ? drive + (end < 0 ? @"\" : path[end..]) : path;
    }

    // ---------------- 进程信息 ----------------

    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const int ProcessBasicInformation = 0;
    private const int ProcessCommandLineInformation = 60; // Windows 8.1 起可用
    private const int STATUS_INFO_LENGTH_MISMATCH = unchecked((int)0xC0000004);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr h);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageNameW(IntPtr h, int flags, char[] buffer, ref int size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessTimes(IntPtr h, out long creation, out long exit, out long kernel, out long user);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(IntPtr h, int cls, IntPtr info, int len, out int retLen);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr token, int informationClass, out int value, int size, out int needed);

    private static bool? Elevated(IntPtr process)
    {
        if (!OpenProcessToken(process, 0x0008 /* TOKEN_QUERY */, out var token)) return null;
        try
        {
            return GetTokenInformation(token, 20 /* TokenElevation */, out var value, sizeof(int), out _)
                ? value != 0 : null;
        }
        finally { CloseHandle(token); }
    }

    public static (string? Path, bool? Elevated) Identity(int pid, DateTime eventUtc, string exe)
    {
        var process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (process == IntPtr.Zero) return default;
        try
        {
            if (!GetProcessTimes(process, out var creation, out _, out _, out _) ||
                (DateTime.FromFileTimeUtc(creation) - eventUtc).Duration() > TimeSpan.FromSeconds(1))
                return default;
            var path = ImagePath(process);
            return path is null || !Path.GetFileName(path).Equals(Path.GetFileName(exe), StringComparison.OrdinalIgnoreCase)
                ? default : (path, Elevated(process));
        }
        finally { CloseHandle(process); }
    }

    public sealed record ProcInfo(int Pid, int ParentPid, DateTime? CreateUtc, string Exe, string? CommandLine,
        string? ImagePath = null, bool? Elevated = null);

    /// <summary>枚举当前所有进程，按创建时间排序（父进程先于子进程处理）。</summary>
    public static List<ProcInfo> SnapshotProcesses(bool includeElevation = true)
    {
        var list = new List<ProcInfo>();
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                var info = Query(p.Id, p.ProcessName, includeElevation);
                if (info is not null) list.Add(info);
            }
        }
        return list.OrderBy(i => i.CreateUtc ?? DateTime.MinValue).ToList();
    }

    public static ProcInfo? Query(int pid, string? fallbackName = null, bool includeElevation = true)
    {
        if (pid == 0) return null;
        var h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero)
        {
            // 受保护进程打不开：只留名字，创建时间未知
            return fallbackName is null ? null : new ProcInfo(pid, 0, null, fallbackName + ".exe", null);
        }
        try
        {
            DateTime? create = GetProcessTimes(h, out var c, out _, out _, out _) && c > 0
                ? DateTime.FromFileTimeUtc(c) : null;
            var path = ImagePath(h);
            var exe = path is null ? (fallbackName ?? "?") + ".exe" : Path.GetFileName(path);
            return new ProcInfo(pid, ParentPid(h), create, exe, CommandLine(h), path, includeElevation ? Elevated(h) : null);
        }
        finally { CloseHandle(h); }
    }

    private static string? ImagePath(IntPtr h)
    {
        var buf = new char[1024];
        var size = buf.Length;
        return QueryFullProcessImageNameW(h, 0, buf, ref size) ? new string(buf, 0, size) : null;
    }

    private static int ParentPid(IntPtr h)
    {
        // PROCESS_BASIC_INFORMATION 在 64 位下共 48 字节，InheritedFromUniqueProcessId 在偏移 40
        var buf = Marshal.AllocHGlobal(48);
        try
        {
            return NtQueryInformationProcess(h, ProcessBasicInformation, buf, 48, out _) == 0
                ? (int)Marshal.ReadInt64(buf, 40) : 0;
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    private static string? CommandLine(IntPtr h)
    {
        NtQueryInformationProcess(h, ProcessCommandLineInformation, IntPtr.Zero, 0, out var len);
        if (len <= 0 || len > 1 << 20) return null;
        var buf = Marshal.AllocHGlobal(len);
        try
        {
            if (NtQueryInformationProcess(h, ProcessCommandLineInformation, buf, len, out _) != 0) return null;
            // 返回的是 UNICODE_STRING：Length(2) MaximumLength(2) 对齐(4) Buffer 指针(8)，指针指向本缓冲区内
            var byteLen = (ushort)Marshal.ReadInt16(buf, 0);
            var ptr = Marshal.ReadIntPtr(buf, 8);
            return ptr == IntPtr.Zero ? null : Marshal.PtrToStringUni(ptr, byteLen / 2);
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    /// <summary>
    /// 开机标识：优先用注册表里的 BootId（每次开机加一）；没有就用开机时间（取整到 10 秒）。
    /// 只用来区分"不同次开机里 PID 和创建时间碰巧相同"的进程，同一次运行内不变即可。
    /// </summary>
    public static string BootId()
    {
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters");
            if (k?.GetValue("BootId") is int id) return $"boot{id}";
        }
        catch { /* 读不到就走下面的备用办法 */ }
        var boot = DateTime.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64);
        return "bt" + (boot.Ticks / TimeSpan.FromSeconds(10).Ticks).ToString();
    }

    public static string? DisplayVersion()
    {
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            return k?.GetValue("DisplayVersion") as string;
        }
        catch { return null; }
    }

    public static bool IsAdmin()
    {
        using var id = System.Security.Principal.WindowsIdentity.GetCurrent();
        return new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
    }

    // ---------------- ETW 会话丢失统计 ----------------

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern unsafe int ControlTraceW(ulong handle, string name, byte* props, uint code);

    /// <summary>
    /// 一次查询取出 ETW 会话的事件与缓冲丢失计数。查不到返回 null。
    /// EVENT_TRACE_PROPERTIES 布局：WNODE_HEADER 48 字节，之后 LogBuffersLost 在偏移 96，RealTimeBuffersLost 在 100。
    /// </summary>
    public static unsafe (long Events, long Buffers)? QueryEtwLoss(string sessionName)
    {
        const int propsSize = 120;
        const int nameBytes = 1024 * 2;
        var total = propsSize + nameBytes * 2;
        var buf = stackalloc byte[total];
        new Span<byte>(buf, total).Clear();
        *(int*)buf = total;                         // Wnode.BufferSize
        *(int*)(buf + 44) = 0x00020000;              // WNODE_FLAG_TRACED_GUID
        *(int*)(buf + 112) = propsSize + nameBytes;  // LogFileNameOffset
        *(int*)(buf + 116) = propsSize;              // LoggerNameOffset
        if (ControlTraceW(0, sessionName, buf, 0 /* EVENT_TRACE_CONTROL_QUERY */) != 0) return null;
        return (*(uint*)(buf + 88), *(uint*)(buf + 96) + (long)*(uint*)(buf + 100));
    }

    // ---------------- TCP 连接表与 EStats（降级模式）----------------

    private const uint ERROR_INSUFFICIENT_BUFFER = 122;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;
    private const int TcpConnectionEstatsData = 1;
    private const int MIB_TCP_STATE_LISTEN = 2;

    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);

    [StructLayout(LayoutKind.Sequential)]
    public struct MIB_TCPROW { public uint State, LocalAddr, LocalPort, RemoteAddr, RemotePort; }

    [StructLayout(LayoutKind.Sequential)]
    public struct MIB_TCP6ROW
    {
        public uint State;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] LocalAddr;
        public uint LocalScopeId, LocalPort;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] RemoteAddr;
        public uint RemoteScopeId, RemotePort;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TCP_ESTATS_DATA_RW_v0 { public byte EnableCollection; }

    /// <summary>TCP_ESTATS_DATA_ROD_v0，字段顺序与 Windows SDK 一致，对齐交给编组器。</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct TCP_ESTATS_DATA_ROD_v0
    {
        public ulong DataBytesOut, DataSegsOut, DataBytesIn, DataSegsIn, SegsOut, SegsIn;
        public uint SoftErrors, SoftErrorReason, SndUna, SndNxt, SndMax;
        public ulong ThruBytesAcked;
        public uint RcvNxt;
        public ulong ThruBytesReceived;
    }

    [DllImport("iphlpapi.dll")]
    private static extern uint SetPerTcpConnectionEStats(ref MIB_TCPROW row, int type, ref TCP_ESTATS_DATA_RW_v0 rw, uint ver, uint size, uint offset);

    [DllImport("iphlpapi.dll")]
    private static extern uint GetPerTcpConnectionEStats(ref MIB_TCPROW row, int type, IntPtr rw, uint rwVer, uint rwSize,
        IntPtr ros, uint rosVer, uint rosSize, out TCP_ESTATS_DATA_ROD_v0 rod, uint rodVer, uint rodSize);

    [DllImport("iphlpapi.dll")]
    private static extern uint SetPerTcp6ConnectionEStats(ref MIB_TCP6ROW row, int type, ref TCP_ESTATS_DATA_RW_v0 rw, uint ver, uint size, uint offset);

    [DllImport("iphlpapi.dll")]
    private static extern uint GetPerTcp6ConnectionEStats(ref MIB_TCP6ROW row, int type, IntPtr rw, uint rwVer, uint rwSize,
        IntPtr ros, uint rosVer, uint rosSize, out TCP_ESTATS_DATA_ROD_v0 rod, uint rodVer, uint rodSize);

    /// <summary>一条 TCP 连接（v4 或 v6），附带用于 EStats 调用的原始行结构。</summary>
    public sealed class TcpConn
    {
        public required int Pid;
        public required IPAddress Local;
        public required int LocalPort;
        public required IPAddress Remote;
        public required int RemotePort;
        public required uint State;
        public MIB_TCPROW Row4;
        public MIB_TCP6ROW Row6;
        public bool IsV6;
    }

    private static int NetPort(uint p) => (int)(((p & 0xFF) << 8) | ((p >> 8) & 0xFF));

    /// <summary>当前非监听状态的 TCP 连接及查询失败的地址族和 Win32 错误码。</summary>
    public static (List<TcpConn> Connections, Dictionary<AddressFamily, uint> Errors) TcpConnections()
    {
        var list = new List<TcpConn>();
        var errors = new Dictionary<AddressFamily, uint>();
        foreach (var family in new[] { AddressFamily.InterNetwork, AddressFamily.InterNetworkV6 })
        {
            var af = (int)family;
            var size = 0;
            var result = GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, TCP_TABLE_OWNER_PID_ALL, 0);
            if (result == 0 && size == 0) continue;
            if (size <= 0 || (result != 0 && result != ERROR_INSUFFICIENT_BUFFER))
            {
                errors.Add(family, result);
                continue;
            }
            var buf = Marshal.AllocHGlobal(size);
            try
            {
                result = GetExtendedTcpTable(buf, ref size, false, af, TCP_TABLE_OWNER_PID_ALL, 0);
                if (result != 0)
                {
                    errors.Add(family, result);
                    continue;
                }
                var n = Marshal.ReadInt32(buf);
                if (family == AddressFamily.InterNetwork)
                {
                    // MIB_TCPROW_OWNER_PID：6 个 DWORD = 24 字节，表头 4 字节
                    for (var i = 0; i < n; i++)
                    {
                        var p = buf + 4 + i * 24;
                        var row = new MIB_TCPROW
                        {
                            State = (uint)Marshal.ReadInt32(p, 0),
                            LocalAddr = (uint)Marshal.ReadInt32(p, 4),
                            LocalPort = (uint)Marshal.ReadInt32(p, 8),
                            RemoteAddr = (uint)Marshal.ReadInt32(p, 12),
                            RemotePort = (uint)Marshal.ReadInt32(p, 16),
                        };
                        if (row.State == MIB_TCP_STATE_LISTEN) continue;
                        list.Add(new TcpConn
                        {
                            Pid = Marshal.ReadInt32(p, 20),
                            Local = new IPAddress(row.LocalAddr), LocalPort = NetPort(row.LocalPort),
                            Remote = new IPAddress(row.RemoteAddr), RemotePort = NetPort(row.RemotePort),
                            State = row.State, Row4 = row,
                        });
                    }
                }
                else
                {
                    // MIB_TCP6ROW_OWNER_PID：16+4+4+16+4+4+4+4 = 56 字节
                    for (var i = 0; i < n; i++)
                    {
                        var p = buf + 4 + i * 56;
                        var la = new byte[16]; Marshal.Copy(p, la, 0, 16);
                        var ra = new byte[16]; Marshal.Copy(p + 24, ra, 0, 16);
                        var row = new MIB_TCP6ROW
                        {
                            LocalAddr = la,
                            LocalScopeId = (uint)Marshal.ReadInt32(p, 16),
                            LocalPort = (uint)Marshal.ReadInt32(p, 20),
                            RemoteAddr = ra,
                            RemoteScopeId = (uint)Marshal.ReadInt32(p, 40),
                            RemotePort = (uint)Marshal.ReadInt32(p, 44),
                            State = (uint)Marshal.ReadInt32(p, 48),
                        };
                        if (row.State == MIB_TCP_STATE_LISTEN) continue;
                        list.Add(new TcpConn
                        {
                            Pid = Marshal.ReadInt32(p, 52),
                            Local = new IPAddress(la, row.LocalScopeId), LocalPort = NetPort(row.LocalPort),
                            Remote = new IPAddress(ra, row.RemoteScopeId), RemotePort = NetPort(row.RemotePort),
                            State = row.State, Row6 = row, IsV6 = true,
                        });
                    }
                }
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
        return (list, errors);
    }

    /// <summary>打开这条连接的数据字节统计（需要管理员）。返回 Win32 错误码，0 为成功。</summary>
    public static uint EnableEStats(TcpConn c)
    {
        var rw = new TCP_ESTATS_DATA_RW_v0 { EnableCollection = 1 };
        var size = (uint)Marshal.SizeOf<TCP_ESTATS_DATA_RW_v0>();
        return c.IsV6
            ? SetPerTcp6ConnectionEStats(ref c.Row6, TcpConnectionEstatsData, ref rw, 0, size, 0)
            : SetPerTcpConnectionEStats(ref c.Row4, TcpConnectionEstatsData, ref rw, 0, size, 0);
    }

    /// <summary>读累计收发数据字节。失败（连接已关、统计没开）返回 null。</summary>
    public static (ulong Out, ulong In)? ReadEStats(TcpConn c)
    {
        var size = (uint)Marshal.SizeOf<TCP_ESTATS_DATA_ROD_v0>();
        TCP_ESTATS_DATA_ROD_v0 rod;
        var rc = c.IsV6
            ? GetPerTcp6ConnectionEStats(ref c.Row6, TcpConnectionEstatsData, IntPtr.Zero, 0, 0, IntPtr.Zero, 0, 0, out rod, 0, size)
            : GetPerTcpConnectionEStats(ref c.Row4, TcpConnectionEstatsData, IntPtr.Zero, 0, 0, IntPtr.Zero, 0, 0, out rod, 0, size);
        return rc == 0 ? (rod.DataBytesOut, rod.DataBytesIn) : null;
    }
}
