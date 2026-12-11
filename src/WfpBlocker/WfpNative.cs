using System.Runtime.InteropServices;

namespace AiUploadMonitor.Wfp;

// Windows SDK fwpmtypes.h, fwptypes.h and fwpmu.h. Use the platform's default alignment.
internal static unsafe class WfpNative
{
    internal const uint Persistent = 1, Dynamic = 1, Block = 0x1001, ClearActionRight = 8;
    internal const uint IncludeDisabled = 0x10, ReadOnly = 1;
    internal const uint FilterNotFound = 0x80320003, ProviderNotFound = 0x80320005, SublayerNotFound = 0x80320007;
    internal static readonly Guid ConnectV4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    internal static readonly Guid ConnectV6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    internal static readonly Guid AppId = new("d78e1e87-8644-4ea5-9437-d809ecefc971");
    internal static readonly Guid RemoteAddress = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    internal static readonly Guid RemotePort = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    internal static readonly Guid Protocol = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");

    internal enum ValueType : uint { Empty, UInt8, UInt16, ByteBlob = 12, V4Mask = 0x100, V6Mask }

    [StructLayout(LayoutKind.Sequential)]
    internal struct DisplayData { internal char* Name, Description; }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Blob { internal uint Size; internal byte* Data; }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Session
    {
        internal Guid Key;
        internal DisplayData Display;
        internal uint Flags, TransactionTimeoutMs, ProcessId;
        internal nint Sid, UserName;
        internal int KernelMode;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Provider
    {
        internal Guid Key;
        internal DisplayData Display;
        internal uint Flags;
        internal Blob Data;
        internal nint ServiceName;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Sublayer
    {
        internal Guid Key;
        internal DisplayData Display;
        internal uint Flags;
        internal Guid* ProviderKey;
        internal Blob Data;
        internal ushort Weight;
    }

    [StructLayout(LayoutKind.Explicit)]
    internal struct ValueData
    {
        [FieldOffset(0)] internal nint Pointer;
        [FieldOffset(0)] internal byte UInt8;
        [FieldOffset(0)] internal ushort UInt16;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Value { internal ValueType Type; internal ValueData Data; }

    [StructLayout(LayoutKind.Sequential)]
    internal struct V4AddressMask { internal uint Address, Mask; }

    [StructLayout(LayoutKind.Sequential)]
    internal struct V6AddressMask { internal fixed byte Address[16]; internal byte Prefix; }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Condition
    {
        internal Guid Field;
        internal uint Match; // FWP_MATCH_EQUAL = 0
        internal Value Value;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Action { internal uint Type; internal Guid Key; }

    [StructLayout(LayoutKind.Explicit)]
    internal struct FilterContext
    {
        [FieldOffset(0)] internal ulong Raw;
        [FieldOffset(0)] internal Guid ProviderContextKey;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Filter
    {
        internal Guid Key;
        internal DisplayData Display;
        internal uint Flags;
        internal Guid* ProviderKey;
        internal Blob ProviderData;
        internal Guid Layer, Sublayer;
        internal Value Weight;
        internal uint ConditionCount;
        internal Condition* Conditions;
        internal Action Action;
        internal FilterContext Context;
        internal nint Reserved;
        internal ulong Id;
        internal Value EffectiveWeight;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct FilterTemplate
    {
        internal Guid* ProviderKey;
        internal Guid Layer;
        internal uint EnumType, Flags;
        internal nint ProviderContextTemplate;
        internal uint ConditionCount;
        internal nint Conditions;
        internal uint ActionMask;
        internal Guid* CalloutKey;
    }

    private const string Library = "fwpuclnt.dll";
    [DllImport(Library)] internal static extern uint FwpmEngineOpen0(nint server, uint authn, nint identity, ref Session session, out nint engine);
    [DllImport(Library)] internal static extern uint FwpmEngineClose0(nint engine);
    [DllImport(Library)] internal static extern uint FwpmTransactionBegin0(nint engine, uint flags);
    [DllImport(Library)] internal static extern uint FwpmTransactionCommit0(nint engine);
    [DllImport(Library)] internal static extern uint FwpmTransactionAbort0(nint engine);
    [DllImport(Library)] internal static extern uint FwpmProviderAdd0(nint engine, ref Provider provider, nint sd);
    [DllImport(Library)] internal static extern uint FwpmProviderGetByKey0(nint engine, in Guid key, out nint provider);
    [DllImport(Library)] internal static extern uint FwpmSubLayerAdd0(nint engine, ref Sublayer sublayer, nint sd);
    [DllImport(Library)] internal static extern uint FwpmSubLayerGetByKey0(nint engine, in Guid key, out nint sublayer);
    [DllImport(Library, CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern uint FwpmGetAppIdFromFileName0(string path, out nint appId);
    [DllImport(Library)] internal static extern void FwpmFreeMemory0(ref nint memory);
    [DllImport(Library)] internal static extern uint FwpmFilterAdd0(nint engine, ref Filter filter, nint sd, out ulong id);
    [DllImport(Library)] internal static extern uint FwpmFilterDeleteByKey0(nint engine, in Guid key);
    [DllImport(Library)] internal static extern uint FwpmFilterCreateEnumHandle0(nint engine, ref FilterTemplate template, out nint handle);
    [DllImport(Library)] internal static extern uint FwpmFilterEnum0(nint engine, nint handle, uint count, out nint entries, out uint returned);
    [DllImport(Library)] internal static extern uint FwpmFilterDestroyEnumHandle0(nint engine, nint handle);
}
