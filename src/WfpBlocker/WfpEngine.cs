using System.ComponentModel;

namespace AiUploadMonitor.Wfp;

internal sealed class RollbackFailed(Exception operation, Exception abort)
    : Exception("WFP transaction abort failed. The session must close. " +
        operation.Message + " " + abort.Message, new AggregateException(operation, abort));

internal static class WfpTransaction
{
    internal static T Run<T>(System.Action begin, Func<T> operation, System.Action commit, System.Action abort)
    {
        begin();
        try
        {
            T result = operation();
            commit();
            return result;
        }
        catch (Exception failure)
        {
            try { abort(); }
            catch (Exception rollback) { throw new RollbackFailed(failure, rollback); }
            throw;
        }
    }
}

internal sealed unsafe class WfpEngine : IDisposable
{
    internal static readonly Guid ProviderKey = new("435764ec-5e91-49a1-ab69-d2655d43eeb8");
    internal static readonly Guid SublayerKey = new("ac20637d-c437-4a26-8614-d9c1343f4e9a");
    private const string Name = "AiUploadMonitor P5b";
    private const string FilterPrefix = Name + " / ";
    private const ushort SublayerWeight = 0xff00;
    private readonly HashSet<Guid> dynamicKeys = [];
    private readonly bool persistent;
    private readonly bool observer;
    private readonly Mutex? manager;
    private nint handle;
    private bool dynamicRegistration;

    internal WfpEngine(bool persistent, bool observer = false)
    {
        this.persistent = persistent;
        this.observer = observer;
        if (!observer)
        {
            manager = new Mutex(false, @"Global\AiUploadMonitor-WfpBlocker");
            try
            {
                if (!manager.WaitOne(0))
                    throw new InvalidOperationException("Another WfpBlocker manager is active.");
            }
            catch (AbandonedMutexException) { /* The previous holder exited. */ }
            catch
            {
                manager.Dispose();
                throw;
            }
        }
        try
        {
            fixed (char* name = Name)
            {
                var session = new WfpNative.Session
                {
                    Key = Guid.NewGuid(), Display = new() { Name = name },
                    Flags = persistent || observer ? 0 : WfpNative.Dynamic,
                    TransactionTimeoutMs = 5000
                };
                // RPC_C_AUTHN_WINNT, local server, current identity.
                Check(WfpNative.FwpmEngineOpen0(0, 10, 0, ref session, out handle), "FwpmEngineOpen0");
            }
        }
        catch
        {
            ReleaseManager();
            throw;
        }
    }

    internal List<InstalledFilter> Install(RuleRequest[] requests)
    {
        if (requests.Length == 0)
            throw new ArgumentException("Install needs at least one rule.");
        RuleSpec[] specs = requests.SelectMany(request => request.Expand()).Take(257).ToArray();
        if (specs.Length > 256 || specs.Select(spec => spec.Key).Distinct().Count() != specs.Length)
            throw new ArgumentException("Install needs at most 256 distinct filters.");

        DateTimeOffset from = DateTimeOffset.UtcNow;
        bool createdRegistration = false;
        List<InstalledFilter> filters = InTransaction(() =>
        {
            createdRegistration = EnsureRegistration();
            var installed = new List<InstalledFilter>();
            foreach (RuleSpec spec in specs)
            {
                try { installed.Add(AddFilter(spec, from)); }
                catch (Exception failure)
                {
                    throw new InvalidOperationException(
                        $"Filter {installed.Count + 1}/{specs.Length} ({spec.Name}): {failure.Message}", failure);
                }
            }
            return installed;
        });
        if (!persistent)
        {
            dynamicRegistration |= createdRegistration;
            dynamicKeys.UnionWith(filters.Select(filter => filter.FilterKey));
        }
        return filters;
    }

    internal List<FilterEntry> List() => InTransaction(EnumerateOwned, readOnly: true);

    internal List<FilterEntry> Remove(Guid[]? keys = null)
    {
        HashSet<Guid>? requested = keys?.ToHashSet();
        List<FilterEntry> removed = InTransaction(() =>
        {
            List<FilterEntry> selected = EnumerateOwned()
                .Where(filter => requested is null || requested.Contains(filter.FilterKey)).ToList();
            foreach (FilterEntry filter in selected)
            {
                uint status = WfpNative.FwpmFilterDeleteByKey0(handle, filter.FilterKey);
                if (status != WfpNative.FilterNotFound)
                    Check(status, "FwpmFilterDeleteByKey0");
            }
            return selected;
        });
        dynamicKeys.ExceptWith(removed.Select(filter => filter.FilterKey));
        return removed;
    }

    private bool EnsureRegistration()
    {
        uint p = WfpNative.FwpmProviderGetByKey0(handle, ProviderKey, out nint provider);
        uint s = WfpNative.FwpmSubLayerGetByKey0(handle, SublayerKey, out nint sublayer);
        try
        {
            if (p != WfpNative.ProviderNotFound)
                Check(p, "FwpmProviderGetByKey0");
            if (s != WfpNative.SublayerNotFound)
                Check(s, "FwpmSubLayerGetByKey0");
            if (p == 0 && s == 0)
            {
                var existingProvider = (WfpNative.Provider*)provider;
                var existingSublayer = (WfpNative.Sublayer*)sublayer;
                bool durable = existingProvider->Flags == WfpNative.Persistent &&
                    existingSublayer->Flags == WfpNative.Persistent;
                if ((!durable && (persistent || !dynamicRegistration)) ||
                    new string(existingProvider->Display.Name) != Name ||
                    new string(existingSublayer->Display.Name) != Name ||
                    existingProvider->ServiceName != 0 ||
                    existingSublayer->Weight != SublayerWeight ||
                    existingSublayer->ProviderKey is null || *existingSublayer->ProviderKey != ProviderKey)
                    throw new InvalidOperationException("The WFP Provider/Sublayer registration does not match this manager.");
                return false;
            }
            if (p == 0 || s == 0)
                throw new InvalidOperationException("Incomplete WFP Provider/Sublayer registration.");
        }
        finally
        {
            Free(ref provider);
            Free(ref sublayer);
        }

        Guid key = ProviderKey;
        uint flags = persistent ? WfpNative.Persistent : 0;
        fixed (char* name = Name)
        {
            var registration = new WfpNative.Provider
            {
                Key = key, Display = new() { Name = name }, Flags = flags
            };
            Check(WfpNative.FwpmProviderAdd0(handle, ref registration, 0), "FwpmProviderAdd0");
            var layer = new WfpNative.Sublayer
            {
                Key = SublayerKey, Display = new() { Name = name }, Flags = flags,
                ProviderKey = &key, Weight = SublayerWeight
            };
            Check(WfpNative.FwpmSubLayerAdd0(handle, ref layer, 0), "FwpmSubLayerAdd0");
        }
        return true;
    }

    private InstalledFilter AddFilter(RuleSpec spec, DateTimeOffset from)
    {
        if (!File.Exists(spec.Program))
            throw new FileNotFoundException($"Executable does not exist: {spec.Program}");
        Check(WfpNative.FwpmGetAppIdFromFileName0(spec.Program, out nint appId), "FwpmGetAppIdFromFileName0");
        try
        {
            var blob = (WfpNative.Blob*)appId;
            string application = new string((char*)blob->Data, 0, checked((int)blob->Size / 2)).TrimEnd('\0');
            WfpNative.Condition* conditions = stackalloc WfpNative.Condition[4];
            var v4 = new WfpNative.V4AddressMask();
            var v6 = new WfpNative.V6AddressMask();
            uint count = EncodeConditions(spec, appId, &v4, &v6, conditions);

            string displayName = FilterPrefix + spec.Name;
            Guid provider = ProviderKey;
            Guid key = spec.Key;
            fixed (char* name = displayName)
            {
                var filter = new WfpNative.Filter
                {
                    Key = key, Display = new() { Name = name }, ProviderKey = &provider,
                    Layer = spec.Network.IsV4 ? WfpNative.ConnectV4 : WfpNative.ConnectV6,
                    Sublayer = SublayerKey, Action = new() { Type = WfpNative.Block },
                    Flags = WfpNative.ClearActionRight | (persistent ? WfpNative.Persistent : 0),
                    ConditionCount = count, Conditions = conditions
                };
                Check(WfpNative.FwpmFilterAdd0(handle, ref filter, 0, out ulong id), "FwpmFilterAdd0");
                return new(spec.Name, key, id, application, spec.Network.ToString(), spec.Port, spec.Protocol, from);
            }
        }
        finally { Free(ref appId); }
    }

    internal static uint EncodeConditions(RuleSpec spec, nint appId, WfpNative.V4AddressMask* v4,
        WfpNative.V6AddressMask* v6, WfpNative.Condition* conditions)
    {
        conditions[0] = Condition(WfpNative.AppId, WfpNative.ValueType.ByteBlob, new() { Pointer = appId });
        if (spec.Network.IsV4)
        {
            *v4 = new() { Address = spec.Network.V4Address, Mask = spec.Network.V4Mask };
            conditions[1] = Condition(WfpNative.RemoteAddress, WfpNative.ValueType.V4Mask, new() { Pointer = (nint)v4 });
        }
        else
        {
            spec.Network.Bytes.CopyTo(new Span<byte>(v6->Address, 16));
            v6->Prefix = spec.Network.Prefix;
            conditions[1] = Condition(WfpNative.RemoteAddress, WfpNative.ValueType.V6Mask, new() { Pointer = (nint)v6 });
        }
        uint count = 2;
        if (spec.Protocol is byte protocol)
            conditions[count++] = Condition(WfpNative.Protocol, WfpNative.ValueType.UInt8, new() { UInt8 = protocol });
        if (spec.Port is ushort port)
            conditions[count++] = Condition(WfpNative.RemotePort, WfpNative.ValueType.UInt16, new() { UInt16 = port });
        return count;
    }

    private static WfpNative.Condition Condition(Guid field, WfpNative.ValueType type, WfpNative.ValueData data) =>
        new() { Field = field, Value = new() { Type = type, Data = data } };

    private List<FilterEntry> EnumerateOwned()
    {
        var found = new List<FilterEntry>();
        Guid provider = ProviderKey;
        foreach (Guid layer in new[] { WfpNative.ConnectV4, WfpNative.ConnectV6 })
        {
            var template = new WfpNative.FilterTemplate
            {
                ProviderKey = &provider, Layer = layer, Flags = WfpNative.IncludeDisabled,
                ActionMask = uint.MaxValue
            };
            uint status = WfpNative.FwpmFilterCreateEnumHandle0(handle, ref template, out nint enumeration);
            if (status == WfpNative.ProviderNotFound)
                continue;
            Check(status, "FwpmFilterCreateEnumHandle0");
            try
            {
                const uint pageSize = 128;
                uint count;
                do
                {
                    Check(WfpNative.FwpmFilterEnum0(handle, enumeration, pageSize, out nint entries, out count),
                        "FwpmFilterEnum0");
                    try
                    {
                        for (int i = 0; i < count; i++)
                        {
                            var filter = ((WfpNative.Filter**)entries)[i];
                            if (filter->Layer != layer || filter->Sublayer != SublayerKey ||
                                filter->ProviderKey is null || *filter->ProviderKey != ProviderKey ||
                                filter->Action.Type != WfpNative.Block)
                                continue;
                            bool durable = (filter->Flags & WfpNative.Persistent) != 0;
                            if (!observer && (durable != persistent || (!durable && !dynamicKeys.Contains(filter->Key))))
                                continue;
                            string display = new(filter->Display.Name);
                            if (display.StartsWith(FilterPrefix, StringComparison.Ordinal))
                                found.Add(new(display[FilterPrefix.Length..], filter->Key, filter->Id, durable));
                        }
                    }
                    finally { Free(ref entries); }
                } while (count == pageSize);
            }
            finally { Check(WfpNative.FwpmFilterDestroyEnumHandle0(handle, enumeration), "FwpmFilterDestroyEnumHandle0"); }
        }
        return found;
    }

    private T InTransaction<T>(Func<T> operation, bool readOnly = false) => WfpTransaction.Run(
        () => Check(WfpNative.FwpmTransactionBegin0(handle, readOnly ? WfpNative.ReadOnly : 0), "FwpmTransactionBegin0"),
        operation,
        () => Check(WfpNative.FwpmTransactionCommit0(handle), "FwpmTransactionCommit0"),
        () => Check(WfpNative.FwpmTransactionAbort0(handle), "FwpmTransactionAbort0"));

    private static void Check(uint status, string operation)
    {
        if (status != 0)
            throw new Win32Exception(unchecked((int)status), $"{operation} failed (0x{status:X8}).");
    }

    private static void Free(ref nint memory)
    {
        if (memory != 0)
            WfpNative.FwpmFreeMemory0(ref memory);
    }

    private void ReleaseManager()
    {
        if (manager is not null)
        {
            manager.ReleaseMutex();
            manager.Dispose();
        }
    }

    public void Dispose()
    {
        if (handle == 0)
            return;
        try { Check(WfpNative.FwpmEngineClose0(handle), "FwpmEngineClose0"); }
        finally
        {
            handle = 0;
            ReleaseManager();
        }
    }
}
