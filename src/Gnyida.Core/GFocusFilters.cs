using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;

namespace Gnyida.Core;

// x64 fwpmtypes.h. One persistent, private sublayer. The baseline (block all except loopback and the
// allowlist) is persistent so it survives reboot, service stop and crash. Learned permits are
// dynamic and vanish with the service session, which leaves the baseline in force (fail closed).
internal sealed class GFocusFilters : IDisposable
{
    [StructLayout(LayoutKind.Sequential)] internal struct Blob { public uint Size; public IntPtr Data; }
    [StructLayout(LayoutKind.Sequential)] internal struct Value { public uint Type; public IntPtr Data; }
    [StructLayout(LayoutKind.Sequential)] internal struct Condition { public Guid Field; public uint Match; public Value Value; }
    [StructLayout(LayoutKind.Sequential)] internal struct Session
    {
        public Guid Key; public IntPtr Name, Description; public uint Flags, Timeout, Pid;
        public IntPtr Sid, Username; public int Kernel;
    }
    [StructLayout(LayoutKind.Sequential)] internal struct Layer
    {
        public Guid Key; public IntPtr Name, Description; public uint Flags; public IntPtr Provider;
        public Blob Data; public ushort Weight;
    }
    [StructLayout(LayoutKind.Sequential)] internal struct Filter
    {
        public Guid Key; public IntPtr Name, Description; public uint Flags; public IntPtr Provider;
        public Blob Data; public Guid Layer, Sub; public Value Weight; public uint Count; public IntPtr Conditions;
        public uint Action; public Guid ActionKey; public ulong Context1, Context2; public IntPtr Reserved;
        public ulong Id; public Value Effective;
    }

    private const string Lib = "fwpuclnt.dll";
    [DllImport(Lib)] private static extern uint FwpmEngineOpen0(IntPtr server, uint auth, IntPtr identity, ref Session session, out IntPtr engine);
    [DllImport(Lib)] private static extern uint FwpmEngineClose0(IntPtr engine);
    [DllImport(Lib)] private static extern uint FwpmSubLayerAdd0(IntPtr engine, ref Layer layer, IntPtr sd);
    [DllImport(Lib)] private static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport(Lib)] private static extern uint FwpmTransactionBegin0(IntPtr engine, uint flags);
    [DllImport(Lib)] private static extern uint FwpmTransactionCommit0(IntPtr engine);
    [DllImport(Lib)] private static extern uint FwpmTransactionAbort0(IntPtr engine);
    [DllImport(Lib)] private static extern uint FwpmFilterAdd0(IntPtr engine, ref Filter filter, IntPtr sd, out ulong id);
    [DllImport(Lib)] private static extern uint FwpmFilterDeleteById0(IntPtr engine, ulong id);
    [DllImport(Lib)] private static extern uint FwpmFilterDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport(Lib)] private static extern uint FwpmFilterGetByKey0(IntPtr engine, ref Guid key, out IntPtr filter);
    [DllImport(Lib)] private static extern uint FwpmSubLayerGetByKey0(IntPtr engine, ref Guid key, out IntPtr subLayer);
    [DllImport(Lib, CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint FwpmGetAppIdFromFileName0(string file, out IntPtr blob);
    [DllImport(Lib)] private static extern void FwpmFreeMemory0(ref IntPtr memory);

    // FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT on a block makes it final: no lower sublayer can override it,
    // including Windows Firewall IPsec "override block rules" and other providers' hard permits.
    private const uint SessionDynamic = 1, SubLayerPersistent = 1, FilterPersistent = 1, FilterClearActionRight = 8;
    // Highest sublayer weight, so the GFocus decision is evaluated before every other provider.
    private const ushort SubLayerWeight = 0xFFFF;
    private const uint FilterNotFound = 0x80320003, SubLayerNotFound = 0x80320007, AlreadyExists = 0x80320009;
    internal const int MaxPersistentFilters = 2048;

    /// <summary>Fixed so the service, setup and uninstall always address the same objects.</summary>
    internal static readonly Guid SubLayerKey = new("6b1d2f4e-8a37-4c95-b0e2-3f7a9c5d1e00");

    private static Guid PersistentFilterKey(int index)
    {
        var bytes = SubLayerKey.ToByteArray();
        int value = index + 1;
        bytes[14] = (byte)(value >> 8);
        bytes[15] = (byte)value;
        return new Guid(bytes);
    }

    private IntPtr _engine, _name;
    private readonly Guid _sub;
    private List<ulong> _ids = new();

    private static void Check(uint code)
    {
        if (code != 0) throw new InvalidOperationException($"GFocus WFP error 0x{code:X8}");
    }

    private static IntPtr Open(uint flags, IntPtr name)
    {
        if (IntPtr.Size != 8) throw new PlatformNotSupportedException("GFocus requires x64.");
        var session = new Session { Name = name, Flags = flags, Timeout = 3000 };
        Check(FwpmEngineOpen0(IntPtr.Zero, 10, IntPtr.Zero, ref session, out var engine));
        return engine;
    }

    /// <summary>Dynamic session for learned permits. <paramref name="privateSublayer"/> is only for validation.</summary>
    internal GFocusFilters(bool privateSublayer = false)
    {
        _name = Marshal.StringToHGlobalUni("Gnyida GFocus");
        try
        {
            _engine = Open(SessionDynamic, _name);
            _sub = SubLayerKey;
            if (privateSublayer)
            {
                _sub = Guid.NewGuid();
                var sub = new Layer { Name = _name, Key = _sub, Weight = SubLayerWeight };
                Check(FwpmSubLayerAdd0(_engine, ref sub, IntPtr.Zero));
            }
        }
        catch { Dispose(); throw; }
    }

    /// <summary>Atomically (re)writes the persistent sublayer and baseline filters.</summary>
    internal static void InstallPersistent(IReadOnlyList<FocusRule> rules)
    {
        if (rules.Count > MaxPersistentFilters) throw new ArgumentException("Too many persistent GFocus filters.");
        var name = Marshal.StringToHGlobalUni("Gnyida GFocus");
        var engine = IntPtr.Zero;
        try
        {
            engine = Open(0, name);
            Check(FwpmTransactionBegin0(engine, 0));
            try
            {
                var sub = new Layer { Name = name, Key = SubLayerKey, Flags = SubLayerPersistent, Weight = SubLayerWeight };
                uint added = FwpmSubLayerAdd0(engine, ref sub, IntPtr.Zero);
                if (added != AlreadyExists) Check(added);
                DeletePersistentFilters(engine);
                for (int i = 0; i < rules.Count; i++)
                {
                    WithFilter(rules[i], name, SubLayerKey, filter =>
                    {
                        Check(FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out ulong id));
                        return id;
                    }, PersistentFilterKey(i), FilterPersistent);
                }
                Check(FwpmTransactionCommit0(engine));
            }
            catch { FwpmTransactionAbort0(engine); throw; }
        }
        finally
        {
            if (engine != IntPtr.Zero) FwpmEngineClose0(engine);
            Marshal.FreeHGlobal(name);
        }
    }

    /// <summary>True when the sublayer and the first <paramref name="count"/> persistent filters still exist.</summary>
    internal static bool PersistentIntact(int count)
    {
        var name = Marshal.StringToHGlobalUni("Gnyida GFocus");
        var engine = IntPtr.Zero;
        try
        {
            engine = Open(0, name);
            var sub = SubLayerKey;
            if (FwpmSubLayerGetByKey0(engine, ref sub, out var layer) != 0) return false;
            FwpmFreeMemory0(ref layer);
            for (int i = 0; i < count; i++)
            {
                var key = PersistentFilterKey(i);
                if (FwpmFilterGetByKey0(engine, ref key, out var filter) != 0) return false;
                FwpmFreeMemory0(ref filter);
            }
            return true;
        }
        finally
        {
            if (engine != IntPtr.Zero) FwpmEngineClose0(engine);
            Marshal.FreeHGlobal(name);
        }
    }

    /// <summary>Uninstall only. Removes the persistent baseline and sublayer; the service must be stopped.</summary>
    internal static void RemovePersistent()
    {
        var name = Marshal.StringToHGlobalUni("Gnyida GFocus");
        var engine = IntPtr.Zero;
        try
        {
            engine = Open(0, name);
            Check(FwpmTransactionBegin0(engine, 0));
            try
            {
                DeletePersistentFilters(engine);
                var key = SubLayerKey;
                uint deleted = FwpmSubLayerDeleteByKey0(engine, ref key);
                if (deleted != SubLayerNotFound) Check(deleted);
                Check(FwpmTransactionCommit0(engine));
            }
            catch { FwpmTransactionAbort0(engine); throw; }
        }
        finally
        {
            if (engine != IntPtr.Zero) FwpmEngineClose0(engine);
            Marshal.FreeHGlobal(name);
        }
    }

    private static void DeletePersistentFilters(IntPtr engine)
    {
        for (int i = 0; i < MaxPersistentFilters; i++)
        {
            var key = PersistentFilterKey(i);
            uint deleted = FwpmFilterDeleteByKey0(engine, ref key);
            if (deleted != FilterNotFound) Check(deleted);
        }
    }

    internal void Replace(IEnumerable<FocusRule> rules)
    {
        Check(FwpmTransactionBegin0(_engine, 0));
        try
        {
            foreach (var id in _ids) Check(FwpmFilterDeleteById0(_engine, id));
            var next = rules.Select(Add).ToList();
            Check(FwpmTransactionCommit0(_engine));
            _ids = next;
        }
        catch { FwpmTransactionAbort0(_engine); throw; }
    }

    // Validate the native conditions on an elevated Windows CI runner without changing traffic.
    internal void ValidateUncommitted(IEnumerable<FocusRule> rules)
    {
        Check(FwpmTransactionBegin0(_engine, 0));
        try
        {
            foreach (var rule in rules) Check(FwpmFilterDeleteById0(_engine, Add(rule)));
        }
        finally { Check(FwpmTransactionAbort0(_engine)); }
    }

    private ulong Add(FocusRule rule) => WithFilter(rule, _name, _sub, filter =>
    {
        Check(FwpmFilterAdd0(_engine, ref filter, IntPtr.Zero, out ulong id));
        return id;
    });

    // Keep the native buffers alive only for the synchronous consumer.
    internal static ulong WithFilter(FocusRule rule, IntPtr name, Guid sub, Func<Filter, ulong> consume,
        Guid key = default, uint flags = 0)
    {
        var allocations = new List<IntPtr>();
        IntPtr Allocate(int length)
        {
            var ptr = Marshal.AllocHGlobal(length);
            allocations.Add(ptr);
            return ptr;
        }
        IntPtr Copy(byte[] bytes)
        {
            var ptr = Allocate(bytes.Length);
            Marshal.Copy(bytes, 0, ptr, bytes.Length);
            return ptr;
        }
        IntPtr app = IntPtr.Zero;
        try
        {
            var fields = new List<Condition>();
            void Add(string guid, uint match, uint type, IntPtr data) => fields.Add(new Condition
                { Field = new Guid(guid), Match = match, Value = new Value { Type = type, Data = data } });
            void Equal(string guid, uint type, IntPtr data) => Add(guid, 0, type, data);
            // FWPM_CONDITION_FLAGS, FWP_MATCH_FLAGS_ALL_SET, FWP_CONDITION_FLAG_IS_LOOPBACK
            if (rule.Loopback) Add("632ce23b-5167-435c-86d7-e903684aa80c", 6, 3, (IntPtr)1);
            if (rule.Local != 0) Equal("0c1ba1af-5765-453f-af22-a8f791ac775b", 2, (IntPtr)rule.Local);
            if (rule.Protocol != 0) Equal("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7", 1, (IntPtr)rule.Protocol);
            if (rule.Peer != null)
            {
                var bytes = rule.Peer.GetAddressBytes();
                if (!rule.V6 && BitConverter.IsLittleEndian) Array.Reverse(bytes);
                Equal("b235ae9a-1d64-49b8-a44c-5ff3d9095045", rule.V6 ? 11u : 3u,
                    rule.V6 ? Copy(bytes) : new IntPtr((long)BitConverter.ToUInt32(bytes, 0)));
            }
            if (rule.Remote != 0) Equal("c35a604d-d22b-4e1a-91b4-68f674ee674b", 2, (IntPtr)rule.Remote);
            if (rule.Image != null)
            {
                Check(FwpmGetAppIdFromFileName0(rule.Image, out app));
                Equal("d78e1e87-8644-4ea5-9437-d809ecefc971", 12, app);
            }
            if (rule.PackageSid != null)
            {
                // FWPM_CONDITION_ALE_PACKAGE_ID takes an FWP_SID, not a user security descriptor.
                var package = new System.Security.Principal.SecurityIdentifier(rule.PackageSid);
                var bytes = new byte[package.BinaryLength];
                package.GetBinaryForm(bytes, 0);
                Equal("71bc78fa-f17c-4997-a602-6abb261f351c", 13, Copy(bytes));
            }
            if (rule.Sid != null)
            {
                var sd = new RawSecurityDescriptor("O:SYG:SYD:(A;;0x1;;;" + rule.Sid + ")");
                var bytes = new byte[sd.BinaryLength];
                sd.GetBinaryForm(bytes, 0);
                var descriptor = Allocate(Marshal.SizeOf<Blob>());
                Marshal.StructureToPtr(new Blob { Size = (uint)bytes.Length, Data = Copy(bytes) }, descriptor, false);
                Equal("af043a0a-b34d-4f86-979c-c90371af6e66", 14, descriptor);
            }
            int size = Marshal.SizeOf<Condition>();
            var buffer = fields.Count == 0 ? IntPtr.Zero : Allocate(size * fields.Count);
            for (int i = 0; i < fields.Count; i++) Marshal.StructureToPtr(fields[i], buffer + i * size, false);
            var filter = new Filter
            {
                Key = key, Flags = flags | (rule.Block ? FilterClearActionRight : 0),
                Name = name, Sub = sub, Count = (uint)fields.Count, Conditions = buffer,
                Layer = new Guid(rule.Inbound
                    ? (rule.V6 ? "a3b42c97-9f04-4672-b87e-cee9c483257f" : "e1cd9fe7-f4b5-4273-96c0-592e487b8650")
                    : (rule.V6 ? "4a72393b-319f-44bc-84c3-ba54dcb3b6b4" : "c38d57d1-05a7-4c33-904f-7fbceee60e82")),
                Weight = new Value { Type = 1, Data = new IntPtr(rule.Block ? 0 : 14) },
                Action = rule.Block ? 0x1001u : 0x1002u
            };
            return consume(filter);
        }
        finally
        {
            if (app != IntPtr.Zero) FwpmFreeMemory0(ref app);
            foreach (var ptr in allocations) Marshal.FreeHGlobal(ptr);
        }
    }

    public void Dispose()
    {
        if (_engine != IntPtr.Zero) FwpmEngineClose0(_engine);
        _engine = IntPtr.Zero;
        if (_name != IntPtr.Zero) Marshal.FreeHGlobal(_name);
        _name = IntPtr.Zero;
    }
}
