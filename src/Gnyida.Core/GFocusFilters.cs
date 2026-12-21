using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;

namespace Gnyida.Core;

// x64 fwpmtypes.h. Dynamic, private sublayer. Soft permits leave other providers' blocks intact.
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
    [DllImport(Lib)] private static extern uint FwpmTransactionBegin0(IntPtr engine, uint flags);
    [DllImport(Lib)] private static extern uint FwpmTransactionCommit0(IntPtr engine);
    [DllImport(Lib)] private static extern uint FwpmTransactionAbort0(IntPtr engine);
    [DllImport(Lib)] private static extern uint FwpmFilterAdd0(IntPtr engine, ref Filter filter, IntPtr sd, out ulong id);
    [DllImport(Lib)] private static extern uint FwpmFilterDeleteById0(IntPtr engine, ulong id);
    [DllImport(Lib, CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint FwpmGetAppIdFromFileName0(string file, out IntPtr blob);
    [DllImport(Lib)] private static extern void FwpmFreeMemory0(ref IntPtr memory);

    private IntPtr _engine, _name;
    private readonly Guid _sub = Guid.NewGuid();
    private List<ulong> _ids = new();

    private static void Check(uint code)
    {
        if (code != 0) throw new InvalidOperationException($"GFocus WFP error 0x{code:X8}");
    }

    internal GFocusFilters()
    {
        if (IntPtr.Size != 8) throw new PlatformNotSupportedException("GFocus requires x64.");
        _name = Marshal.StringToHGlobalUni("Gnyida GFocus");
        try
        {
            var session = new Session { Name = _name, Flags = 1, Timeout = 3000 };
            Check(FwpmEngineOpen0(IntPtr.Zero, 10, IntPtr.Zero, ref session, out _engine));
            var sub = new Layer { Name = _name, Key = _sub, Weight = 0x8000 };
            Check(FwpmSubLayerAdd0(_engine, ref sub, IntPtr.Zero));
        }
        catch { Dispose(); throw; }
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
    internal static ulong WithFilter(FocusRule rule, IntPtr name, Guid sub, Func<Filter, ulong> consume)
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
            void Equal(string guid, uint type, IntPtr data) => fields.Add(new Condition
                { Field = new Guid(guid), Value = new Value { Type = type, Data = data } });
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
        Marshal.FreeHGlobal(_name);
        _name = IntPtr.Zero;
    }
}
