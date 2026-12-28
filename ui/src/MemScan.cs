using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace GnyidaUI
{
    // In-process deep scan for the "Scan Now" button: finds committed EXECUTABLE memory
    // that is NOT backed by an image file (manual-map / shellcode shape) across all
    // openable processes. Same idea as the standalone deep_scan, run on demand from the UI.
    internal static class MemScan
    {
        private const uint QueryRead = 0x0410;
        private const uint MemCommit = 0x1000;
        private const uint MemImage = 0x1000000;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint a, bool inherit, int pid);
        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll")]
        private static extern IntPtr VirtualQueryEx(IntPtr h, IntPtr addr, out MBI mbi, IntPtr len);
        [DllImport("psapi.dll", CharSet = CharSet.Unicode)]
        private static extern uint GetMappedFileNameW(IntPtr h, IntPtr addr, StringBuilder name, uint size);

        [StructLayout(LayoutKind.Sequential)]
        private struct MBI
        {
            public IntPtr BaseAddress, AllocationBase;
            public uint AllocationProtect;
            public IntPtr RegionSize;
            public uint State, Protect, Type;
        }

        private static bool IsExec(uint p)
        {
            return p == 0x10 || p == 0x20 || p == 0x40 || p == 0x80;
        }

        public sealed class Result
        {
            public int Scanned;
            public int Blocked;
            public readonly List<string> Hits = new List<string>();
        }

        public static Result Run()
        {
            var res = new Result();
            foreach (var p in Process.GetProcesses())
            {
                int pid = p.Id;
                string name = "";
                try { name = p.ProcessName; } catch { }
                p.Dispose();
                IntPtr h = OpenProcess(QueryRead, false, pid);
                if (h == IntPtr.Zero) { res.Blocked++; continue; }
                res.Scanned++;
                try
                {
                    IntPtr addr = IntPtr.Zero;
                    int sz = Marshal.SizeOf(typeof(MBI));
                    while (true)
                    {
                        MBI m;
                        if (VirtualQueryEx(h, addr, out m, (IntPtr)sz) == IntPtr.Zero) break;
                        long rs = m.RegionSize.ToInt64();
                        if (rs <= 0) break;
                        if (m.State == MemCommit && IsExec(m.Protect) && m.Type != MemImage)
                        {
                            string prot = m.Protect == 0x40 ? "RWX" : m.Protect == 0x80 ? "WCX" : m.Protect == 0x20 ? "RX" : "X";
                            res.Hits.Add(name + " (PID " + pid + ")  0x" + m.BaseAddress.ToInt64().ToString("X") +
                                         "  " + (rs / 1024) + "KB  " + prot);
                        }
                        long nx = m.BaseAddress.ToInt64() + rs;
                        if (nx <= addr.ToInt64()) break;
                        addr = (IntPtr)nx;
                    }
                }
                catch { }
                finally { CloseHandle(h); }
            }
            return res;
        }
    }
}
