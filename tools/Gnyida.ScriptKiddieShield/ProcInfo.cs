using System;
using System.Collections.Generic;
using System.Text;

namespace ScriptKiddieShield
{
    internal sealed class ProcRecord
    {
        public int Pid;
        public int ParentPid;
        public string Name;   // lower-case image file name from the snapshot
    }

    /// <summary>Process enumeration, image path and command line, using ntdll/kernel32 directly.</summary>
    internal static class ProcInfo
    {
        public static Dictionary<int, ProcRecord> Snapshot()
        {
            Dictionary<int, ProcRecord> d = new Dictionary<int, ProcRecord>();
            IntPtr snap = Native.CreateToolhelp32Snapshot(Native.TH32CS_SNAPPROCESS, 0);
            if (snap == IntPtr.Zero || snap == new IntPtr(-1)) return d;
            try
            {
                Native.PROCESSENTRY32 e = new Native.PROCESSENTRY32();
                e.dwSize = (uint)System.Runtime.InteropServices.Marshal.SizeOf(typeof(Native.PROCESSENTRY32));
                if (!Native.Process32First(snap, ref e)) return d;
                do
                {
                    ProcRecord r = new ProcRecord();
                    r.Pid = (int)e.th32ProcessID;
                    r.ParentPid = (int)e.th32ParentProcessID;
                    r.Name = (e.szExeFile ?? "").ToLowerInvariant();
                    d[r.Pid] = r;
                } while (Native.Process32Next(snap, ref e));
            }
            finally { Native.CloseHandle(snap); }
            return d;
        }

        /// <summary>
        /// Full path of the first loaded module whose file name starts with <paramref name="prefix"/>,
        /// "" if the process has no such module, or null if its module list could not be read
        /// (process exiting, still initialising, or protected). Callers retry on null.
        /// </summary>
        public static string FindModule(int pid, string prefix)
        {
            for (int attempt = 0; attempt < 3; attempt++)
            {
                IntPtr snap = Native.CreateToolhelp32Snapshot(Native.TH32CS_SNAPMODULE | Native.TH32CS_SNAPMODULE32, (uint)pid);
                if (snap == IntPtr.Zero || snap == new IntPtr(-1))
                {
                    // ERROR_BAD_LENGTH: the loader list changed during the walk; try again.
                    if (System.Runtime.InteropServices.Marshal.GetLastWin32Error() == Native.ERROR_BAD_LENGTH) continue;
                    return null;
                }
                try
                {
                    Native.MODULEENTRY32 e = new Native.MODULEENTRY32();
                    e.dwSize = (uint)System.Runtime.InteropServices.Marshal.SizeOf(typeof(Native.MODULEENTRY32));
                    if (!Native.Module32First(snap, ref e)) return null;
                    do
                    {
                        if (e.szModule != null && e.szModule.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                            return e.szExePath ?? e.szModule;
                    } while (Native.Module32Next(snap, ref e));
                    return "";
                }
                finally { Native.CloseHandle(snap); }
            }
            return null;
        }

        /// <summary>
        /// True when the process token has the Administrators group enabled (an elevated, UAC-approved process
        /// or SYSTEM). The same test Safer uses for PolicyScope=1. A filtered (unelevated) admin token has the
        /// group as deny-only and returns false. Any failure returns false, so the rules still apply.
        /// </summary>
        public static bool RunsAsAdministrator(IntPtr h)
        {
            IntPtr tok;
            if (!Native.OpenProcessToken(h, Native.TOKEN_QUERY | Native.TOKEN_DUPLICATE, out tok)) return false;
            try
            {
                using (System.Security.Principal.WindowsIdentity id = new System.Security.Principal.WindowsIdentity(tok))
                    return new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
            finally { Native.CloseHandle(tok); }
        }

        public static IntPtr Open(int pid, bool full)
        {
            uint rights = full
                ? (Native.PROCESS_QUERY_INFORMATION | Native.PROCESS_VM_READ | Native.PROCESS_SUSPEND_RESUME | Native.PROCESS_TERMINATE)
                : (Native.PROCESS_QUERY_LIMITED_INFORMATION | Native.PROCESS_TERMINATE);
            return Native.OpenProcess(rights, false, (uint)pid);
        }

        public static string ImagePath(IntPtr h)
        {
            StringBuilder sb = new StringBuilder(1024);
            uint size = (uint)sb.Capacity;
            return Native.QueryFullProcessImageNameW(h, 0, sb, ref size) ? sb.ToString() : null;
        }

        private static byte[] Read(IntPtr h, long addr, int len)
        {
            if (addr == 0 || len <= 0 || len > 65536) return null;
            byte[] buf = new byte[len];
            IntPtr got;
            if (!Native.ReadProcessMemory(h, new IntPtr(addr), buf, new IntPtr(len), out got)) return null;
            return buf;
        }

        public static string CommandLine(IntPtr h)
        {
            try
            {
                int ret;
                IntPtr wow;
                if (Native.NtQueryInformationProcess(h, 26, out wow, IntPtr.Size, out ret) == 0 && wow != IntPtr.Zero)
                {
                    // 32-bit process on 64-bit Windows: PEB32.ProcessParameters at +0x10, CommandLine at +0x40
                    byte[] b = Read(h, wow.ToInt64() + 0x10, 4);
                    if (b == null) return null;
                    long pp = BitConverter.ToUInt32(b, 0);
                    byte[] us = Read(h, pp + 0x40, 8);
                    if (us == null) return null;
                    int len = BitConverter.ToUInt16(us, 0);
                    long buf = BitConverter.ToUInt32(us, 4);
                    byte[] s = Read(h, buf, len);
                    return s == null ? null : Encoding.Unicode.GetString(s);
                }
                else
                {
                    Native.PROCESS_BASIC_INFORMATION pbi = new Native.PROCESS_BASIC_INFORMATION();
                    if (Native.NtQueryInformationProcess(h, 0, ref pbi, System.Runtime.InteropServices.Marshal.SizeOf(pbi), out ret) != 0) return null;
                    byte[] b = Read(h, pbi.PebBaseAddress.ToInt64() + 0x20, 8);
                    if (b == null) return null;
                    long pp = BitConverter.ToInt64(b, 0);
                    byte[] us = Read(h, pp + 0x70, 16);
                    if (us == null) return null;
                    int len = BitConverter.ToUInt16(us, 0);
                    long buf = BitConverter.ToInt64(us, 8);
                    byte[] s = Read(h, buf, len);
                    return s == null ? null : Encoding.Unicode.GetString(s);
                }
            }
            catch { return null; }
        }
    }
}
