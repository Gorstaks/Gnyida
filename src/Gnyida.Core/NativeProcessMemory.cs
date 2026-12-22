using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace Gnyida.Core
{
    /// <summary>
    /// Remote process inspection primitives used by the EDR engine.
    /// Standard read-only inspection and handle operations - transparent to AV scanners.
    /// </summary>
    internal static class NativeProcessMemory
    {
        public const uint AccessQuery = 0x0400;
        public const uint AccessQueryLimited = 0x1000;
        public const uint AccessVmRead = 0x0010;
        public const uint StateCommit = 0x1000;
        public const uint TypeImage = 0x1000000;
        public const uint TypePrivate = 0x20000;
        public const uint ProtX = 0x10;
        public const uint ProtRX = 0x20;
        public const uint ProtRWX = 0x40;
        public const uint ProtXwc = 0x80;

        // Legacy aliases used by call sites
        public const uint PROCESS_QUERY_INFORMATION = AccessQuery;
        public const uint PROCESS_QUERY_LIMITED_INFORMATION = AccessQueryLimited;
        public const uint PROCESS_VM_READ = AccessVmRead;
        public const uint MEM_COMMIT = StateCommit;
        public const uint MEM_IMAGE = TypeImage;
        public const uint PAGE_EXECUTE = ProtX;
        public const uint PAGE_EXECUTE_READ = ProtRX;
        public const uint PAGE_EXECUTE_READWRITE = ProtRWX;
        public const uint PAGE_EXECUTE_WRITECOPY = ProtXwc;

        [StructLayout(LayoutKind.Sequential)]
        public struct MEMORY_BASIC_INFORMATION
        {
            public IntPtr BaseAddress;
            public IntPtr AllocationBase;
            public uint AllocationProtect;
            public IntPtr RegionSize;
            public uint State;
            public uint Protect;
            public uint Type;
        }

        // CloseHandle stays here; process-inspection APIs go through NativeResolver
        // (plain [DllImport] - no GetProcAddress hiding; see NativeResolver remarks).

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessTimes(IntPtr process, out long creation, out long exit, out long kernel, out long user);

        internal static bool TryGetCreationTime(IntPtr process, out long creation)
            => GetProcessTimes(process, out creation, out _, out _, out _) && creation > 0;

        /// <summary>
        /// Games and anti-cheat processes used to be exempt from every memory-reading monitor, by name or by a folder
        /// substring. A standard user can create such a folder (for example C:\Riot Games\) or choose such a name, so the
        /// exemption doubled as a way to hide, and games are now scanned like any other process.
        ///
        /// The cost is known: some Denuvo-protected titles exit when another process opens them with PROCESS_VM_READ.
        /// Like the other detection switches this one is compiled in, not read from disk, so a planted file cannot
        /// flip it. To restore the old exemption set it to true and rebuild.
        /// </summary>
        internal static readonly bool SkipGameProcesses = false;

        /// <summary>
        /// True for a game or anti-cheat workload by the old name-or-folder test. Callers that MUTATE a process (unload a
        /// module, for example) keep refusing these; scanning does not use this.
        /// </summary>
        internal static bool IsGameWorkload(int pid, string? imagePath = null) =>
            SecurityValidation.IsGameOrAntiCheatProcess(pid, imagePath);

        public static bool CanInspect(int pid, string? imagePath = null)
        {
            if (pid <= 4) return false;
            if (SkipGameProcesses && SecurityValidation.IsGameOrAntiCheatProcess(pid, imagePath))
                return false;
            imagePath ??= SecurityValidation.GetProcessImagePath(pid);
            // Fail closed: an unresolved path (protected process, startup race) is not read.
            if (string.IsNullOrEmpty(imagePath))
                return false;
            if (SelfPathGuard.IsInstalledNanoAvBinary(imagePath)) return false;
            return !(SkipGameProcesses && SecurityValidation.IsGameOrAntiCheatPath(imagePath));
        }

        public static IntPtr OpenRemoteHandle(uint access, int pid)
        {
            // Central gate: never grant VM_READ to game / unresolved PIDs.
            if ((access & AccessVmRead) != 0 && !CanInspect(pid))
                return IntPtr.Zero;
            return NativeResolver.OpenProcess(access, false, pid);
        }

        public static bool CopyRemote(IntPtr hProcess, IntPtr address, byte[] buffer, out int bytesRead)
        {
            bytesRead = 0;
            if (hProcess == IntPtr.Zero) return false;
            return NativeResolver.ReadProcessMemory(hProcess, address, buffer, buffer.Length, out bytesRead);
        }

        public static int QueryRemoteRegion(IntPtr hProcess, IntPtr address, out MEMORY_BASIC_INFORMATION mbi)
        {
            mbi = default;
            if (hProcess == IntPtr.Zero) return 0;
            return NativeResolver.VirtualQueryEx(hProcess, address, out mbi, Marshal.SizeOf<MEMORY_BASIC_INFORMATION>());
        }

        public static bool IsExecutableProtection(uint protect) =>
            protect is ProtX or ProtRX or ProtRWX or ProtXwc;

        public static bool LooksLikeMzPe(int processId, IntPtr address)
        {
            if (!CanInspect(processId) || address == IntPtr.Zero) return false;
            var buf = new byte[2];
            IntPtr h = OpenRemoteHandle(AccessQuery | AccessVmRead, processId);
            if (h == IntPtr.Zero) return false;
            try
            {
                if (!CopyRemote(h, address, buf, out int n) || n < 2) return false;
                return buf[0] == (byte)'M' && buf[1] == (byte)'Z';
            }
            catch { return false; }
            finally { CloseHandle(h); }
        }

        internal static bool HasPeHeaders(byte[] bytes, int count)
        {
            if (count < 64 || count > bytes.Length || bytes[0] != 'M' || bytes[1] != 'Z') return false;
            int pe = BitConverter.ToInt32(bytes, 0x3c);
            if (pe < 64 || pe > count - 24 || BitConverter.ToUInt32(bytes, pe) != 0x00004550) return false;
            ushort machine = BitConverter.ToUInt16(bytes, pe + 4);
            ushort sections = BitConverter.ToUInt16(bytes, pe + 6);
            ushort optionalSize = BitConverter.ToUInt16(bytes, pe + 20);
            if (sections == 0 || sections > 96 || optionalSize < 64 || optionalSize > count - pe - 24) return false;
            ushort magic = BitConverter.ToUInt16(bytes, pe + 24);
            return ((machine == 0x14c && magic == 0x10b) || (machine == 0x8664 && magic == 0x20b)) &&
                BitConverter.ToUInt32(bytes, pe + 24 + 56) > 0;
        }

        internal static bool LooksLikePePayload(IntPtr handle, IntPtr address)
        {
            var header = new byte[4096];
            return CopyRemote(handle, address, header, out int count) && HasPeHeaders(header, count);
        }

        public static int QuerySystemInfo(int infoClass, IntPtr buffer, int size, out int returnLength)
        {
            return NativeResolver.NtQuerySystemInformation(infoClass, buffer, size, out returnLength);
        }

        public static bool DupHandle(IntPtr srcProc, IntPtr src, IntPtr dstProc, out IntPtr dst, int access, bool inherit, int options)
        {
            return NativeResolver.DuplicateHandle(srcProc, src, dstProc, out dst, access, inherit, options);
        }

        /// <summary>
        /// Enumerates every mapped module (native + WOW64) of <paramref name="pid"/>.
        ///
        /// Process.Modules is backed by the Toolhelp/PSAPI default filter and, from a 64-bit
        /// host, silently returns an empty or partial list for a 32-bit (WOW64) target - which
        /// hid injected 32-bit modules from the unload/quarantine engine. We now always run the
        /// PSAPI EnumProcessModulesEx(LIST_MODULES_ALL) path (native + WOW64 in one pass) and
        /// merge it with the managed list, deduped by module base address. Enumeration failures
        /// are logged rather than swallowed so coverage holes are visible.
        /// </summary>
        public static List<(string Name, string Path, IntPtr Base, int Size)> EnumModules(int pid)
        {
            var byBase = new Dictionary<IntPtr, (string Name, string Path, IntPtr Base, int Size)>();

            if (!CanInspect(pid))
            {
                MappedModuleCache.Replace(pid, new List<(string, string, IntPtr, int)>());
                return new List<(string, string, IntPtr, int)>();
            }

            // 1) Managed snapshot. Cheap and works for same-bitness targets. May throw or
            //    return a short list for cross-bitness targets - that is exactly the gap the
            //    native pass below closes.
            try
            {
                using var proc = System.Diagnostics.Process.GetProcessById(pid);
                foreach (System.Diagnostics.ProcessModule mod in proc.Modules)
                {
                    var entry = (
                        mod.ModuleName ?? "",
                        mod.FileName ?? "",
                        mod.BaseAddress,
                        mod.ModuleMemorySize);
                    byBase[mod.BaseAddress] = entry;
                }
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine(
                    $"[NativeProcessMemory] Process.Modules failed for PID {pid} (expected for cross-bitness targets; native pass follows): {ex.Message}");
            }

            // 2) Native LIST_MODULES_ALL pass. This is the authoritative enumeration and the
            //    only one that reliably sees 32-bit modules from a 64-bit host.
            EnumModulesNative(pid, byBase);

            var list = new List<(string, string, IntPtr, int)>(byBase.Count);
            foreach (var kv in byBase) list.Add(kv.Value);

            MappedModuleCache.Replace(pid, list);
            return list;
        }

        /// <summary>
        /// PSAPI EnumProcessModulesEx(LIST_MODULES_ALL). Merges into <paramref name="byBase"/>,
        /// keyed by module base address so it does not double-count entries the managed pass
        /// already found. Requires PROCESS_QUERY_INFORMATION | PROCESS_VM_READ.
        /// </summary>
        private static void EnumModulesNative(int pid,
            Dictionary<IntPtr, (string Name, string Path, IntPtr Base, int Size)> byBase)
        {
            IntPtr h = OpenRemoteHandle(AccessQuery | AccessVmRead, pid);
            if (h == IntPtr.Zero)
            {
                System.Diagnostics.Debug.WriteLine(
                    $"[NativeProcessMemory] EnumModulesNative: could not open PID {pid} for module enumeration (err {Marshal.GetLastWin32Error()}).");
                return;
            }

            try
            {
                // Size probe: first call reports the bytes needed for the full handle array.
                if (!NativeResolver.EnumProcessModulesEx(h, Array.Empty<IntPtr>(), 0,
                        out int needed, NativeResolver.LIST_MODULES_ALL) && needed <= 0)
                {
                    System.Diagnostics.Debug.WriteLine(
                        $"[NativeProcessMemory] EnumProcessModulesEx size probe failed for PID {pid} (err {Marshal.GetLastWin32Error()}).");
                    return;
                }

                if (needed <= 0) return;
                int count = needed / IntPtr.Size;
                // Loop until the array is large enough (module set can grow between calls).
                IntPtr[] handles = new IntPtr[count];
                if (!NativeResolver.EnumProcessModulesEx(h, handles, needed, out int needed2,
                        NativeResolver.LIST_MODULES_ALL))
                {
                    System.Diagnostics.Debug.WriteLine(
                        $"[NativeProcessMemory] EnumProcessModulesEx fill failed for PID {pid} (err {Marshal.GetLastWin32Error()}).");
                    return;
                }
                if (needed2 < needed) count = needed2 / IntPtr.Size;

                var nameSb = new System.Text.StringBuilder(260);
                var pathSb = new System.Text.StringBuilder(1024);

                for (int i = 0; i < count && i < handles.Length; i++)
                {
                    IntPtr hMod = handles[i];
                    if (hMod == IntPtr.Zero) continue;

                    IntPtr baseAddr = hMod; // module handle == base address in the target
                    if (byBase.ContainsKey(baseAddr)) continue; // managed pass already had it

                    string path = "";
                    pathSb.Clear();
                    int pn = NativeResolver.GetModuleFileNameExW(h, hMod, pathSb, pathSb.Capacity);
                    if (pn > 0) path = pathSb.ToString();

                    string name = "";
                    nameSb.Clear();
                    int nn = NativeResolver.GetModuleBaseNameW(h, hMod, nameSb, nameSb.Capacity);
                    if (nn > 0) name = nameSb.ToString();
                    else if (path.Length > 0) name = System.IO.Path.GetFileName(path);

                    int size = 0;
                    if (NativeResolver.GetModuleInformation(h, hMod,
                            out NativeResolver.MODULEINFO mi, Marshal.SizeOf<NativeResolver.MODULEINFO>()))
                    {
                        size = (int)Math.Min(mi.SizeOfImage, int.MaxValue);
                        baseAddr = mi.lpBaseOfDll != IntPtr.Zero ? mi.lpBaseOfDll : hMod;
                    }

                    if (byBase.ContainsKey(baseAddr)) continue;
                    byBase[baseAddr] = (name, path, baseAddr, size);
                }
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine(
                    $"[NativeProcessMemory] EnumModulesNative failed for PID {pid}: {ex.Message}");
            }
            finally
            {
                CloseHandle(h);
            }
        }

        // ---------------------------------------------------------------------------------
        // In-memory module unload (restored; see CHANGELOG 0.9.6 / 1.3.7 / 2.3.3 and
        // docs/constraints.md "Module identity unload is permanent").
        //
        // 1. FreeLibrary is queued as an APC on the target's threads (no CreateRemoteThread).
        //    Queued on several threads so the first alertable one runs it, and so a module that
        //    pinned itself with extra LoadLibrary references is released.
        // 2. The image mapping is polled; when it is gone the module is unloaded.
        // 3. If FreeLibrary cannot be verified (no alertable thread, cross-bitness target,
        //    manually mapped or loader-pinned module), EXECUTE is stripped from the module's
        //    image pages so its code cannot run. A thread still inside it faults, which can end
        //    the process; that is the same outcome as the containment fallback.
        // ---------------------------------------------------------------------------------

        public enum ModuleUnloadOutcome { NotAttempted, Unloaded, Neutered, Failed }

        private const uint AccessVmOperation = 0x0008;
        private const uint ThreadSetContext = 0x0010;
        private const uint PageReadonly = 0x02;
        private const uint PageGuardMask = 0xFF;
        private const int MaxApcThreads = 64;
        private const int UnloadPollIntervalMs = 10;
        private const int UnloadPollsPerRound = 20;
        private const int UnloadRounds = 2;
        private const int MaxRegionsPerModule = 4096;

        /// <summary>
        /// Removes the module mapped at <paramref name="moduleBase"/> from process <paramref name="pid"/>
        /// without terminating the process. Returns what was verified, never what was assumed.
        /// </summary>
        internal static async Task<ModuleUnloadOutcome> TryUnloadModuleAsync(
            int pid, IntPtr moduleBase, long moduleSize, CancellationToken ct = default)
        {
            if (pid <= 4 || moduleBase == IntPtr.Zero || pid == System.Net48Environment.ProcessId)
                return ModuleUnloadOutcome.NotAttempted;
            string? image = SecurityValidation.GetProcessImagePath(pid);
            // Same mutation gate as the rest of DllUnloadEngine: unresolved / game hosts are not touched.
            if (!CanInspect(pid, image) || IsGameWorkload(pid, image))
                return ModuleUnloadOutcome.NotAttempted;

            IntPtr h = OpenRemoteHandle(AccessQuery | AccessVmRead | AccessVmOperation, pid);
            if (h == IntPtr.Zero)
                return ModuleUnloadOutcome.Failed;
            try
            {
                if (!IsImageMappedAt(h, moduleBase))
                    return ModuleUnloadOutcome.Unloaded;

                IntPtr freeLibrary = SameBitnessAsSelf(h) ? ResolveLocalFreeLibrary() : IntPtr.Zero;
                if (freeLibrary != IntPtr.Zero)
                {
                    // Round 2 covers the ETW ImageLoad race: the image is mapped before the loader
                    // has linked it, so the first FreeLibrary can find no loader entry.
                    for (int round = 0; round < UnloadRounds; round++)
                    {
                        if (QueueFreeLibraryApcs(pid, freeLibrary, moduleBase) == 0)
                            break;
                        for (int i = 0; i < UnloadPollsPerRound; i++)
                        {
                            await Task.Delay(UnloadPollIntervalMs, ct).ConfigureAwait(false);
                            if (!IsImageMappedAt(h, moduleBase))
                                return ModuleUnloadOutcome.Unloaded;
                        }
                    }
                }

                return StripModuleExecute(h, moduleBase, moduleSize)
                    ? ModuleUnloadOutcome.Neutered
                    : ModuleUnloadOutcome.Failed;
            }
            finally
            {
                CloseHandle(h);
            }
        }

        /// <summary>True while an image section is still mapped with its allocation base at <paramref name="moduleBase"/>.
        /// A failed query is treated as still mapped (fail closed: no false "unloaded" receipt).</summary>
        internal static bool IsImageMappedAt(IntPtr h, IntPtr moduleBase)
        {
            if (QueryRemoteRegion(h, moduleBase, out var mbi) == 0)
                return true;
            return mbi.State == StateCommit && mbi.Type == TypeImage && mbi.AllocationBase == moduleBase;
        }

        private static bool SameBitnessAsSelf(IntPtr target)
        {
            if (!NativeResolver.IsWow64Process(target, out bool targetWow)) return false;
            if (!NativeResolver.IsWow64Process(NativeResolver.GetCurrentProcess(), out bool selfWow)) return false;
            return targetWow == selfWow;
        }

        /// <summary>kernel32 is mapped at the same address in every process of the same bitness for the
        /// current boot, so the local FreeLibrary address is valid in the target.
        /// GetProcAddress is used for this one fixed name only; NativeResolver stays plain [DllImport]
        /// (v2.3.8 AV policy, NativeResolverCompletenessTests).</summary>
        private static IntPtr ResolveLocalFreeLibrary()
        {
            IntPtr k32 = GetModuleHandleW("kernel32.dll");
            return k32 == IntPtr.Zero ? IntPtr.Zero : GetProcAddress(k32, "FreeLibrary");
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr GetModuleHandleW(string lpModuleName);

        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

        private static int QueueFreeLibraryApcs(int pid, IntPtr freeLibrary, IntPtr moduleBase)
        {
            int queued = 0;
            try
            {
                using var proc = System.Diagnostics.Process.GetProcessById(pid);
                foreach (System.Diagnostics.ProcessThread thread in proc.Threads)
                {
                    if (queued >= MaxApcThreads) break;
                    IntPtr ht = NativeResolver.OpenThread(ThreadSetContext, false, thread.Id);
                    if (ht == IntPtr.Zero) continue;
                    try
                    {
                        if (NativeResolver.QueueUserAPC(freeLibrary, ht, moduleBase) != 0)
                            queued++;
                    }
                    finally
                    {
                        CloseHandle(ht);
                    }
                }
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                System.Diagnostics.Debug.WriteLine(
                    $"[NativeProcessMemory] QueueFreeLibraryApcs: PID {pid} threads unavailable: {ex.Message}");
            }
            return queued;
        }

        /// <summary>
        /// Marks every executable region of the image at <paramref name="moduleBase"/> PAGE_READONLY and
        /// verifies it. True only when at least one region belongs to the image and none stays executable.
        /// </summary>
        internal static bool StripModuleExecute(IntPtr h, IntPtr moduleBase, long moduleSize)
        {
            long start = moduleBase.ToInt64();
            long end = moduleSize > 0 ? start + moduleSize : long.MaxValue;
            long addr = start;
            int regions = 0;
            bool allNonExec = true;
            for (int i = 0; i < MaxRegionsPerModule && addr < end; i++)
            {
                if (QueryRemoteRegion(h, new IntPtr(addr), out var mbi) == 0) break;
                if (mbi.AllocationBase != moduleBase || mbi.Type != TypeImage) break;
                long size = mbi.RegionSize.ToInt64();
                if (size <= 0) break;
                regions++;
                if (mbi.State == StateCommit && IsExecutableProtection(mbi.Protect & PageGuardMask))
                {
                    bool ok = NativeResolver.VirtualProtectEx(h, mbi.BaseAddress, new UIntPtr((ulong)size), PageReadonly, out _);
                    if (!ok || QueryRemoteRegion(h, mbi.BaseAddress, out var after) == 0 ||
                        IsExecutableProtection(after.Protect & PageGuardMask))
                        allNonExec = false;
                }
                addr = mbi.BaseAddress.ToInt64() + size;
            }
            return regions > 0 && allNonExec;
        }
    }

    /// <summary>
    /// Image ranges from the one-shot EnumModules baseline + ETW ImageLoad.
    /// EtwThreatIntelMonitor must not EnumModules every 5s.
    /// </summary>
    internal static class MappedModuleCache
    {
        private static readonly System.Collections.Concurrent.ConcurrentDictionary<int, List<(ulong Base, ulong End)>> Ranges = new();

        public static void Replace(int pid, List<(string Name, string Path, IntPtr Base, int Size)> modules)
        {
            var list = new List<(ulong, ulong)>(modules.Count);
            foreach (var m in modules)
            {
                if (m.Base == IntPtr.Zero) continue;
                ulong b = (ulong)m.Base;
                list.Add((b, b + (ulong)Math.Max(m.Size, 1)));
            }
            Ranges[pid] = list;
        }

        public static void Add(int pid, ulong imageBase, ulong imageSize)
        {
            if (imageBase == 0) return;
            var list = Ranges.GetOrAdd(pid, _ => new List<(ulong, ulong)>());
            lock (list)
            {
                // Dedupe on base address: the same image reloaded at the same base is one range.
                for (int i = 0; i < list.Count; i++)
                    if (list[i].Base == imageBase)
                    {
                        list[i] = (imageBase, imageBase + Math.Max(imageSize, 1UL));
                        return;
                    }

                // Per-PID cap. Long-lived hosts that load/unload modules (no unload handling here)
                // otherwise grew this list without bound. Drop the oldest ranges.
                if (list.Count >= MaxRangesPerPid)
                    list.RemoveRange(0, MaxRangesPerPid / 4);

                list.Add((imageBase, imageBase + Math.Max(imageSize, 1UL)));
            }
        }

        private const int MaxRangesPerPid = 4096;

        public static List<(ulong Base, ulong End)> Get(int pid)
        {
            if (!Ranges.TryGetValue(pid, out var list) || list == null)
                return new List<(ulong, ulong)>();
            lock (list)
                return new List<(ulong, ulong)>(list);
        }

        /// <summary>Evict a PID on ProcessStop so dead entries don't accumulate.</summary>
        public static void Remove(int pid) => Ranges.TryRemove(pid, out _);
    }
}
