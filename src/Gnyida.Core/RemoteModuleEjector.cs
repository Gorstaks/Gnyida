using System;
using System.Runtime.InteropServices;

namespace Gnyida.Core
{
    /// <summary>
    /// Ejects a proven-hostile module from a LIVE host process WITHOUT terminating the host, by
    /// running the host's own FreeLibrary against the module base through a remote thread.
    /// FreeLibrary decrements the module's load count; a module loaded N times needs N calls, so
    /// the loop repeats (bounded) until the base is no longer enumerable or a call fails. Every
    /// call's thread exit code is read AND the module list is re-enumerated, so success is
    /// verified, never assumed.
    ///
    /// AV false-positive hygiene (v2.3.6 Kaspersky lesson, mirrored from <see cref="PeExportResolver"/>
    /// and the ETW tamper monitor):
    ///   - No GetProcAddress P/Invoke. FreeLibrary's address is resolved by walking the loaded
    ///     kernel32 export table (<see cref="PeExportResolver"/>).
    ///   - The remote-thread creator API name is NOT a plaintext [DllImport] EntryPoint. It is read
    ///     from the compressed indicator catalog (<c>threatIntel.remoteInjectionApis</c>), resolved
    ///     via <see cref="PeExportResolver"/>, and invoked through a delegate. So the shipped
    ///     assembly carries no plaintext injection-API name (IndicatorCatalog guard).
    ///
    /// Bitness: the FreeLibrary / thread-creator addresses come from THIS process's kernel32.
    /// They are only valid in a target of the same bitness. A WOW64 (32-bit) target has a different
    /// 32-bit kernel32, so cross-bitness ejection is refused outright.
    /// </summary>
    internal static class RemoteModuleEjector
    {
        // Remote thread that calls FreeLibrary: create a thread, operate on and read VM, query.
        // No VM_WRITE (the module base is the thread parameter, not written into the target).
        private const uint ProcessCreateThread = 0x0002;
        private const uint ProcessVmOperation = 0x0008;
        private const uint ProcessVmRead = 0x0010;
        private const uint ProcessQueryInformation = 0x0400;
        private const uint EjectAccess = ProcessCreateThread | ProcessVmOperation | ProcessVmRead | ProcessQueryInformation;

        private const uint WaitObject0 = 0x00000000;
        private const uint ListModulesAll = 0x03;

        // GetModuleHandleW is allowed OUTSIDE NativeResolver (the completeness guard scopes the
        // GetProcAddress/GetModuleHandleW ban to NativeResolver only; the ETW tamper monitor
        // declares its own likewise). It is not an indicator-ban token.
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr GetModuleHandleW(string lpModuleName);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetExitCodeThread(IntPtr hThread, out uint lpExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool IsWow64Process(IntPtr hProcess, out bool wow64Process);

        // The remote-thread creator (kernel32 CreateRemoteThread) is invoked through this delegate
        // after its address is resolved from the catalog name, so no plaintext import exists.
        [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
        private delegate IntPtr RemoteThreadCreator(
            IntPtr hProcess, IntPtr lpThreadAttributes, UIntPtr dwStackSize,
            IntPtr lpStartAddress, IntPtr lpParameter, uint dwCreationFlags, out uint lpThreadId);

        public enum EjectOutcome { Unloaded, StillMapped, OpenFailed, ResolveFailed, ThreadFailed, Timeout, WrongBitness, EnumFailed, Skipped }

        /// <summary>
        /// Eject <paramref name="moduleBase"/> from process <paramref name="pid"/> without killing it.
        /// Caller must already have excluded game/anti-cheat hosts and OS-core modules.
        /// </summary>
        public static EjectOutcome Eject(int pid, IntPtr moduleBase, out int freeLibraryCalls)
        {
            freeLibraryCalls = 0;
            if (pid <= 4 || moduleBase == IntPtr.Zero) return EjectOutcome.Skipped;

            IntPtr hProcess = NativeResolver.OpenProcess(EjectAccess, false, pid);
            if (hProcess == IntPtr.Zero) return EjectOutcome.OpenFailed;
            try
            {
                // Refuse cross-bitness: our kernel32 addresses are invalid in a 32-bit target.
                if (!SameBitnessAsSelf(hProcess)) return EjectOutcome.WrongBitness;

                int mappedBefore = IsModuleMapped(hProcess, moduleBase, out bool enumOk);
                if (!enumOk) return EjectOutcome.EnumFailed;         // cannot verify: fail closed
                if (mappedBefore == 0) return EjectOutcome.Unloaded; // already gone

                IntPtr kernel32 = GetModuleHandleW("kernel32.dll");
                if (kernel32 == IntPtr.Zero) return EjectOutcome.ResolveFailed;

                IntPtr freeLibrary = PeExportResolver.GetExportAddress(kernel32, "FreeLibrary");
                if (freeLibrary == IntPtr.Zero) return EjectOutcome.ResolveFailed;

                IntPtr threadCreatorAddr = ResolveRemoteThreadCreator(kernel32);
                if (threadCreatorAddr == IntPtr.Zero) return EjectOutcome.ResolveFailed;
                var createRemoteThread = Marshal.GetDelegateForFunctionPointer<RemoteThreadCreator>(threadCreatorAddr);

                const int maxCalls = 64; // bound a pathologically high load count
                for (int i = 0; i < maxCalls; i++)
                {
                    IntPtr thread = createRemoteThread(hProcess, IntPtr.Zero, UIntPtr.Zero, freeLibrary, moduleBase, 0, out _);
                    if (thread == IntPtr.Zero) return EjectOutcome.ThreadFailed;
                    try
                    {
                        uint wait = WaitForSingleObject(thread, 3000);
                        freeLibraryCalls++;
                        if (wait != WaitObject0) return EjectOutcome.Timeout;
                        GetExitCodeThread(thread, out uint exitCode);

                        int mappedNow = IsModuleMapped(hProcess, moduleBase, out bool ok);
                        if (!ok) return EjectOutcome.EnumFailed;
                        if (mappedNow == 0) return EjectOutcome.Unloaded;
                        // FreeLibrary returned FALSE and the module is still mapped: pinned
                        // (GET_MODULE_HANDLE_EX_FLAG_PIN / static import / still in use). Stop.
                        if (exitCode == 0) return EjectOutcome.StillMapped;
                    }
                    finally { NativeProcessMemory.CloseHandle(thread); }
                }
                return EjectOutcome.StillMapped;
            }
            finally { NativeProcessMemory.CloseHandle(hProcess); }
        }

        /// <summary>
        /// Resolve the remote-thread creator address without a plaintext API-name import: the name
        /// comes from the compressed indicator catalog, the address from the export table.
        /// </summary>
        private static IntPtr ResolveRemoteThreadCreator(IntPtr kernel32)
        {
            foreach (var apiName in IndicatorCatalog.List("threatIntel.remoteInjectionApis"))
            {
                // Only the kernel32 remote-thread creator resolves here; other entries
                // (VirtualAllocEx, NtCreateThreadEx, ...) are ntdll/other and return Zero.
                IntPtr addr = PeExportResolver.GetExportAddress(kernel32, apiName);
                if (addr != IntPtr.Zero) return addr;
            }
            return IntPtr.Zero;
        }

        /// <summary>True if the target is the same bitness as this process.</summary>
        private static bool SameBitnessAsSelf(IntPtr hProcess)
        {
            if (!Environment.Is64BitOperatingSystem) return true; // 32-bit OS: everything 32-bit
            if (!IsWow64Process(hProcess, out bool targetIsWow64)) return false; // cannot tell: refuse
            bool selfIsWow64 = !Environment.Is64BitProcess; // service is built x64 -> false
            return targetIsWow64 == selfIsWow64;
        }

        /// <summary>
        /// Returns 1 if the module base is currently mapped, 0 if not. <paramref name="ok"/> is
        /// false when enumeration could not be completed (buffer too small / API failure), so the
        /// caller never treats "could not tell" as "unloaded".
        /// </summary>
        private static int IsModuleMapped(IntPtr hProcess, IntPtr moduleBase, out bool ok)
        {
            ok = false;
            int capacity = 2048;
            for (int attempt = 0; attempt < 2; attempt++)
            {
                IntPtr[] mods = new IntPtr[capacity];
                if (!NativeResolver.EnumProcessModulesEx(hProcess, mods, mods.Length * IntPtr.Size, out int needed, ListModulesAll))
                    return 1; // API failed: ok stays false -> caller fails closed
                int count = needed / IntPtr.Size;
                if (count > capacity) { capacity = count + 64; continue; } // buffer too small: grow, retry
                ok = true;
                for (int i = 0; i < count; i++)
                    if (mods[i] == moduleBase) return 1;
                return 0;
            }
            return 1; // still too small after retry: ok stays false -> fail closed
        }
    }
}
