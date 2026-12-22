using System;
using System.Threading.Tasks;
using Gnyida.Core;
using Xunit;

namespace Gnyida.Tests
{
    /// <summary>
    /// In-memory module unload (FreeLibrary APC + execute-strip fallback) is the primary DLL response.
    /// These cases pin the guards; the live unload path needs a real target process.
    /// </summary>
    public class ModuleUnloadRestoreTests
    {
        [Theory]
        [InlineData(0)]
        [InlineData(4)]
        public async Task SystemPids_AreNeverTouched(int pid)
        {
            var outcome = await NativeProcessMemory.TryUnloadModuleAsync(pid, new IntPtr(0x10000), 0x1000);
            Assert.Equal(NativeProcessMemory.ModuleUnloadOutcome.NotAttempted, outcome);
        }

        [Fact]
        public async Task SelfProcess_IsNeverTouched()
        {
            var outcome = await NativeProcessMemory.TryUnloadModuleAsync(
                Net48Environment.ProcessId, new IntPtr(0x10000), 0x1000);
            Assert.Equal(NativeProcessMemory.ModuleUnloadOutcome.NotAttempted, outcome);
        }

        [Fact]
        public async Task ZeroBase_IsNotAttempted()
        {
            var outcome = await NativeProcessMemory.TryUnloadModuleAsync(1234, IntPtr.Zero, 0);
            Assert.Equal(NativeProcessMemory.ModuleUnloadOutcome.NotAttempted, outcome);
        }

        [Fact]
        public void UnloadOutcome_IsReportedInSummaryAndReceipt()
        {
            var result = new DllUnloadResult { ProcessId = 1234, ProcessName = "chrome" };
            result.DetectedDlls.Add(@"C:\Users\x\AppData\Local\Temp\evil.dll");
            result.RecordUnloadOutcome(@"C:\Users\x\AppData\Local\Temp\evil.dll",
                NativeProcessMemory.ModuleUnloadOutcome.Unloaded);
            Assert.Contains("Unload=[Unloaded]", result.ContainmentSummary);
            Assert.Contains("UnloadOutcomes", result.CreateContainmentMetadata(@"C:\chrome.exe").Keys);
        }
    }
}
