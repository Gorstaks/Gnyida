using Gnyida.Core;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Xunit;

namespace Gnyida.Tests;

public class MemoryScanRegressionTests
{
    [Fact]
    public void ScanRunsAgainAfterBaselineAndFailureButNeverOverlaps()
    {
        var gate = new MemoryBehaviorAnalyzer.ScanGate();
        int calls = 0;
        gate.Run(() => { calls++; gate.Run(() => calls += 100); });
        gate.Run(() => calls++);
        Assert.Equal(2, calls);
        Assert.Throws<InvalidOperationException>(() => gate.Run(() => throw new InvalidOperationException()));
        gate.Run(() => calls++);
        Assert.Equal(3, calls);
    }

    [Fact]
    public void RetryAfterBackoff()
    {
        var cache = new DllUnloadEngine.PidModuleCache(5);
        var now = DateTime.UtcNow;
        Assert.True(cache.ShouldInspect("a", now));
        cache.ScheduleRetry("a", now);
        Assert.False(cache.ShouldInspect("A", now));
        Assert.True(cache.ShouldInspect("a", now + DllUnloadEngine.FailedQuarantineBackoff));
    }

    [Fact]
    public void DiskQuarantineCannotProveUnload()
    {
        var result = new DllUnloadResult();
        result.UnverifiedUnloads.Add("a");
        result.RecordFileOutcome("a", DllFileOutcome.Quarantined);
        Assert.False(result.Success);
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr LoadLibrary(string path);
    [DllImport("kernel32.dll")]
    private static extern bool FreeLibrary(IntPtr module);

    [Fact]
    public void ScanDetectsLibraryLoadedAfterBaseline()
    {
        using var host = Process.GetCurrentProcess();
        var loaded = host.Modules.Cast<ProcessModule>().Select(m => m.ModuleName).ToArray();
        var modulePath = new[] { "winmm.dll", "version.dll", "winspool.drv", "cabinet.dll", "lz32.dll" }
            .Where(n => !loaded.Contains(n, StringComparer.OrdinalIgnoreCase))
            .Select(n => Path.Combine(Environment.SystemDirectory, n)).First(File.Exists);
        var gate = new MemoryBehaviorAnalyzer.ScanGate();
        var cache = new DllUnloadEngine.PidModuleCache(1);
        var discovered = new List<string>();
        void Scan() => gate.Run(() =>
        {
            host.Refresh();
            foreach (ProcessModule m in host.Modules)
                if (cache.ShouldInspect(m.FileName, DateTime.UtcNow)) discovered.Add(m.FileName);
        });
        Scan();
        Assert.DoesNotContain(modulePath, discovered, StringComparer.OrdinalIgnoreCase);
        var handle = IntPtr.Zero;
        try
        {
            handle = LoadLibrary(modulePath);
            Assert.NotEqual(IntPtr.Zero, handle);
            Scan();
            Assert.Contains(modulePath, discovered, StringComparer.OrdinalIgnoreCase);
            Assert.False(host.HasExited);
        }
        finally
        {
            if (handle != IntPtr.Zero) FreeLibrary(handle);        }
    }
}