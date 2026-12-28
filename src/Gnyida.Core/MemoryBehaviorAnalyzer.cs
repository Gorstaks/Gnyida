using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core
{
    /// <summary>
    /// System-wide process integrity (permanent product law - do not disable):
    /// 1. Every mapped module is identity-checked (path + Microsoft signature).
    ///    Foreign modules trigger disk quarantine and reporting via <see cref="DllUnloadEngine"/>
    ///    (constraint: DLL unloaders may remediate without a chain; Tier1, never demoted).
    /// 2. Missing image path -> Tier2 LogOnly.
    /// Games skipped for handle safety only (Denuvo). Module *count* is not a signal.
    /// </summary>
    public sealed class MemoryBehaviorAnalyzer : IDisposable
    {
        private readonly DllUnloadEngine _dllUnloadEngine;
        private readonly ILogger<MemoryBehaviorAnalyzer> _logger;
        private readonly System.Threading.Timer _timer;

        private static readonly TimeSpan ScanInterval = TimeSpan.FromSeconds(5);
        private readonly ScanGate _gate = new();
        internal sealed class ScanGate
        {
            private int _running;
            internal void Run(Action scan)
            {
                if (Interlocked.Exchange(ref _running, 1) != 0) return;
                try { scan(); }
                finally { Volatile.Write(ref _running, 0); }
            }
        }

        public MemoryBehaviorAnalyzer(
            TelemetryFusionEngine fusionEngine,
            DetectionEngine detectionEngine,
            SignerTrustService signerTrust,
            DllUnloadEngine dllUnloadEngine,
            ILogger<MemoryBehaviorAnalyzer> logger)
        {
            _ = fusionEngine;
            _ = detectionEngine;
            _ = signerTrust;
            _dllUnloadEngine = dllUnloadEngine;
            _logger = logger;
            _timer = new System.Threading.Timer(ScanMemory, null, ScanInterval, ScanInterval);
        }

        private void ScanMemory(object? state) => _gate.Run(ScanProcesses);

        private void ScanProcesses()
        {
            var elapsed = Stopwatch.StartNew();
            try
            {
                foreach (var proc in Process.GetProcesses())
                {
                    try
                    {
                        if (proc.Id <= 4) continue;
                        var name = proc.ProcessName;
                        var path = SecurityValidation.GetProcessImagePath(proc.Id);
                        if (!NativeProcessMemory.CanInspect(proc.Id, path))
                            continue;
                        _ = _dllUnloadEngine
                            .CheckAndUnloadAsync(proc.Id, name)
                            .GetAwaiter().GetResult();
                    }
                    catch (System.ComponentModel.Win32Exception ex) { _logger.LogDebug(ex, "[MemoryBehaviorAnalyzer] ScanMemory failed"); }
                    catch (InvalidOperationException ex) { _logger.LogDebug(ex, "[MemoryBehaviorAnalyzer] ScanMemory failed"); }
                    catch (Exception ex) { _logger.LogDebug(ex, "[MemoryBehaviorAnalyzer] ScanMemory failed"); }
                    finally
                    {
                        proc.Dispose();
                    }
                }

                _dllUnloadEngine.PruneStalePidCaches();

            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[MemoryBehaviorAnalyzer] Scan error");
            }
            finally
            {
                if (elapsed.Elapsed >= ScanInterval)
                    _logger.LogWarning("Module scan exceeded its interval ({ElapsedMs} ms)", elapsed.ElapsedMilliseconds);
            }
        }

        public void Dispose() => _timer.Dispose();
    }
}
