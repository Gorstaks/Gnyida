using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace Gnyida.Core
{
    // 
    // Hardware Security Guard - monitors IOMMU/VT-d, Secure Boot, and BitLocker state
    // Detects disabled hardware security features that enable firmware/DMA attacks
    // 
    public sealed class HardwareSecurityGuard : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly GnyidaConfig _config;
        private readonly ILogger<HardwareSecurityGuard> _logger;
        private readonly ISecurityAuditSource? _auditSource;

        // State-change dedup: these are static posture facts (BitLocker, Secure Boot, etc.) that
        // change rarely. Re-emitting them every 60s bloats the event log with thousands of
        // identical detections. Track the last-observed "bad" state per check and only emit a
        // detection on a transition into the bad state (or the first observation of it). When a
        // condition clears, the flag resets so a later regression re-alerts.
        // true  = currently in the bad/alerting state (already emitted)
        // false/absent = currently good (or not yet observed)
        private readonly System.Collections.Generic.Dictionary<string, bool> _lastBadState = new();

        public HardwareSecurityGuard(DetectionEngine de, GnyidaConfig config, ILogger<HardwareSecurityGuard> l,
            ISecurityAuditSource? auditSource = null)
        {
            _detectionEngine = de; _config = config; _logger = l; _auditSource = auditSource;
        }

        /// <summary>
        /// Returns true only when <paramref name="isBad"/> represents a NEW transition into the
        /// bad state for <paramref name="checkKey"/> (i.e. the caller should emit a detection).
        /// Repeated bad observations return false (suppressed). A good observation clears the
        /// latch so a future regression re-alerts.
        /// </summary>
        private bool ShouldEmit(string checkKey, bool isBad)
        {
            _lastBadState.TryGetValue(checkKey, out bool wasBad);
            _lastBadState[checkKey] = isBad;

            if (isBad && !wasBad)
            {
                return true; // good -> bad (or first-ever bad): alert once
            }
            if (!isBad && wasBad)
            {
                _logger.LogInformation("[HardwareSecurityGuard] {Check} recovered (now healthy)", checkKey);
            }
            return false; // still-bad (suppressed) or still-good (nothing to do)
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[HardwareSecurityGuard] Started");

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(60000, ct);
                    await CheckIommuAsync(ct);
                    await CheckSecureBootAsync();
                    await CheckBitLockerAsync(ct);
                    await CheckProtectionPostureAsync(ct);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[HardwareSecurityGuard] Error"); }
            }
        }

        private async Task CheckIommuAsync(CancellationToken ct)
        {
            try
            {
                bool vbsEnabled = false;
                try
                {
                    using var key = Registry.LocalMachine.OpenSubKey(
                        @"SYSTEM\CurrentControlSet\Control\DeviceGuard");
                    var val = key?.GetValue("EnableVirtualizationBasedSecurity");
                    vbsEnabled = val is int v && v == 1;
                }
                catch (Exception ex) { _logger.LogDebug(ex, "[HardwareSecurityGuard] CheckIommuAsync failed"); }

                bool hypervisorAuto = false;
                try
                {
                    var psi = new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "bcdedit.exe"), "/enum")
                    {
                        CreateNoWindow = true, UseShellExecute = false,
                        RedirectStandardOutput = true
                    };
                    using var proc = Process.Start(psi);
                    if (proc != null)
                    {
                        var output = await BoundedProcess.ReadOutputAsync(proc, 5000, CancellationToken.None);
                        hypervisorAuto = output.Contains("hypervisorlaunchtype")
                            && output.Contains("Auto");
                    }
                }
                catch (Exception ex) { _logger.LogDebug(ex, "[HardwareSecurityGuard] CheckIommuAsync failed"); }

                if (ShouldEmit("IOMMU/VT-d", !vbsEnabled && !hypervisorAuto))
                {
                    await _detectionEngine.EmitAsync(new DetectionEvent
                    {
                        RuleName = "Hardware Security: Virtualization Configuration Needs Review",
                        Evidence = $"VBS registry={vbsEnabled}, hypervisorlaunchtype Auto={hypervisorAuto}",
                        Reasoning = "These configuration observations do not establish runtime VBS, IOMMU/VT-d, DMA or firmware protection. " +
                                    "Missing or unreadable settings may reflect defaults or unavailable data; review actual Windows security status.",
                        Confidence = 0.70, Tier = DetectionTier.Tier2Indicator,
                        AuthorizedResponse = ResponseAction.LogOnly,
                        ProcessName = "SYSTEM", ProcessId = 0
                    });
                }
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[HardwareSecurityGuard] IOMMU check error"); }
        }

        private async Task CheckSecureBootAsync()
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Control\SecureBoot\State");
                var val = key?.GetValue("UEFISecureBootEnabled");
                bool secureBootDisabled = val is int enabled && enabled == 0;
                if (ShouldEmit("SecureBoot", secureBootDisabled))
                {
                    await _detectionEngine.EmitAsync(new DetectionEvent
                    {
                        RuleName = "Hardware Security: Secure Boot Disabled",
                        Evidence = "UEFISecureBootEnabled=0 in registry",
                        Reasoning = "UEFI Secure Boot is disabled, allowing unsigned bootloaders and rootkits " +
                                    "to execute before the OS. Combined with disabled IOMMU, the system has no " +
                                    "hardware-level integrity guarantees.",
                        Confidence = 0.60, Tier = DetectionTier.Tier2Indicator,
                        AuthorizedResponse = ResponseAction.LogOnly,
                        ProcessName = "SYSTEM", ProcessId = 0
                    });
                }
            }
            catch (Exception ex) { _logger.LogWarning(ex, "[HardwareSecurityGuard] CheckSecureBootAsync failed"); }
        }

        private async Task CheckBitLockerAsync(CancellationToken ct)
        {
            try
            {
                bool bitlockerActive = false;

                // Try registry first
                try
                {
                    using var key = Registry.LocalMachine.OpenSubKey(
                        @"SOFTWARE\Microsoft\BitLocker\FixedDrives");
                    if (key != null)
                    {
                        var cDrive = key.GetValue("C:");
                        if (cDrive != null) bitlockerActive = true;
                    }
                }
                catch (Exception ex) { _logger.LogDebug(ex, "[HardwareSecurityGuard] CheckBitLockerAsync failed"); }

                // Fallback: query manage-bde
                if (!bitlockerActive)
                {
                    try
                    {
                        var psi = new ProcessStartInfo(SystemTools.System32("manage-bde.exe"), "-status C:")
                        {
                            CreateNoWindow = true, UseShellExecute = false,
                            RedirectStandardOutput = true
                        };
                        using var proc = Process.Start(psi);
                        if (proc != null)
                        {
                            var output = await BoundedProcess.ReadOutputAsync(proc, 5000, CancellationToken.None);
                            // "Protection Status:    Protection On" or "Fully Encrypted"
                            bitlockerActive = output.Contains("Protection On")
                                || output.Contains("Fully Encrypted");
                        }
                    }
                    catch (Exception ex) { _logger.LogDebug(ex, "[HardwareSecurityGuard] CheckBitLockerAsync failed"); }
                }

                if (ShouldEmit("BitLocker", !bitlockerActive))
                {
                    await _detectionEngine.EmitAsync(new DetectionEvent
                    {
                        RuleName = "Hardware Security: BitLocker Disabled on C:",
                        Evidence = "C: drive does not appear to have BitLocker encryption active",
                        Reasoning = "The system drive is not encrypted with BitLocker. An attacker with physical " +
                                    "access can boot from external media and read/modify all files, extract SAM " +
                                    "hashes, or plant bootkits without any resistance.",
                        Confidence = 0.55, Tier = DetectionTier.Tier2Indicator,
                        AuthorizedResponse = ResponseAction.LogOnly,
                        ProcessName = "SYSTEM", ProcessId = 0
                    });
                }
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[HardwareSecurityGuard] BitLocker check error"); }
        }

        private async Task CheckProtectionPostureAsync(CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            if (_auditSource == null)
            {
                _logger.LogDebug("[HardwareSecurityGuard] Runtime protection source unavailable; enforcement is unknown");
                return;
            }
            foreach (var check in _auditSource.ReadRuntimeChecks(ct).Where(c =>
                c.Name == ProtectionPosture.MemoryIntegrity ||
                c.Name == ProtectionPosture.LsassProtection))
            {
                ct.ThrowIfCancellationRequested();
                if (!ShouldEmit(check.Name, check.State != "ObservedActive")) continue;
                await _detectionEngine.EmitAsync(new DetectionEvent
                {
                    RuleName = "Hardware Security: " + check.Name + " " + check.State,
                    Evidence = check.Observed,
                    Reasoning = check.Detail + " Read-only posture observation; no response authority.",
                    Confidence = 0.45, Tier = DetectionTier.Tier2Indicator,
                    AuthorizedResponse = ResponseAction.LogOnly, SignalType = SignalType.Generic,
                    ProcessName = "SYSTEM", ProcessId = 0,
                    Metadata = new Dictionary<string, string> { ["WeakObserveSeed"] = "true", ["ProtectionState"] = check.State }
                }).ConfigureAwait(false);
            }
        }

    }
}
