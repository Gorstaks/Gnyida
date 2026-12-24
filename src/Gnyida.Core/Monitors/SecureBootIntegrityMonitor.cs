// System Integrity Monitor Group - firewall, secure boot, scheduled tasks, TLS certificates, UAC, WMI persistence, and boot integrity
using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
namespace Gnyida.Core
{
    // 
    // Secure Boot Integrity Monitor - checks Secure Boot state
    // 
    public sealed class SecureBootIntegrityMonitor : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<SecureBootIntegrityMonitor> _logger;
        private bool? _lastDisabled;
        public SecureBootIntegrityMonitor(DetectionEngine de, ILogger<SecureBootIntegrityMonitor> l) { _detectionEngine = de; _logger = l; }
        /// <summary>
        /// Static posture fact: alert when the state transitions into disabled (including the first
        /// observation), not on every poll. A static fact re-alerted every 5 minutes is alarm fatigue,
        /// not signal. Mirrors HardwareSecurityGuard's transition semantics.
        /// </summary>
        internal static bool ShouldAlert(bool? lastDisabled, bool disabled) => disabled && lastDisabled != true;
        /// <summary>The single detection shape this monitor emits. Tier2 / LogOnly: a posture observation, never an attack.</summary>
        internal static DetectionEvent BuildDisabledEvent() => new DetectionEvent
        {
            RuleName = "Secure Boot: Disabled",
            Evidence = "UEFI Secure Boot is disabled on this system",
            Reasoning = "Secure Boot being disabled allows unsigned bootloaders and rootkits to load before the OS.",
            Confidence = 0.50, Tier = DetectionTier.Tier2Indicator,
            ProcessName = "SYSTEM", ProcessId = 0
        };
        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[SecureBootIntegrityMonitor] Started");
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(300000, ct);
                    try
                    {
                        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State");
                        var val = key?.GetValue("UEFISecureBootEnabled");
                        if (val is int enabled)
                        {
                            bool disabled = enabled == 0;
                            if (ShouldAlert(_lastDisabled, disabled))
                                await _detectionEngine.EmitAsync(BuildDisabledEvent());
                            if (_lastDisabled == true && !disabled)
                                _logger.LogInformation("[SecureBootIntegrityMonitor] Secure Boot recovered (now enabled)");
                            _lastDisabled = disabled;
                        }
                    }
                    catch (Exception ex) { _logger.LogDebug(ex, "[SecureBootIntegrityMonitor] ExecuteAsync failed"); }
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[SecureBootIntegrityMonitor] Error"); }
            }
        }
    }
}
