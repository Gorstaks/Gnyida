// System Integrity Monitor Group - firewall, secure boot, scheduled tasks, TLS certificates, UAC, WMI persistence, and boot integrity

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace Gnyida.Core
{


    // 
    // Windows Update Integrity Monitor - WU tampering + patch posture (v2.1.0)
    // LogOnly only - never force install updates (work-first).
    // 
    public sealed class WindowsUpdateIntegrityMonitor : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<WindowsUpdateIntegrityMonitor> _logger;
        private readonly ToastService? _toast;
        private DateTime _lastPostureAlert = DateTime.MinValue;
        private DateTime _lastKevAlert = DateTime.MinValue;
        private DateTime _lastMissedPtAlert = DateTime.MinValue;

        // State-change dedup for static posture facts (WU disabled, AU policy blocked). These
        // change rarely; re-emitting them on every 10-min cycle bloats the event log. Only emit
        // on a transition into the bad state; reset when the condition clears so it re-alerts later.
        private readonly Dictionary<string, bool> _lastBadState = new();

        public WindowsUpdateIntegrityMonitor(
            DetectionEngine de,
            ILogger<WindowsUpdateIntegrityMonitor> l,
            ToastService? toast = null)
        {
            _detectionEngine = de;
            _logger = l;
            _toast = toast;
        }

        /// <summary>
        /// True only on a new transition into the bad state for <paramref name="checkKey"/>
        /// (caller should emit). Repeated bad observations are suppressed; a good observation
        /// clears the latch so a future regression re-alerts.
        /// </summary>
        private bool ShouldEmit(string checkKey, bool isBad)
        {
            _lastBadState.TryGetValue(checkKey, out bool wasBad);
            _lastBadState[checkKey] = isBad;
            if (isBad && !wasBad) return true;
            if (!isBad && wasBad)
                _logger.LogInformation("[WindowsUpdateIntegrityMonitor] {Check} recovered (now healthy)", checkKey);
            return false;
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[WindowsUpdateIntegrityMonitor] Started - service + policy + posture");

            // First posture check after 2 minutes (avoid boot noise)
            try { await Task.Delay(TimeSpan.FromMinutes(2), ct); } catch (OperationCanceledException) { return; }

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await CheckWuServiceDisabledAsync().ConfigureAwait(false);
                    await CheckAuPolicyAsync().ConfigureAwait(false);
                    await CheckPostureStaleAsync().ConfigureAwait(false);
                    await CheckKevPatchAsync().ConfigureAwait(false);
                    await CheckMissedPatchTuesdayAsync().ConfigureAwait(false);

                    await Task.Delay(TimeSpan.FromMinutes(10), ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[WindowsUpdateIntegrityMonitor] Error"); }
            }
        }

        private async Task CheckWuServiceDisabledAsync()
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\wuauserv");
                var startVal = key?.GetValue("Start");
                bool wuDisabled = startVal is int start && start == 4; // Disabled
                if (ShouldEmit("WUServiceDisabled", wuDisabled))
                {
                    await _detectionEngine.EmitAsync(new DetectionEvent
                    {
                        RuleName = "Tampering: Windows Update Service Disabled",
                        Evidence = "wuauserv service Start value is 4 (Disabled)",
                        Reasoning = "Windows Update disabled - blocks security patches (e.g. kernel LPE fixes). Common malware / ransomware technique. Gnyida cannot replace missing OS patches.",
                        Confidence = 0.88,
                        Tier = DetectionTier.Tier2Indicator,
                        AuthorizedResponse = ResponseAction.LogOnly,
                        ProcessName = "SYSTEM",
                        ProcessId = 0,
                        SignalType = SignalType.AntiTamper,
                        Metadata = new Dictionary<string, string> { ["Posture"] = "WUDisabled" }
                    }).ConfigureAwait(false);
                }
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[WindowsUpdateIntegrityMonitor] CheckWuServiceDisabledAsync failed"); }
        }

        private async Task CheckAuPolicyAsync()
        {
            try
            {
                // NoAutoUpdate = 1 or AUOptions = 1 (never check) under WindowsUpdate\AU
                using var au = Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU");
                if (au == null) return;

                var noAuto = au.GetValue("NoAutoUpdate");
                var auOpts = au.GetValue("AUOptions");
                bool blocked = (noAuto is int n && n == 1) || (auOpts is int o && o == 1);
                if (!ShouldEmit("AUPolicyBlocked", blocked)) return;

                await _detectionEngine.EmitAsync(new DetectionEvent
                {
                    RuleName = "Patch Posture: Automatic Updates Policy Blocked",
                    Evidence = $"WindowsUpdate\\AU NoAutoUpdate={noAuto} AUOptions={auOpts}",
                    Reasoning =
                        "Group Policy / registry disables automatic updates. Host may miss critical patches " +
                        "(including actively exploited kernel bugs). LogOnly - operator must remediate policy.",
                    Confidence = 0.80,
                    Tier = DetectionTier.Tier2Indicator,
                    AuthorizedResponse = ResponseAction.LogOnly,
                    ProcessName = "SYSTEM",
                    ProcessId = 0,
                    SignalType = SignalType.AntiTamper,
                    Metadata = new Dictionary<string, string> { ["Posture"] = "AUPolicyBlocked" }
                }).ConfigureAwait(false);
            }
            catch (Exception ex) { _logger.LogWarning(ex, "[WindowsUpdateIntegrityMonitor] CheckAuPolicyAsync failed"); }
        }

        private async Task CheckPostureStaleAsync()
        {
            // Rate-limit posture alerts to once per 24h
            if (DateTime.UtcNow - _lastPostureAlert < TimeSpan.FromHours(24))
                return;

            try
            {
                // Auto Update Detection frequency / last success under WindowsUpdate\UX\Settings
                // Fallback: Wuauserv last start is weak - use DetectionFrequency or Servicing stack
                using var ux = Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings");
                var lastSuccess = ux?.GetValue("LastSuccessfulScanTimeUtc") ??
                                  ux?.GetValue("LastScanTimeUtc");

                // Alternate: CBS package age is expensive; use WU API-free heuristic -
                // if Suspended or Pause feature updates forever
                var pause = ux?.GetValue("PauseFeatureUpdatesStartTime") ??
                            ux?.GetValue("FlightSettingsMaxPauseDays");

                using var wu = Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install");
                var lastInstall = wu?.GetValue("LastSuccessTime") as string;

                bool stale = false;
                string detail = "";
                if (!string.IsNullOrEmpty(lastInstall) &&
                    DateTime.TryParse(lastInstall, out var installDt))
                {
                    var age = DateTime.Now - installDt;
                    if (age > TimeSpan.FromDays(45))
                    {
                        stale = true;
                        detail = $"Last successful update install ~{age.TotalDays:F0} days ago ({lastInstall})";
                    }
                }

                if (!stale) return;

                _lastPostureAlert = DateTime.UtcNow;
                await _detectionEngine.EmitAsync(new DetectionEvent
                {
                    RuleName = "Patch Posture: Security Updates Stale",
                    Evidence = detail,
                    Reasoning =
                        "No successful Windows Update install in >45 days. Kernel and server RCEs " +
                        "(e.g. actively exploited afd.sys LPE) require OS patches Gnyida cannot apply. " +
                        "Install the latest cumulative update. This alert is LogOnly.",
                    Confidence = 0.70,
                    Tier = DetectionTier.Tier2Indicator,
                    AuthorizedResponse = ResponseAction.LogOnly,
                    ProcessName = "SYSTEM",
                    ProcessId = 0,
                    SignalType = SignalType.AntiTamper,
                    Metadata = new Dictionary<string, string> { ["Posture"] = "UpdatesStale" }
                }).ConfigureAwait(false);
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[WindowsUpdateIntegrityMonitor] CheckPostureStaleAsync failed"); }
        }

        private async Task CheckKevPatchAsync()
        {
            if (DateTime.UtcNow - _lastKevAlert < TimeSpan.FromHours(24))
                return;

            try
            {
                using var cv = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
                var buildStr = cv?.GetValue("CurrentBuild") as string ?? cv?.GetValue("CurrentBuildNumber") as string;
                var ubrObj = cv?.GetValue("UBR");
                int.TryParse(buildStr, out var build);
                var ubr = ubrObj is int ui ? ui : (int.TryParse(ubrObj?.ToString(), out var up) ? up : 0);

                DateTime? lastInstall = null;
                using var wu = Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install");
                var lastInstallStr = wu?.GetValue("LastSuccessTime") as string;
                if (!string.IsNullOrEmpty(lastInstallStr) && DateTime.TryParse(lastInstallStr, out var dt))
                    lastInstall = dt;

                var eval = August2026CveHeuristics.EvaluateKevAfdPatch(build, ubr, lastInstall);
                if (!eval.Unpatched) return;

                _lastKevAlert = DateTime.UtcNow;
                await _detectionEngine.EmitAsync(new DetectionEvent
                {
                    RuleName = "Patch Posture: KEV unpatched (CVE-2026-68820)",
                    Evidence = eval.Detail,
                    Reasoning =
                        "CISA KEV: CVE-2026-68820 (afd.sys WinSock LPE, exploited by Lazarus). " +
                        "Gnyida cannot patch the kernel race. Install KB5121003 (Win11 build UBR 9168+) and reboot. " +
                        "LogOnly + toast - never force-patches.",
                    Confidence = eval.HighConfidence ? 0.90 : 0.72,
                    Tier = DetectionTier.Tier2Indicator,
                    AuthorizedResponse = ResponseAction.LogOnly,
                    ProcessName = "SYSTEM",
                    ProcessId = 0,
                    SignalType = SignalType.AntiTamper,
                    Metadata = new Dictionary<string, string>
                    {
                        ["Posture"] = "KevUnpatched",
                        ["CVE"] = eval.CveId,
                        ["KB"] = August2026CveHeuristics.August2026KbWin11,
                    }
                }).ConfigureAwait(false);

                try
                {
                    _toast?.ShowCriticalToast(
                        "Gnyida: Windows KEV unpatched",
                        "CVE-2026-68820 (afd.sys) is exploited in the wild. Install this month's Windows Update and reboot.");
                }
                catch (Exception ex) { _logger.LogDebug(ex, "[WindowsUpdateIntegrityMonitor] CheckKevPatchAsync #1 failed"); }
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[WindowsUpdateIntegrityMonitor] CheckKevPatchAsync #2 failed"); }
        }

        private async Task CheckMissedPatchTuesdayAsync()
        {
            if (DateTime.UtcNow - _lastMissedPtAlert < TimeSpan.FromHours(24))
                return;

            try
            {
                DateTime? lastInstall = null;
                using var wu = Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install");
                var lastInstallStr = wu?.GetValue("LastSuccessTime") as string;
                if (!string.IsNullOrEmpty(lastInstallStr) && DateTime.TryParse(lastInstallStr, out var dt))
                    lastInstall = dt;

                var now = DateTime.Now;
                if (!CveCoverageHeuristics.MissedLatestPatchTuesday(lastInstall, now))
                    return;

                var pt = CveCoverageHeuristics.MostRecentPatchTuesday(now);
                _lastMissedPtAlert = DateTime.UtcNow;
                await _detectionEngine.EmitAsync(new DetectionEvent
                {
                    RuleName = "Patch Posture: Missed Patch Tuesday",
                    Evidence = lastInstall.HasValue
                        ? $"Last successful Windows Update install {lastInstall.Value:yyyy-MM-dd} is before Patch Tuesday {pt:yyyy-MM-dd}."
                        : $"No LastSuccessTime; Patch Tuesday {pt:yyyy-MM-dd} has passed the 7-day grace window.",
                    Reasoning =
                        "Host has not applied the latest monthly cumulative update. New CVEs (kernel EoP, installer EoP, " +
                        "browser RCE) require OS patches Gnyida cannot apply. LogOnly + toast - never force-patches.",
                    Confidence = lastInstall.HasValue ? 0.86 : 0.70,
                    Tier = DetectionTier.Tier2Indicator,
                    AuthorizedResponse = ResponseAction.LogOnly,
                    ProcessName = "SYSTEM",
                    ProcessId = 0,
                    SignalType = SignalType.AntiTamper,
                    Metadata = new Dictionary<string, string>
                    {
                        ["Posture"] = "MissedPatchTuesday",
                        ["PatchTuesday"] = pt.ToString("yyyy-MM-dd"),
                        ["LastInstall"] = lastInstall?.ToString("yyyy-MM-dd") ?? "",
                    }
                }).ConfigureAwait(false);

                try
                {
                    _toast?.ShowCriticalToast(
                        "Gnyida: Windows Update overdue",
                        "This PC missed the latest Patch Tuesday. Install Windows Updates and reboot - Gnyida cannot patch kernel bugs.");
                }
                catch (Exception ex) { _logger.LogDebug(ex, "[WindowsUpdateIntegrityMonitor] CheckMissedPatchTuesdayAsync #1 failed"); }
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[WindowsUpdateIntegrityMonitor] CheckMissedPatchTuesdayAsync #2 failed"); }
        }
    }
}
