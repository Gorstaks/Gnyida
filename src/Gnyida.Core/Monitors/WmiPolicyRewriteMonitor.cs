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
    // WMI Policy Rewrite Monitor - StdRegProv / provider-host policy overwrite
    // v2.2.8: user Policies hives rewritten via WMI have no autorun. Correlate
    // Kernel-Registry writes from WmiPrvSE/wmiadap/scrcons with HKLM/HKU Policies trees.
    // 
    public sealed class WmiPolicyRewriteMonitor : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<WmiPolicyRewriteMonitor> _logger;
        private string _baselineFingerprint = "";
        private DateTime _lastEmitUtc = DateTime.MinValue;

        public WmiPolicyRewriteMonitor(DetectionEngine de, ILogger<WmiPolicyRewriteMonitor> l)
        {
            _detectionEngine = de;
            _logger = l;
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[WmiPolicyRewriteMonitor] Started - HKLM/HKU Policies attribution");
            _baselineFingerprint = FingerprintPolicyHives();

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(15000, ct);
                    var current = FingerprintPolicyHives();
                    if (string.Equals(current, _baselineFingerprint, StringComparison.Ordinal))
                        continue;

                    _baselineFingerprint = current;
                    await OnPolicyHiveChangedAsync(ct);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[WmiPolicyRewriteMonitor] Error"); }
            }
        }

        private async Task OnPolicyHiveChangedAsync(CancellationToken ct)
        {
            if (DateTime.UtcNow - _lastEmitUtc < TimeSpan.FromSeconds(20))
                return;

            bool wmiHint = WmiHostRegistryHint.TryGetRecent(TimeSpan.FromSeconds(8), out var hintPid, out var hintName);
            bool recentHostile = WmiPersistenceSignals.HostileObservedRecently(TimeSpan.FromMinutes(5));
            if (!wmiHint && !recentHostile)
                return;

            if (WmiPersistenceSignals.IsGnyidaSelfProcess(hintName))
                return;

            int pid = hintPid;
            string procName = string.IsNullOrEmpty(hintName) ? "WmiPrvSE.exe" : hintName;
            if (pid <= 4)
                pid = WmiPersistenceSignals.TryGetLiveWmiHostPid();

            bool chain = wmiHint && recentHostile;
            if (chain)
                WmiPersistenceSignals.MarkHostileObserved();

            _lastEmitUtc = DateTime.UtcNow;
            await _detectionEngine.EmitAsync(new DetectionEvent
            {
                RuleName = chain
                    ? "WMI Persistence + Policy Rewrite"
                    : "WMI Policy Rewrite: Provider Host Wrote Policies",
                Evidence = $"SOFTWARE\\Policies / CurrentVersion\\Policies hive changed. " +
                           $"WriterHint='{procName}' PID={pid} WmiHostRegistryRecent={wmiHint} " +
                           $"HostileSubscriptionRecent={recentHostile}",
                Reasoning = "WMI StdRegProv (hosted in WmiPrvSE.exe / wmiadap.exe / scrcons.exe) can silently " +
                            "overwrite user and machine policy without a .reg file or gpupdate. Combined with a " +
                            "WMI event subscription this is fileless stay-behind plus policy capture.",
                Confidence = chain ? 0.94 : 0.88,
                Tier = DetectionTier.Tier1Behavioral,
                AuthorizedResponse = ResponseAction.LogOnly,
                ProcessName = procName,
                ProcessId = pid,
                SignalType = SignalType.SecurityEvasion,
                // Terminal WmiPersistence: both rule-name branches ("WMI Persistence + Policy
                // Rewrite" and "WMI Policy Rewrite: ...") match WmiPersistence fragments today.
                // Preserves current substring classification.
                Family = TerminalFamily.WmiPersistence,
                Metadata = new Dictionary<string, string>
                {
                    { "WmiHostHint", wmiHint ? "true" : "false" },
                    { "HostileSubscriptionRecent", recentHostile ? "true" : "false" },
                }
            });
        }

        /// <summary>
        /// Compact fingerprint of policy hives (HKLM + interactive HKU SIDs). Bounded.
        /// </summary>
        internal static string FingerprintPolicyHives()
        {
            var sb = new StringBuilder(2048);
            AppendKeyFingerprint(sb, Registry.LocalMachine, @"SOFTWARE\Policies");
            AppendKeyFingerprint(sb, Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies");
            try
            {
                using var users = Registry.Users;
                if (users != null)
                {
                    int sidCount = 0;
                    foreach (var sid in users.GetSubKeyNames())
                    {
                        if (sidCount >= 8) break;
                        if (sid == null || !sid.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
                            continue;
                        if (sid.IndexOf("_Classes", StringComparison.OrdinalIgnoreCase) >= 0)
                            continue;
                        sidCount++;
                        AppendKeyFingerprint(sb, users, sid + @"\SOFTWARE\Policies");
                        AppendKeyFingerprint(sb, users, sid + @"\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies");
                    }
                }
            }
            catch (Exception ex) { BestEffort.Debug(ex, "WmiPolicyRewriteMonitor.FingerprintPolicyHives"); }

            return sb.ToString();
        }

        private static void AppendKeyFingerprint(StringBuilder sb, RegistryKey hive, string path)
        {
            try
            {
                using var key = hive.OpenSubKey(path, false);
                if (key == null) return;
                sb.Append(path).Append('=');
                AppendValuesLimited(sb, key, depth: 0);
                sb.Append(';');
            }
            catch (Exception ex) { BestEffort.Debug(ex, "WmiPolicyRewriteMonitor.AppendKeyFingerprint"); }
        }

        private static void AppendValuesLimited(StringBuilder sb, RegistryKey key, int depth)
        {
            if (depth > 3 || sb.Length > 16000) return;
            try
            {
                foreach (var name in key.GetValueNames())
                {
                    var v = key.GetValue(name);
                    sb.Append(name).Append(':').Append(v).Append('|');
                }
            }
            catch (Exception ex) { BestEffort.Debug(ex, "WmiPolicyRewriteMonitor.AppendValuesLimited #1"); }

            if (depth >= 2) return;
            try
            {
                int n = 0;
                foreach (var sub in key.GetSubKeyNames())
                {
                    if (n++ >= 24 || sb.Length > 16000) break;
                    try
                    {
                        using var child = key.OpenSubKey(sub, false);
                        if (child == null) continue;
                        sb.Append(sub).Append('/');
                        AppendValuesLimited(sb, child, depth + 1);
                    }
                    catch (Exception ex) { BestEffort.Debug(ex, "WmiPolicyRewriteMonitor.AppendValuesLimited #2"); }
                }
            }
            catch (Exception ex) { BestEffort.Debug(ex, "WmiPolicyRewriteMonitor.AppendValuesLimited #3"); }
        }
    }
}
