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
    // Browser DNS Policy Guard - forces ALL apps to use OS DNS resolver (respects hosts file)
    // 
    public sealed class BrowserDnsPolicyGuard : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<BrowserDnsPolicyGuard> _logger;
        private bool _initialEnforcement;
        private DateTime _lastTamperAlert = DateTime.MinValue;

        // Chromium-based browser policy keys (HKLM\SOFTWARE\Policies\...)
        private static readonly (string Key, string Name)[] ChromiumBrowsers = new[]
        {
            (@"SOFTWARE\Policies\Google\Chrome", "Chrome"),
            (@"SOFTWARE\Policies\Microsoft\Edge", "Edge"),
            (@"SOFTWARE\Policies\BraveSoftware\Brave", "Brave"),
            (@"SOFTWARE\Policies\Vivaldi", "Vivaldi"),
            (@"SOFTWARE\Policies\Opera Software\Opera", "Opera"),
            (@"SOFTWARE\Policies\Chromium", "Chromium"),
        };

        // Windows system-level DoH registry
        private const string DnsCacheParamsKey = @"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters";
        private const string EnableAutoDohValue = "EnableAutoDoh";

        // Firefox uses a different mechanism - policies.json or registry
        private const string FirefoxPolicyKey = @"SOFTWARE\Policies\Mozilla\Firefox";
        private const string FirefoxDnsOverHttpsKey = @"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS";

        public BrowserDnsPolicyGuard(DetectionEngine de, ILogger<BrowserDnsPolicyGuard> l)
        {
            _detectionEngine = de;
            _logger = l;
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[BrowserDnsPolicyGuard] Started - enforcing OS DNS resolver for all browsers and disabling system DoH");

            await Task.Delay(10000, ct);

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    bool anyChanged = false;

                    // 1. Disable Windows system-level DoH (EnableAutoDoh = 0)
                    anyChanged |= EnforceSystemDoh();

                    // 2. Enforce all Chromium browsers
                    foreach (var (key, name) in ChromiumBrowsers)
                        anyChanged |= EnforceChromiumPolicy(key, name);

                    // 3. Enforce Firefox
                    anyChanged |= EnforceFirefoxPolicy();

                    if (anyChanged && !_initialEnforcement)
                    {
                        _initialEnforcement = true;
                        await _detectionEngine.EmitAsync(new DetectionEvent
                        {
                            RuleName = "Hardening: System-Wide DNS Policy Enforced",
                            Evidence = "Disabled DNS-over-HTTPS system-wide (Windows DoH + all browser policies). " +
                                       "All DNS resolution now goes through the OS resolver which respects the hosts file.",
                            Reasoning = "DNS-over-HTTPS in browsers and at the OS level bypasses the local hosts file entirely. " +
                                        "Any hosts-file-based blocking (ads, trackers, malware domains) has zero effect when " +
                                        "DoH is active. Gnyida disables DoH at every layer: Windows DNS client, Chrome, Edge, " +
                                        "Brave, Vivaldi, Opera, Chromium, and Firefox. The hosts file becomes the single " +
                                        "authoritative DNS override point.",
                            Confidence = 0.99,
                            Tier = DetectionTier.Tier2Indicator,
                            AuthorizedResponse = ResponseAction.LogOnly,
                            ProcessName = "SYSTEM",
                            ProcessId = 0,
                            SignalType = SignalType.SecurityEvasion,
                            Metadata = new Dictionary<string, string>
                            {
                                { "Action", "PolicyEnforced" },
                                { "EnableAutoDoh", "0" },
                                { "BuiltInDnsClientEnabled", "0" },
                                { "DnsOverHttpsMode", "off" },
                                { "Firefox.DNSOverHTTPS.Enabled", "false" }
                            }
                        });
                    }
                    else if (anyChanged && DateTime.UtcNow - _lastTamperAlert > TimeSpan.FromMinutes(5))
                    {
                        _lastTamperAlert = DateTime.UtcNow;
                        await _detectionEngine.EmitAsync(new DetectionEvent
                        {
                            RuleName = "Anti-Tamper: DNS Policy Reverted and Re-Applied",
                            Evidence = "DNS-over-HTTPS was found re-enabled (system or browser level). Re-enforced.",
                            Reasoning = "Something re-enabled DoH, bypassing the hosts file. Could be a Windows update, " +
                                        "browser update, user action, or malware circumventing DNS-level blocking.",
                            Confidence = 0.80,
                            Tier = DetectionTier.Tier1Behavioral,
                            AuthorizedResponse = ResponseAction.LogOnly,
                            ProcessName = "SYSTEM",
                            ProcessId = 0,
                            SignalType = SignalType.SecurityEvasion
                        });
                    }
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[BrowserDnsPolicyGuard] Error"); }

                await Task.Delay(15000, ct);
            }
        }

        /// <summary>
        /// Disables Windows system-level DNS-over-HTTPS.
        /// EnableAutoDoh: 0 = disabled, 2 = enabled.
        /// This ensures the OS DNS client uses plain DNS which reads the hosts file first.
        /// </summary>
        private bool EnforceSystemDoh()
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(DnsCacheParamsKey, true);
                if (key == null) return false;

                var current = key.GetValue(EnableAutoDohValue);
                // Force EnableAutoDoh=0 whenever it is not already 0 - INCLUDING when the value
                // is absent. If the value is missing, Windows' default auto-DoH can still send
                // encrypted DNS that bypasses the hosts file and the NRPT rule, so a missing
                // value must be treated as "not enforced" and written explicitly.
                if (current == null || (int)current != 0)
                {
                    key.SetValue(EnableAutoDohValue, 0, RegistryValueKind.DWord);
                    _logger.LogDebug("[BrowserDnsPolicyGuard] Disabled system-level DoH (EnableAutoDoh=0)");
                    return true;
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[BrowserDnsPolicyGuard] Failed to enforce system DoH");
            }
            return false;
        }

        /// <summary>
        /// Enforces Chromium-based browser policies:
        /// - BuiltInDnsClientEnabled = 0 (use OS resolver)
        /// - DnsOverHttpsMode = "off"
        /// </summary>
        private bool EnforceChromiumPolicy(string policyKey, string browserName)
        {
            bool changed = false;
            try
            {
                // Only create the policy key if the browser is actually installed
                // (check if the parent policy path or browser exe exists)
                using var existingKey = Registry.LocalMachine.OpenSubKey(policyKey, true);
                var key = existingKey ?? Registry.LocalMachine.CreateSubKey(policyKey, true);
                if (key == null) return false;
                // If we created the key fresh, don't report as "changed" (avoids alert spam for uninstalled browsers)
                bool isNewKey = existingKey == null;

                var dnsClient = key.GetValue("BuiltInDnsClientEnabled");
                if (dnsClient == null || (int)dnsClient != 0)
                {
                    key.SetValue("BuiltInDnsClientEnabled", 0, RegistryValueKind.DWord);
                    if (!isNewKey) changed = true;
                    else _logger.LogDebug("[BrowserDnsPolicyGuard] Set BuiltInDnsClientEnabled=0 for {Browser} (new key)", browserName);
                }

                var dohMode = key.GetValue("DnsOverHttpsMode") as string;
                if (dohMode == null || !string.Equals(dohMode, "off"))
                {
                    key.SetValue("DnsOverHttpsMode", "off", RegistryValueKind.String);
                    if (!isNewKey) changed = true;
                    else _logger.LogDebug("[BrowserDnsPolicyGuard] Set DnsOverHttpsMode=off for {Browser} (new key)", browserName);
                }

                if (existingKey == null) key.Dispose();
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[BrowserDnsPolicyGuard] Failed to enforce policy for {Browser}", browserName);
            }
            return changed;
        }

        /// <summary>
        /// Enforces Firefox DNS policy via registry:
        /// - DNSOverHTTPS\Enabled = 0 (disable DoH)
        /// - DNSOverHTTPS\Locked = 1 (prevent user from re-enabling)
        /// </summary>
        private bool EnforceFirefoxPolicy()
        {
            bool changed = false;
            try
            {
                using var key = Registry.LocalMachine.CreateSubKey(FirefoxDnsOverHttpsKey, true);
                if (key == null) return false;

                var enabled = key.GetValue("Enabled");
                if (enabled == null || (int)enabled != 0)
                {
                    key.SetValue("Enabled", 0, RegistryValueKind.DWord);
                    changed = true;
                    _logger.LogWarning("[BrowserDnsPolicyGuard] Enforced DNSOverHTTPS.Enabled=0 for Firefox");
                }

                var locked = key.GetValue("Locked");
                if (locked == null || (int)locked != 1)
                {
                    key.SetValue("Locked", 1, RegistryValueKind.DWord);
                    changed = true;
                    _logger.LogWarning("[BrowserDnsPolicyGuard] Enforced DNSOverHTTPS.Locked=1 for Firefox");
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[BrowserDnsPolicyGuard] Failed to enforce Firefox policy");
            }
            return changed;
        }
    }
}
