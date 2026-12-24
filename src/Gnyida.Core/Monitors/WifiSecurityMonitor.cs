// Network Integrity Monitor Group - ARP spoof detection, DNS validation, public IP monitoring, WiFi security, and phantom device detection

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

    // 
    // WiFi Security Monitor - detects open/WEP networks
    // 
    public sealed class WifiSecurityMonitor : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<WifiSecurityMonitor> _logger;
        private readonly HashSet<string> _alertedProfiles = new(StringComparer.OrdinalIgnoreCase);
        private readonly List<DateTimeOffset> _disconnectHistory = new();
        private string? _baselineBssid;
        private string? _baselineSsid;

        private const int DeauthThreshold = 4;         // 4+ disconnects in window = deauth flood
        private static readonly TimeSpan DeauthWindow = TimeSpan.FromMinutes(2);

        public WifiSecurityMonitor(DetectionEngine de, ILogger<WifiSecurityMonitor> l) { _detectionEngine = de; _logger = l; }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[WifiSecurityMonitor] Started");

            // Capture initial SSID/BSSID baseline
            var initial = GetCurrentWifiState();
            _baselineSsid = initial.ssid;
            _baselineBssid = initial.bssid;

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(15000, ct); // 15s scan interval

                    var current = GetCurrentWifiState();

                    // === Check 1: Deauth flood detection ===
                    // If we were connected and now disconnected, record it
                    if (_baselineSsid != null && current.ssid == null)
                    {
                        _disconnectHistory.Add(DateTimeOffset.UtcNow);

                        // Prune old disconnects
                        var cutoff = DateTimeOffset.UtcNow - DeauthWindow;
                        _disconnectHistory.RemoveAll(t => t < cutoff);

                        if (_disconnectHistory.Count >= DeauthThreshold)
                        {
                            await _detectionEngine.EmitAsync(new DetectionEvent
                            {
                                RuleName = "WiFi Security: Deauthentication Flood Detected",
                                Evidence = $"Wi-Fi disconnected {_disconnectHistory.Count} times in {DeauthWindow.TotalMinutes} minutes (SSID: '{_baselineSsid}')",
                                Reasoning = "Repeated Wi-Fi disconnections in rapid succession indicate a deauthentication flood attack. " +
                                            "Attackers send forged deauth frames to force clients off the network, often as a precursor " +
                                            "to evil twin AP deployment or WPA handshake capture.",
                                Confidence = 0.85, Tier = DetectionTier.Tier1Behavioral,
                                AuthorizedResponse = ResponseAction.LogOnly,
                                ProcessName = "SYSTEM", ProcessId = 0,
                                Metadata = new Dictionary<string, string>
                                {
                                    ["SSID"] = _baselineSsid ?? "",
                                    ["DisconnectCount"] = _disconnectHistory.Count.ToString(),
                                    // Deauth flood and evil-twin BSSID change are intentionally
                                    // DISTINCT observations (the two-step evil-twin sequence), so
                                    // they carry different keys and remain independent vectors.
                                    [BehavioralCorrelationEngine.ObservationKeyMeta] = $"wifi-deauth:{_baselineSsid}"
                                }
                            });
                            _disconnectHistory.Clear(); // Reset after alert
                            _ = ToggleWifiAdapterAsync(ct);
                        }
                    }

                    // === Check 2: BSSID change on same SSID (evil twin) ===
                    if (current.ssid != null && current.bssid != null &&
                        current.ssid == _baselineSsid && _baselineBssid != null &&
                        current.bssid != _baselineBssid)
                    {
                        await _detectionEngine.EmitAsync(new DetectionEvent
                        {
                            RuleName = "WiFi Security: BSSID Changed (Possible Evil Twin)",
                            Evidence = $"BSSID changed from {_baselineBssid} to {current.bssid} while SSID remains '{current.ssid}'",
                            Reasoning = "The access point's hardware address (BSSID) changed while connected to the same SSID. " +
                                        "This can indicate an evil twin attack where the attacker creates a fake AP with the same name, " +
                                        "or a legitimate roaming event between APs. Correlate with deauth events.",
                            Confidence = 0.60, Tier = DetectionTier.Tier2Indicator,
                            AuthorizedResponse = ResponseAction.LogOnly,
                            ProcessName = "SYSTEM", ProcessId = 0,
                            Metadata = new Dictionary<string, string>
                            {
                                ["SSID"] = current.ssid,
                                ["OldBSSID"] = _baselineBssid,
                                ["NewBSSID"] = current.bssid,
                                // Distinct root observation from the deauth flood (the AP identity
                                // change itself), so the two-step evil-twin sequence still counts
                                // as two independent vectors.
                                [BehavioralCorrelationEngine.ObservationKeyMeta] = $"wifi-bssid:{current.bssid}"
                            }
                        });
                        _baselineBssid = current.bssid;
                    }

                    // === Check 3: Encryption downgrade ===
                    if (current.ssid != null && current.auth != null)
                    {
                        bool isInsecure = current.auth.Contains("Open") ||
                                          current.auth.Contains("WEP");
                        if (isInsecure && !_alertedProfiles.Contains(current.ssid))
                        {
                            _alertedProfiles.Add(current.ssid);
                            await _detectionEngine.EmitAsync(new DetectionEvent
                            {
                                RuleName = "WiFi Security: Insecure/Open Network Connected",
                                Evidence = $"Connected to '{current.ssid}' with authentication: {current.auth}",
                                Reasoning = "System is connected to a Wi-Fi network with weak or no encryption. " +
                                            "Open and WEP networks allow trivial traffic interception. If this was previously " +
                                            "a WPA2 network, it may indicate an encryption downgrade attack.",
                                Confidence = 0.55, Tier = DetectionTier.Tier2Indicator,
                                AuthorizedResponse = ResponseAction.LogOnly,
                                ProcessName = "SYSTEM", ProcessId = 0
                            });
                        }
                    }

                    // === Check 4: Public network profile (registry-based, original check) ===
                    CheckPublicNetworkProfiles();

                    // Update baseline
                    if (current.ssid != null)
                    {
                        _baselineSsid = current.ssid;
                        if (current.bssid != null) _baselineBssid = current.bssid;
                    }
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[WifiSecurityMonitor] Error"); }
            }
        }

        private void CheckPublicNetworkProfiles()
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles");
                if (key == null) return;

                foreach (var profileName in key.GetSubKeyNames())
                {
                    try
                    {
                        using var profile = key.OpenSubKey(profileName);
                        if (profile == null) continue;

                        var name = profile.GetValue("ProfileName")?.ToString();
                        var category = profile.GetValue("Category");

                        if (category is int cat && cat == 0 && !string.IsNullOrEmpty(name))
                        {
                            if (_alertedProfiles.Contains(name!)) continue;
                            _alertedProfiles.Add(name!);

                            _ = _detectionEngine.EmitAsync(new DetectionEvent
                            {
                                RuleName = "WiFi Security: Public/Unsecured Network Connected",
                                Evidence = $"Connected to public network profile: '{name}'",
                                Reasoning = "System is connected to a network categorized as Public, which may lack encryption and be vulnerable to traffic interception.",
                                Confidence = 0.45, Tier = DetectionTier.Tier2Indicator,
                                ProcessName = "SYSTEM", ProcessId = 0
                            });
                        }
                    }
                    catch (Exception ex) { _logger.LogWarning(ex, "[WifiSecurityMonitor] CheckPublicNetworkProfiles failed"); }
                }
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[WifiSecurityMonitor] CheckPublicNetworkProfiles failed"); }
        }

        /// <summary>
        /// Gets current Wi-Fi state from the WLAN interface registry.
        /// Uses the Windows WLAN AutoConfig service state stored in registry.
        /// </summary>
        private static (string? ssid, string? bssid, string? auth) GetCurrentWifiState()
        {
            try
            {
                // Read current wireless connection from the Wlansvc Interfaces registry
                using var key = Registry.LocalMachine.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Services\Wlansvc\Parameters\Interfaces");
                if (key == null) return (null, null, null);

                foreach (var ifGuid in key.GetSubKeyNames())
                {
                    using var ifKey = key.OpenSubKey(ifGuid);
                    if (ifKey == null) continue;

                    // CurrentConnection subkey has SSID and BSSID
                    using var connKey = ifKey.OpenSubKey("CurrentConnection");
                    if (connKey == null) continue;

                    var ssidBytes = connKey.GetValue("SSID") as byte[];
                    var bssidBytes = connKey.GetValue("BSSID") as byte[];
                    var authMode = connKey.GetValue("AuthMode")?.ToString();

                    string? ssid = ssidBytes != null
                        ? System.Text.Encoding.UTF8.GetString(ssidBytes).TrimEnd('\0')
                        : null;
                    string? bssid = bssidBytes != null && bssidBytes.Length >= 6
                        ? BitConverter.ToString(bssidBytes, 0, 6)
                        : null;

                    if (!string.IsNullOrEmpty(ssid))
                        return (ssid, bssid, authMode);
                }
            }
            catch (Exception ex) { BestEffort.Debug(ex, "WifiSecurityMonitor.GetCurrentWifiState()"); }

            // Fallback: check NetworkList for connected interface info
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 &&
                        ni.OperationalStatus == OperationalStatus.Up)
                    {
                        return (ni.Name, null, null); // At least we know we're connected to Wi-Fi
                    }
                }
            }
            catch (Exception ex) { BestEffort.Debug(ex, "WifiSecurityMonitor.GetCurrentWifiState()"); }

            return (null, null, null);
        }

        private async Task ToggleWifiAdapterAsync(CancellationToken ct)
        {
            try
            {
                var wifiInterface = NetworkInterface.GetAllNetworkInterfaces()
                    .FirstOrDefault(ni => ni.NetworkInterfaceType == NetworkInterfaceType.Wireless80211);
                
                if (wifiInterface == null) return;
                
                int ifIndex = wifiInterface.GetIPProperties().GetIPv4Properties().Index;
                _logger.LogInformation("[WifiSecurityMonitor] Deauth flood recovery: Toggling Wi-Fi adapter '{Name}' (Index {Index})", wifiInterface.Name, ifIndex);

                // Use WMI to disable and enable the adapter
                var scope = new ManagementScope(@"root\StandardCimv2");
                scope.Connect();
                var query = new ObjectQuery($"SELECT * FROM MSFT_NetAdapter WHERE InterfaceIndex = {ifIndex}");
                using var searcher = new ManagementObjectSearcher(scope, query);
                foreach (ManagementObject obj in searcher.Get())
                {
                    _logger.LogInformation("[WifiSecurityMonitor] Disabling adapter...");
                    obj.InvokeMethod("Disable", null);
                    await Task.Delay(2000, ct);
                    _logger.LogInformation("[WifiSecurityMonitor] Re-enabling adapter...");
                    obj.InvokeMethod("Enable", null);
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "[WifiSecurityMonitor] Failed to toggle Wi-Fi adapter");
            }
        }
    }
}
