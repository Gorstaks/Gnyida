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
    // Phantom Device Monitor - detects & blocks unauthorized network devices
    // 
    public sealed class PhantomDeviceMonitor : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly GnyidaConfig _config;
        private readonly JsonlEventLogger _eventLogger;
        private readonly ILogger<PhantomDeviceMonitor> _logger;
        private readonly ConcurrentDictionary<string, NetworkDevice> _knownDevices = new(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, DateTime> _blockedIps = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _trustedIps = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// Returns true if the given IP has been identified and blocked as a phantom/rogue device.
        /// Used by GhostProcessMonitor to escalate ghost processes connecting to blocked devices
        /// from NetworkIsolate to KillProcessTree.
        /// </summary>
        public bool IsBlockedDevice(string ip) => _blockedIps.ContainsKey(ip);

        /// <summary>
        /// Returns true if any phantom device was blocked within the specified time window.
        /// Used by VolumeMountMonitor to correlate new volume mounts with recent phantom device
        /// blocks - the attacker's fallback pattern creates a staging drive after their C2 relay
        /// gets cut off.
        /// </summary>
        public bool HasRecentBlock(TimeSpan window)
        {
            var threshold = DateTime.UtcNow - window;
            return _blockedIps.Values.Any(blockTime => blockTime > threshold);
        }

        /// <summary>
        /// Returns true if the given IP belongs to a device that was detected after startup
        /// (regardless of whether it was blocked). Used for correlation.
        /// </summary>
        public bool IsPhantomDevice(string ip) => _knownDevices.Values.Any(d => d.Ip == ip) && !_trustedIps.Contains(ip);

        private static readonly int[] SuspiciousPorts = { 8008, 8009, 8443, 5555, 5353, 9222, 2323, 4443 };

        private static readonly Dictionary<string, string> OuiLookup = new(StringComparer.OrdinalIgnoreCase)
        {
            // B0-B3-69 is Shenzhen SDMC (set-top / OTT) - NOT Google. In-incident it was
            // spoofed as "Google Chromecast" to pass naive OUI trust. Treat as cast-spoof OUI.
            { "B0-B3-69", "Shenzhen SDMC (cast-spoof OUI)" },
            { "F4-F5-D8", "Google" }, { "54-60-09", "Google" },
            { "A4-77-33", "Google" }, { "30-FD-38", "Google" }, { "48-D6-D5", "Google" },
            { "E8-DE-27", "TP-Link" }, { "50-C7-BF", "TP-Link" },
            { "DC-A6-32", "Raspberry Pi" }, { "B8-27-EB", "Raspberry Pi" }, { "E4-5F-01", "Raspberry Pi" },
            { "00-0C-29", "VMware" }, { "00-50-56", "VMware" },
            { "08-00-27", "VirtualBox" },
        };

        public PhantomDeviceMonitor(
            DetectionEngine de, GnyidaConfig config, JsonlEventLogger logger,
            ILogger<PhantomDeviceMonitor> l)
        {
            _detectionEngine = de; _config = config; _eventLogger = logger; _logger = l;
        }

        [DllImport("iphlpapi.dll")]
        private static extern int GetIpNetTable(IntPtr pIpNetTable, ref int pdwSize, bool bOrder);

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[PhantomDeviceMonitor] Started");

            // Clean up any orphaned firewall rules from previous sessions
            // (service restart leaves Gnyida-Block-PhantomDevice-* rules behind)
            CleanupOrphanedFirewallRules();

            // Always trust the default gateway and local machine IPs - never alert on them
            foreach (var gw in GetDefaultGatewayIps())
                _trustedIps.Add(gw);
            foreach (var localIp in GetLocalIps())
                _trustedIps.Add(localIp);

            var initial = GetArpTable();
            foreach (var dev in initial)
                _knownDevices[dev.Mac] = dev;
            _logger.LogInformation("[PhantomDeviceMonitor] Baseline: {Count} devices, {Trusted} trusted IPs", _knownDevices.Count, _trustedIps.Count);

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(45000, ct);

                    var current = GetArpTable();
                    foreach (var dev in current)
                    {
                        if (dev.Mac == "FF-FF-FF-FF-FF-FF") continue;
                        if (dev.Mac.StartsWith("01-00-5E", StringComparison.Ordinal)) continue;
                        if (dev.Mac.StartsWith("33-33-", StringComparison.Ordinal)) continue;
                        if (_trustedIps.Contains(dev.Ip)) continue;

                        if (!_knownDevices.ContainsKey(dev.Mac))
                        {
                            _knownDevices[dev.Mac] = dev;

                            var manufacturer = LookupManufacturer(dev.Mac);
                            var suspiciousService = await ProbeSuspiciousPorts(dev.Ip, ct);

                            var confidence = 0.75;
                            var tier = DetectionTier.Tier1Behavioral;
                            var reasoning = $"A new network device appeared that was not present at Gnyida startup. Manufacturer: {manufacturer}.";

                            if (suspiciousService != null)
                            {
                                // High-risk ports that always warrant blocking
                                bool isHighRisk = suspiciousService.Contains("ADB") || 
                                                  suspiciousService.Contains("Telnet") || 
                                                  suspiciousService.Contains("DevTools") || 
                                                  suspiciousService.Contains("Pharos");

                                if (isHighRisk)
                                {
                                    confidence = 0.90;
                                }

                                // Cast ports (8008/8009) on a new device: check if any ghost/empty-name
                                // process is actively connecting to this device IP. If yes, this isn't a
                                // Chromecast - it's a C2 relay masquerading as one (PlugX technique).
                                // MitmDefense: also promote cast-spoof OUI (B0-B3-69 / known rogue) without ghost wait.
                                if (!isHighRisk && 
                                    (suspiciousService.Contains("Cast") ||
                                     suspiciousService.Contains("8008")))
                                {
                                    if (HasGhostConnectionTo(dev.Ip))
                                    {
                                        confidence = 0.95;
                                        reasoning += " CORRELATED: Invisible/empty-name process talking to this Cast endpoint " +
                                                     "(planted-cert -> ghost -> fake Chromecast MitM chain).";
                                    }
                                    else if (IsMitmRogueCastDevice(dev.Ip, dev.Mac, manufacturer))
                                    {
                                        confidence = 0.93;
                                        reasoning += " MitmDefense: MAC/OUI matches known cast-spoof / rogue Chromecast IOC " +
                                                     "(e.g. B0-B3-69 SDMC used as fake Google Cast).";
                                    }
                                }

                                reasoning += $" Device has an open {suspiciousService} port, which is commonly used for screen casting, debugging, or remote access.";
                            }
                            else if (IsMitmRogueCastDevice(dev.Ip, dev.Mac, manufacturer))
                            {
                                confidence = 0.90;
                                reasoning += " MitmDefense: device MAC/IP is a known rogue Cast IOC.";
                            }

                            var metadata = new Dictionary<string, string>
                            {
                                ["DeviceIP"] = dev.Ip,
                                ["DeviceMAC"] = dev.Mac,
                                ["Manufacturer"] = manufacturer
                            };
                            if (confidence >= 0.90 && ProductPosture.AllowsMitmDefenseMutations(_config))
                                metadata["MitmDefense"] = "true";

                            await _detectionEngine.EmitAsync(new DetectionEvent
                            {
                                RuleName = confidence >= 0.92
                                    ? "Phantom Device: Fake Chromecast / Rogue Cast Relay"
                                    : "Phantom Device: New Unauthorized Network Device",
                                Evidence = $"New device: IP={dev.Ip}, MAC={dev.Mac}, Manufacturer={manufacturer}{(suspiciousService != null ? $", Open={suspiciousService}" : "")}",
                                Reasoning = reasoning,
                                Confidence = confidence, Tier = tier,
                                AuthorizedResponse = confidence >= 0.90
                                    ? ResponseAction.NetworkIsolate
                                    : ResponseAction.LogOnly,
                                ProcessName = "SYSTEM", ProcessId = 0,
                                SignalType = confidence >= 0.90 ? SignalType.NetworkC2 : SignalType.Generic,
                                Metadata = metadata
                            });

                            // Block under MitmDefense or general inline mutation when high confidence
                            if ((ProductPosture.AllowsMitmDefenseMutations(_config) && confidence >= 0.90) ||
                                (ResponsePolicy.MayPerformInlineHostMutation(_config) && confidence >= 0.85))
                                await BlockDevice(dev.Ip, dev.Mac, manufacturer, suspiciousService);
                        }
                        else
                        {
                            var known = _knownDevices[dev.Mac];
                            if (known.Ip != dev.Ip)
                                _knownDevices[dev.Mac] = dev;
                        }
                    }

                    await CleanupDepartedBlocks(current);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[PhantomDeviceMonitor] Error"); }
            }
        }

        /// <summary>
        /// On startup, removes any firewall rules from a previous session that were left behind
        /// (e.g., after a service restart). Without this, blocked devices stay blocked forever
        /// because the in-memory _blockedIps dictionary is empty on restart.
        /// </summary>
        private void CleanupOrphanedFirewallRules()
        {
            try
            {
                var policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
                if (policyType == null) return;
                dynamic? policy = Activator.CreateInstance(policyType);
                if (policy == null) return;

                var toRemove = new List<string>();
                foreach (dynamic rule in policy.Rules)
                {
                    string name = (string)rule.Name;
                    if (name.StartsWith("Gnyida-Block-PhantomDevice-", StringComparison.Ordinal))
                        toRemove.Add(name);
                }
                foreach (var name in toRemove)
                {
                    try { policy.Rules.Remove(name); } catch (Exception ex) { _logger.LogDebug(ex, "[PhantomDeviceMonitor] CleanupOrphanedFirewallRules failed"); }
                }
                if (toRemove.Count > 0)
                    _logger.LogInformation("[PhantomDeviceMonitor] Cleaned up {Count} orphaned firewall rules from previous session", toRemove.Count);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[PhantomDeviceMonitor] Failed to clean up orphaned firewall rules");
            }
        }

        private async Task BlockDevice(string ip, string mac, string manufacturer, string? suspiciousService)
        {
            try
            {
                if (_blockedIps.ContainsKey(ip)) return;
                var ruleName = $"Gnyida-Block-PhantomDevice-{ip.Replace('.', '_')}";

                // Use Windows Firewall COM API instead of shelling to netsh
                AddFirewallRule($"{ruleName}-OUT", ip, 2); // Outbound block
                AddFirewallRule($"{ruleName}-IN", ip, 1);  // Inbound block
                // Block mDNS/SSDP discovery to prevent auto-reconnection
                AddFirewallRule($"{ruleName}-MDNS", "224.0.0.251", 2, protocol: 17, remotePort: 5353);
                AddFirewallRule($"{ruleName}-SSDP", "239.255.255.250", 2, protocol: 17, remotePort: 1900);

                _blockedIps[ip] = DateTime.UtcNow;

                await _eventLogger.LogEventAsync("response", new ResponseEvent
                {
                    ProcessId = 0,
                    ProcessName = "PhantomDeviceMonitor",
                    ActionTaken = "FIREWALL_BLOCK+DISCOVERY_BLOCK",
                    Reason = $"Blocked phantom device IP={ip} MAC={mac} Manufacturer={manufacturer} SuspiciousPort={suspiciousService ?? "none"}"
                });

                _logger.LogWarning("[PhantomDeviceMonitor] BLOCKED device IP={Ip} MAC={Mac} Manufacturer={Mfg}", ip, mac, manufacturer);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[PhantomDeviceMonitor] Failed to block device {Ip}", ip);
            }
        }

        private static void AddFirewallRule(string name, string remoteIp, int direction, int protocol = 256, int remotePort = 0)
        {
            try
            {
                var policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
                if (policyType == null) return;
                dynamic? policy = Activator.CreateInstance(policyType);
                if (policy == null) return;

                var ruleType = Type.GetTypeFromProgID("HNetCfg.FWRule");
                if (ruleType == null) return;

                dynamic? rule = Activator.CreateInstance(ruleType);
                if (rule == null) return;

                rule.Name = name;
                rule.Direction = direction;
                rule.Action = 0; // Block
                rule.RemoteAddresses = remoteIp;
                rule.Enabled = true;
                rule.Profiles = 0x7FFFFFFF; // All profiles

                if (protocol != 256) // 256 = Any
                {
                    rule.Protocol = protocol; // 17 = UDP, 6 = TCP
                    if (remotePort > 0) rule.RemotePorts = remotePort.ToString();
                }

                policy.Rules.Add(rule);
            }
            catch (Exception ex) { BestEffort.Warn(ex, "PhantomDeviceMonitor.AddFirewallRule()"); }
        }

        private static void RemoveFirewallRule(string name)
        {
            try
            {
                var policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
                if (policyType == null) return;
                dynamic? policy = Activator.CreateInstance(policyType);
                if (policy == null) return;
                policy.Rules.Remove(name);
            }
            catch (Exception ex) { BestEffort.Debug(ex, "PhantomDeviceMonitor.RemoveFirewallRule()"); }
        }

        private Task CleanupDepartedBlocks(List<NetworkDevice> currentDevices)
        {
            var currentIps = new HashSet<string>(currentDevices.Select(d => d.Ip));
            var toRemove = new List<string>();
            foreach (var kvp in _blockedIps)
            {
                if (!currentIps.Contains(kvp.Key) && DateTime.UtcNow - kvp.Value > TimeSpan.FromMinutes(10))
                {
                    try
                    {
                        var ruleName = $"Gnyida-Block-PhantomDevice-{kvp.Key.Replace('.', '_')}";
                        RemoveFirewallRule($"{ruleName}-OUT");
                        RemoveFirewallRule($"{ruleName}-IN");
                        RemoveFirewallRule($"{ruleName}-MDNS");
                        RemoveFirewallRule($"{ruleName}-SSDP");
                        toRemove.Add(kvp.Key);
                        _logger.LogInformation("[PhantomDeviceMonitor] Removed block for departed device {Ip}", kvp.Key);
                    }
                    catch (Exception ex) { _logger.LogDebug(ex, "[PhantomDeviceMonitor] CleanupDepartedBlocks failed"); }
                }
            }
            foreach (var ip in toRemove) _blockedIps.TryRemove(ip, out _);
            return Task.CompletedTask;
        }

        private static Task<string?> ProbeSuspiciousPorts(string ip, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            return Task.FromResult<string?>(null); // Offline policy: passive device telemetry only.
        }

        private static string LookupManufacturer(string mac)
        {
            if (mac.Length >= 8)
            {
                var prefix = mac[..8];
                if (OuiLookup.TryGetValue(prefix, out var mfg))
                    return mfg;
            }
            return "Unknown";
        }

        /// <summary>
        /// MitmDefense: known rogue Cast IP or cast-spoof OUI (B0-B3-69 etc.).
        /// </summary>
        private bool IsMitmRogueCastDevice(string ip, string mac, string manufacturer)
        {
            if (!ProductPosture.AllowsMitmDefenseMutations(_config))
                return false;
            var mitm = _config.MitmDefense;
            if (mitm == null || !mitm.AutoBlockRogueCast)
                return false;

            foreach (var known in mitm.KnownRogueCastIps ?? Array.Empty<string>())
            {
                if (string.Equals(known, ip, StringComparison.OrdinalIgnoreCase))
                    return true;
            }

            var oui = mac.Length >= 8 ? mac[..8].Replace(':', '-').ToUpperInvariant() : "";
            foreach (var prefix in mitm.RogueCastMacPrefixes ?? Array.Empty<string>())
            {
                var norm = (prefix ?? "").Replace(':', '-').ToUpperInvariant();
                if (norm.Length >= 8) norm = norm[..8];
                if (string.Equals(norm, oui, StringComparison.OrdinalIgnoreCase))
                    return true;
            }

            if (manufacturer.Contains("cast-spoof", StringComparison.OrdinalIgnoreCase) ||
                manufacturer.Contains("SDMC", StringComparison.OrdinalIgnoreCase))
                return true;

            return false;
        }

        private static List<NetworkDevice> GetArpTable()
        {
            var devices = new List<NetworkDevice>();
            try
            {
                int size = 0;
                GetIpNetTable(IntPtr.Zero, ref size, false);
                var buffer = Marshal.AllocHGlobal(size);
                try
                {
                    if (GetIpNetTable(buffer, ref size, false) == 0)
                    {
                        int entries = Marshal.ReadInt32(buffer);
                        var entryPtr = buffer + 4;
                        int entrySize = Marshal.SizeOf<MIB_IPNETROW>();
                        for (int i = 0; i < entries; i++)
                        {
                            var row = Marshal.PtrToStructure<MIB_IPNETROW>(entryPtr + (i * entrySize));
                            if (row.dwType == 2) continue;
                            var ip = new IPAddress(BitConverter.GetBytes(row.dwAddr)).ToString();
                            var mac = $"{row.mac0:X2}-{row.mac1:X2}-{row.mac2:X2}-{row.mac3:X2}-{row.mac4:X2}-{row.mac5:X2}";
                            if (mac != "00-00-00-00-00-00")
                                devices.Add(new NetworkDevice { Ip = ip, Mac = mac, EntryType = row.dwType });
                        }
                    }
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            catch (Exception ex) { BestEffort.Debug(ex, "PhantomDeviceMonitor.GetArpTable()"); }
            return devices;
        }

        private static IEnumerable<string> GetDefaultGatewayIps()
        {
            foreach (var nic in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) continue;
                foreach (var gw in nic.GetIPProperties().GatewayAddresses)
                {
                    var addr = gw.Address.ToString();
                    if (addr != "0.0.0.0" && addr != "::")
                        yield return addr;
                }
            }
        }

        private static IEnumerable<string> GetLocalIps()
        {
            foreach (var nic in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) continue;
                foreach (var ua in nic.GetIPProperties().UnicastAddresses)
                    yield return ua.Address.ToString();
            }
        }

        /// <summary>
        /// Checks if any unresolvable/empty-name process has active TCP connections to the given IP.
        /// This correlates phantom device detection with ghost process behavior - if a process we
        /// can't identify is talking to the new device, it's likely C2, not a Chromecast.
        /// </summary>
        private static bool HasGhostConnectionTo(string targetIp)
        {
            try
            {
                int size = 0;
                var ret = GetExtendedTcpTable(IntPtr.Zero, ref size, true, 2, 5 /* TCP_TABLE_OWNER_PID_ALL */, 0);
                if (ret != 122) return false;

                var buffer = Marshal.AllocHGlobal(size);
                try
                {
                    ret = GetExtendedTcpTable(buffer, ref size, true, 2, 5, 0);
                    if (ret != 0) return false;

                    int numEntries = Marshal.ReadInt32(buffer);
                    int structSize = 24; // sizeof MIB_TCPROW_OWNER_PID (6 uint = 24 bytes)
                    int myPid = System.Net48Environment.ProcessId;

                    for (int i = 0; i < numEntries; i++)
                    {
                        var rowPtr = IntPtr.Add(buffer, 4 + i * structSize);
                        uint state = (uint)Marshal.ReadInt32(rowPtr, 0);
                        uint remoteAddr = (uint)Marshal.ReadInt32(rowPtr, 12);
                        uint owningPid = (uint)Marshal.ReadInt32(rowPtr, 20);

                        if (state != 5) continue; // Established only
                        if (owningPid <= 4 || owningPid == myPid) continue;

                        var remoteIp = new IPAddress(BitConverter.GetBytes(remoteAddr)).ToString();
                        if (!remoteIp.Equals(targetIp)) continue;

                        // Found a connection to the target IP - check if the owning process is resolvable
                        try
                        {
                            using var proc = Process.GetProcessById((int)owningPid);
                            var name = proc.ProcessName;
                            if (string.IsNullOrEmpty(name)) return true; // Empty name = ghost
                        }
                        catch (ArgumentException) { return true; } // Process doesn't exist = ghost
                        catch (InvalidOperationException) { return true; }
                        catch (Exception ex) { BestEffort.Debug(ex, "PhantomDeviceMonitor.HasGhostConnectionTo()"); }
                    }
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            catch (Exception ex) { BestEffort.Debug(ex, "PhantomDeviceMonitor.HasGhostConnectionTo()"); }
            return false;
        }

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize,
            bool bOrder, int ulAf, int tableClass, uint reserved);

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_IPNETROW
        {
            public int dwIndex;
            public int dwPhysAddrLen;
            public byte mac0, mac1, mac2, mac3, mac4, mac5, mac6, mac7;
            public int dwAddr;
            public int dwType;
        }

        internal class NetworkDevice
        {
            public string Ip { get; set; } = "";
            public string Mac { get; set; } = "";
            public int EntryType { get; set; }
        }
    }


}
