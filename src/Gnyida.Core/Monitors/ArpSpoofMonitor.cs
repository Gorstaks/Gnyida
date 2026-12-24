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
    // ARP Spoof Monitor - detects duplicate MAC for gateway IP
    // 
    public sealed class ArpSpoofMonitor : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<ArpSpoofMonitor> _logger;
        private string? _baselineGatewayMac;
        private string? _gatewayIp;
        private readonly ConcurrentDictionary<string, string> _arpBaseline = new(); // IP -> MAC

        public ArpSpoofMonitor(DetectionEngine de, ILogger<ArpSpoofMonitor> l) { _detectionEngine = de; _logger = l; }

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern int SendARP(uint destIp, uint srcIp, byte[] macAddr, ref int macLen);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern int GetIpNetTable(IntPtr pIpNetTable, ref int pdwSize, bool bOrder);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern int CreateIpNetEntry(ref MIB_IPNETROW pArpEntry);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern int DeleteIpNetEntry(ref MIB_IPNETROW pArpEntry);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern int GetBestInterface(uint dwDestAddr, out int pdwBestIfIndex);

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_IPNETROW
        {
            public int dwIndex;
            public int dwPhysAddrLen;
            public byte mac0, mac1, mac2, mac3, mac4, mac5, mac6, mac7;
            public int dwAddr;
            public int dwType;
        }

        private void SetStaticGatewayArp(string ip, string mac)
        {
            try
            {
                var ipAddr = IPAddress.Parse(ip);
                var ipBytes = ipAddr.GetAddressBytes();
                uint ipInt = BitConverter.ToUInt32(ipBytes, 0);

                if (GetBestInterface(ipInt, out int ifIndex) != 0)
                {
                    _logger.LogWarning("[ArpSpoofMonitor] Failed to get best interface for Gateway IP {IP}", ip);
                    return;
                }

                var macBytes = mac.Split('-').Select(b => Convert.ToByte(b, 16)).ToArray();
                if (macBytes.Length < 6) return;

                var row = new MIB_IPNETROW
                {
                    dwIndex = ifIndex,
                    dwPhysAddrLen = 6,
                    mac0 = macBytes[0],
                    mac1 = macBytes[1],
                    mac2 = macBytes[2],
                    mac3 = macBytes[3],
                    mac4 = macBytes[4],
                    mac5 = macBytes[5],
                    dwAddr = (int)ipInt,
                    dwType = 4 // 4 = Static
                };

                // Delete any existing entry to prevent duplicates
                DeleteIpNetEntry(ref row);
                int ret = CreateIpNetEntry(ref row);
                if (ret == 0)
                {
                    _logger.LogInformation("[ArpSpoofMonitor] Static ARP lock established for Gateway {IP} -> {MAC} on interface {Index}", ip, mac, ifIndex);
                }
                else
                {
                    _logger.LogWarning("[ArpSpoofMonitor] CreateIpNetEntry failed: {Error}", ret);
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[ArpSpoofMonitor] Failed to set static ARP");
            }
        }

        private void DeleteStaticGatewayArp(string ip)
        {
            try
            {
                var ipAddr = IPAddress.Parse(ip);
                var ipBytes = ipAddr.GetAddressBytes();
                uint ipInt = BitConverter.ToUInt32(ipBytes, 0);

                if (GetBestInterface(ipInt, out int ifIndex) != 0) return;

                var row = new MIB_IPNETROW
                {
                    dwIndex = ifIndex,
                    dwAddr = (int)ipInt
                };
                DeleteIpNetEntry(ref row);
                _logger.LogInformation("[ArpSpoofMonitor] Static ARP lock removed for Gateway {IP}", ip);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[ArpSpoofMonitor] Failed to delete static ARP");
            }
        }

        public override async Task StopAsync(CancellationToken ct)
        {
            if (_gatewayIp != null)
            {
                DeleteStaticGatewayArp(_gatewayIp);
            }
            await base.StopAsync(ct);
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[ArpSpoofMonitor] Started");
            var initialGatewayIp = GetDefaultGateway();
            if (initialGatewayIp != null)
            {
                _gatewayIp = initialGatewayIp;
                var initialGatewayMac = ResolveMac(initialGatewayIp);
                if (initialGatewayMac != null)
                {
                    _baselineGatewayMac = initialGatewayMac;
                    SetStaticGatewayArp(initialGatewayIp, initialGatewayMac);
                }
            }

            // Baseline ARP table
            var initial = GetArpTable();
            foreach (var (ip, mac) in initial)
                _arpBaseline[ip] = mac;

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(15000, ct);

                    // === Check Gateway IP changes ===
                    var currentGatewayIp = GetDefaultGateway();
                    if (currentGatewayIp != _gatewayIp)
                    {
                        var oldGatewayIp = _gatewayIp;
                        if (oldGatewayIp != null)
                        {
                            DeleteStaticGatewayArp(oldGatewayIp);
                        }
                        _gatewayIp = currentGatewayIp;
                        if (currentGatewayIp != null)
                        {
                            var currentGatewayMac = ResolveMac(currentGatewayIp);
                            if (currentGatewayMac != null)
                            {
                                _baselineGatewayMac = currentGatewayMac;
                                SetStaticGatewayArp(currentGatewayIp, currentGatewayMac);
                            }
                        }
                    }

                    // === Check 1: Gateway MAC change ===
                    var gwIpForMacCheck = _gatewayIp;
                    if (gwIpForMacCheck != null)
                    {
                        var currentMac = ResolveMac(gwIpForMacCheck);
                        var baseMac = _baselineGatewayMac;
                        if (baseMac != null && currentMac != null && currentMac != baseMac)
                        {
                            await _detectionEngine.EmitAsync(new DetectionEvent
                            {
                                RuleName = "ARP Spoof: Gateway MAC Changed",
                                Evidence = $"Gateway {gwIpForMacCheck} MAC changed from {baseMac} to {currentMac}",
                                Reasoning = "The default gateway MAC address changed at runtime, indicating a possible ARP spoofing or MitM attack on the local network.",
                                Confidence = 0.88, Tier = DetectionTier.Tier1Behavioral,
                                AuthorizedResponse = ResponseAction.NetworkIsolate,
                                ProcessName = "SYSTEM", ProcessId = 0,
                                SignalType = SignalType.NetworkC2,
                                Metadata = new Dictionary<string, string>
                                {
                                    { "TargetIP", gwIpForMacCheck },
                                    { "MitmDefense", "true" },
                                    // Evidence-independence: all signals derived from this one
                                    // gateway MAC change share a root observation, so they cannot
                                    // stack into multiple "independent" MitM vectors.
                                    { BehavioralCorrelationEngine.ObservationKeyMeta, $"gw-mac:{gwIpForMacCheck}" }
                                }
                            });
                            _baselineGatewayMac = currentMac;
                            SetStaticGatewayArp(gwIpForMacCheck, currentMac);
                        }
                    }

                    // === Check 2: Multiple IPs sharing same MAC (ARP table poisoning) ===
                    var currentArp = GetArpTable();
                    var macToIps = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
                    foreach (var (ip, mac) in currentArp)
                    {
                        if (!macToIps.ContainsKey(mac)) macToIps[mac] = new List<string>();
                        macToIps[mac].Add(ip);
                    }

                    foreach (var (mac, ips) in macToIps)
                    {
                        if (ips.Count < 3) continue; // Normal: 1 IP per MAC. 2 = maybe DHCP transition. 3+ = poisoning
                        if (mac == "FF-FF-FF-FF-FF-FF") continue;
                        if (mac.StartsWith("01-00-5E", StringComparison.Ordinal)) continue; // Multicast

                        // Is the gateway IP one of them? That's the worst case.
                        bool includesGateway = _gatewayIp != null && ips.Contains(_gatewayIp);

                        await _detectionEngine.EmitAsync(new DetectionEvent
                        {
                            RuleName = "ARP Spoof: Multiple IPs Sharing MAC",
                            Evidence = $"MAC {mac} is associated with {ips.Count} IPs: [{string.Join(", ", ips.Take(5))}]{(includesGateway ? " (INCLUDES GATEWAY)" : "")}",
                            Reasoning = "Multiple IP addresses resolve to the same MAC address in the ARP table. " +
                                        "This is a strong indicator of ARP table poisoning, where an attacker responds " +
                                        "to ARP requests for multiple IPs with their own MAC to intercept traffic. " +
                                        (includesGateway ? "The gateway IP is affected - all outbound traffic may be intercepted." : ""),
                            Confidence = includesGateway ? 0.92 : 0.80,
                            Tier = DetectionTier.Tier1Behavioral,
                            AuthorizedResponse = includesGateway ? ResponseAction.NetworkIsolate : ResponseAction.LogOnly,
                            ProcessName = "SYSTEM", ProcessId = 0,
                            SignalType = includesGateway ? SignalType.NetworkC2 : SignalType.Generic,
                            Metadata = new Dictionary<string, string>
                            {
                                ["MAC"] = mac,
                                ["AffectedIPs"] = string.Join(";", ips),
                                ["IncludesGateway"] = includesGateway.ToString(),
                                ["TargetIP"] = includesGateway ? (_gatewayIp ?? "") : "",
                                ["MitmDefense"] = includesGateway ? "true" : "false",
                                // Root observation = the shared MAC. If the gateway is one of the
                                // poisoned IPs, key on the gateway so this collapses with the
                                // gateway-MAC-change signal (same underlying ARP fact).
                                [BehavioralCorrelationEngine.ObservationKeyMeta] =
                                    includesGateway ? $"gw-mac:{_gatewayIp}" : $"arp-mac:{mac}"
                            }
                        });
                    }

                    // === Check 3: IP-to-MAC change for known hosts ===
                    foreach (var (ip, mac) in currentArp)
                    {
                        if (_arpBaseline.TryGetValue(ip, out var prevMac) && prevMac != mac)
                        {
                            // Skip gateway (handled above with higher confidence)
                            if (ip == _gatewayIp) continue;

                            // MAC changed for a known host - possible targeted spoof
                            await _detectionEngine.EmitAsync(new DetectionEvent
                            {
                                RuleName = "ARP Spoof: Host MAC Changed",
                                Evidence = $"Host {ip} MAC changed from {prevMac} to {mac}",
                                Reasoning = "A known network host's MAC address changed, which may indicate ARP spoofing targeting that specific host for traffic interception.",
                                Confidence = 0.65, Tier = DetectionTier.Tier2Indicator,
                                AuthorizedResponse = ResponseAction.LogOnly,
                                ProcessName = "SYSTEM", ProcessId = 0,
                                Metadata = new Dictionary<string, string>
                                {
                                    // Root observation = this specific host's ARP entry change.
                                    [BehavioralCorrelationEngine.ObservationKeyMeta] = $"arp-host:{ip}"
                                }
                            });
                        }
                        _arpBaseline[ip] = mac;
                    }
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[ArpSpoofMonitor] Error"); }
            }
        }

        private static List<(string Ip, string Mac)> GetArpTable()
        {
            var results = new List<(string, string)>();
            try
            {
                int size = 0;
                GetIpNetTable(IntPtr.Zero, ref size, false);
                if (size == 0) return results;
                var buffer = Marshal.AllocHGlobal(size);
                try
                {
                    if (GetIpNetTable(buffer, ref size, false) != 0) return results;
                    int entries = Marshal.ReadInt32(buffer);
                    int entrySize = Marshal.SizeOf<MIB_IPNETROW>();
                    for (int i = 0; i < entries; i++)
                    {
                        var row = Marshal.PtrToStructure<MIB_IPNETROW>(IntPtr.Add(buffer, 4 + i * entrySize));
                        if (row.dwType == 2) continue; // Invalid entry
                        var ip = new IPAddress(BitConverter.GetBytes(row.dwAddr)).ToString();
                        if (ip.StartsWith("224.", StringComparison.Ordinal) || ip == "255.255.255.255") continue;
                        var mac = $"{row.mac0:X2}-{row.mac1:X2}-{row.mac2:X2}-{row.mac3:X2}-{row.mac4:X2}-{row.mac5:X2}";
                        if (mac == "00-00-00-00-00-00") continue;
                        results.Add((ip, mac));
                    }
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            catch (Exception ex) { BestEffort.Debug(ex, "ArpSpoofMonitor.GetArpTable()"); }
            return results;
        }

        /// <summary>
        /// The LAN gateway: first up adapter with an IPv4 gateway, skipping loopback and VPN /
        /// overlay tunnels. A tunnel's peer has no ARP entry, so baselining it would leave the
        /// real LAN gateway unwatched and could put the static ARP lock on the wrong interface.
        /// </summary>
        private static string? GetDefaultGateway()
        {
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    if (VpnTunnelClassifier.IsTunnel(ni)) continue;
                    var gw = ni.GetIPProperties().GatewayAddresses
                        .FirstOrDefault(g => g.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
                                             && !g.Address.Equals(IPAddress.Any));
                    if (gw != null) return gw.Address.ToString();
                }
            }
            catch (Exception ex) { BestEffort.Debug(ex, "ArpSpoofMonitor.GetDefaultGateway()"); }
            return null;
        }

        private static string? ResolveMac(string ip)
        {
            try
            {
                var addr = IPAddress.Parse(ip);
                var ipBytes = addr.GetAddressBytes();
                uint ipInt = BitConverter.ToUInt32(ipBytes, 0);
                var mac = new byte[6];
                int macLen = mac.Length;
                if (SendARP(ipInt, 0, mac, ref macLen) == 0)
                    return BitConverter.ToString(mac, 0, macLen);
            }
            catch (Exception ex) { BestEffort.Debug(ex, "ArpSpoofMonitor.ResolveMac()"); }
            return null;
        }
    }
}
