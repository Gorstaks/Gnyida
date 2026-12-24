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
    // Outbound Connection Whitelist - enforces or monitors outbound connections
    // against a whitelist of allowed subnets. Nuclear option for implant exfiltration.
    // 
    public sealed class OutboundConnectionWhitelist : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly GnyidaConfig _config;
        private readonly ILogger<OutboundConnectionWhitelist> _logger;

        private readonly ConcurrentDictionary<string, DateTime> _alertedIps = new();

        // Hardcoded defaults - in production, read from Gnyida.AllowedOutboundSubnets
        private static readonly (uint Network, uint Mask)[] AllowedSubnets = new[]
        {
            ParseCidr("142.250.0.0/16"),   // Google
            ParseCidr("162.159.0.0/16"),   // Cloudflare
            ParseCidr("54.84.0.0/16"),     // AWS us-east-1
            ParseCidr("35.0.0.0/8"),       // Google Cloud
            ParseCidr("140.82.0.0/16"),    // GitHub
            ParseCidr("185.199.0.0/16"),   // GitHub Pages
            ParseCidr("20.0.0.0/8"),       // Microsoft Azure
            ParseCidr("52.0.0.0/8"),       // AWS
            ParseCidr("104.0.0.0/8"),      // Cloudflare/Akamai
            ParseCidr("13.0.0.0/8"),       // Microsoft
            ParseCidr("192.168.0.0/16"),   // LAN
            ParseCidr("10.0.0.0/8"),       // LAN
            ParseCidr("172.16.0.0/12"),    // LAN
            ParseCidr("127.0.0.0/8"),      // Localhost
        };

        // Whether to actively enforce via Windows Firewall (nuclear option)
        private bool _enforcementMode;
        private bool _firewallRuleCreated;

        private const string FirewallRuleName = "Gnyida-OutboundWhitelist-Block";

        public OutboundConnectionWhitelist(DetectionEngine de, GnyidaConfig config, ILogger<OutboundConnectionWhitelist> l)
        {
            _detectionEngine = de; _config = config; _logger = l;
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[OutboundConnectionWhitelist] Started");

            // Check enforcement mode from registry (Gnyida.OutboundWhitelistEnforced)
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\Gnyida\Config");
                var val = key?.GetValue("OutboundWhitelistEnforced");
                _enforcementMode = val is int v && v == 1;
            }
            catch { _enforcementMode = false; }

            if (_enforcementMode)
            {
                _logger.LogWarning("[OutboundConnectionWhitelist] ENFORCEMENT MODE - creating firewall block rule");
                CreateFirewallBlockRule();
            }
            else
            {
                _logger.LogInformation("[OutboundConnectionWhitelist] Monitor-only mode - scanning netstat");
            }

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(30000, ct);

                    if (!_enforcementMode)
                    {
                        await ScanOutboundConnections(ct);
                    }

                    // Prune old alerted IPs (older than 5 minutes)
                    var stale = _alertedIps.Where(kv => DateTime.UtcNow - kv.Value > TimeSpan.FromMinutes(5))
                        .Select(kv => kv.Key).ToList();
                    foreach (var ip in stale) _alertedIps.TryRemove(ip, out _);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[OutboundConnectionWhitelist] Error"); }
            }
        }

        private async Task ScanOutboundConnections(CancellationToken ct)
        {
            try
            {
                // Native TCP table instead of "netstat -n -p TCP": the state word is localized in netstat output,
                // so "ESTABLISHED" was never found on a non-English Windows. Collect first, emit after: the visitor
                // cannot await.
                var candidates = new List<(string Endpoint, string RemoteIp, int Pid)>();
                NativeConnectionTable.Enumerate(includeUdp: false, row =>
                {
                    if (!row.IsEstablished || row.IsIpv6) return true; // the allow-list is IPv4 subnets
                    if (!IPAddress.TryParse(row.RemoteAddress, out var remoteIp)) return true;
                    if (IsAllowed(remoteIp)) return true;
                    if (_alertedIps.ContainsKey(row.RemoteAddress)) return true;
                    candidates.Add((row.RemoteAddress + ":" + row.RemotePort, row.RemoteAddress, row.Pid));
                    return candidates.Count < 256; // bounded per scan
                });
                foreach (var (remoteEndpoint, remoteIpStr, pid) in candidates)
                {
                    if (ct.IsCancellationRequested) return;
                    if (_alertedIps.ContainsKey(remoteIpStr)) continue;
                    // Attribute the connection to its owner. Gnyida's own executables (hash reputation,
                    // feed downloads) are not implants and never produce this observation.
                    string name = "unknown";
                    string? image = null;
                    try
                    {
                        using var p = Process.GetProcessById(pid);
                        name = p.ProcessName;
                        image = p.MainModule?.FileName;
                    }
                    catch (Exception ex) { _logger.LogDebug(ex, "[OutboundConnectionWhitelist] owner lookup failed for PID {Pid}", pid); }
                    if (ConnectionReputationMonitor.IsGnyidaImage(image)) continue;
                    _alertedIps[remoteIpStr] = DateTime.UtcNow;
                    await _detectionEngine.EmitAsync(new DetectionEvent
                    {
                        RuleName = "Outbound Whitelist: Connection to Non-Whitelisted IP",
                        Evidence = $"Process '{name}' (PID {pid}) has an established TCP connection to {remoteEndpoint} - IP not in allowed subnets",
                        Reasoning = "An outbound connection was established to an IP address not in the configured " +
                                    "whitelist of allowed subnets. This may indicate implant C2 communication, " +
                                    "data exfiltration, or unauthorized network activity.",
                        Confidence = 0.65, Tier = DetectionTier.Tier2Indicator,
                        AuthorizedResponse = ResponseAction.LogOnly,
                        ProcessName = name, ProcessId = pid,
                        Metadata = new Dictionary<string, string>
                        {
                            ["RemoteIP"] = remoteIpStr,
                            ["TargetIP"] = remoteIpStr,
                            ["ImagePath"] = image ?? ""
                        }
                    });
                }
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[OutboundConnectionWhitelist] Scan error"); }
        }

        /// <summary>
        /// Creates a Windows Firewall outbound block rule that blocks ALL traffic
        /// except whitelisted subnets + localhost + LAN. The nuclear option.
        /// </summary>
        private void CreateFirewallBlockRule()
        {
            if (_firewallRuleCreated) return;
            try
            {
                // Build allowed remote addresses string for the allow rule
                var allowedAddresses = string.Join(",",
                    AllowedSubnets.Select(s =>
                    {
                        var network = new IPAddress(BitConverter.GetBytes(s.Network)).ToString();
                        int prefix = CountBits(s.Mask);
                        return $"{network}/{prefix}";
                    }));

                // Strategy: Create a BLOCK ALL outbound rule, then an ALLOW rule for whitelisted
                // Windows Firewall processes rules in order: Allow rules take precedence over Block

                // First: Allow rule for whitelisted subnets
                var allowPsi = new ProcessStartInfo(SystemTools.System32("netsh.exe"),
                    $"advfirewall firewall add rule name=\"Gnyida-OutboundWhitelist-Allow\" " +
                    $"dir=out action=allow remoteip=\"{allowedAddresses}\"")
                {
                    CreateNoWindow = true, UseShellExecute = false
                };
                using (var p = Process.Start(allowPsi))
                    p?.WaitForExit(5000);

                // Then: Block everything else
                var blockPsi = new ProcessStartInfo(SystemTools.System32("netsh.exe"),
                    $"advfirewall firewall add rule name=\"{FirewallRuleName}\" " +
                    "dir=out action=block remoteip=any")
                {
                    CreateNoWindow = true, UseShellExecute = false
                };
                using (var p = Process.Start(blockPsi))
                    p?.WaitForExit(5000);

                _firewallRuleCreated = true;
                _logger.LogWarning("[OutboundConnectionWhitelist] Firewall enforcement rules created");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[OutboundConnectionWhitelist] Failed to create firewall rules");
            }
        }

        private static bool IsAllowed(IPAddress ip)
        {
            var bytes = ip.GetAddressBytes();
            if (bytes.Length != 4) return true; // Only check IPv4

            uint ipInt = (uint)(bytes[0] << 24 | bytes[1] << 16 | bytes[2] << 8 | bytes[3]);

            foreach (var (network, mask) in AllowedSubnets)
            {
                if ((ipInt & mask) == network)
                    return true;
            }
            return false;
        }

        private static (uint Network, uint Mask) ParseCidr(string cidr)
        {
            var parts = cidr.Split('/');
            var ip = IPAddress.Parse(parts[0]);
            var prefixLen = int.Parse(parts[1]);
            var ipBytes = ip.GetAddressBytes();
            uint ipInt = (uint)(ipBytes[0] << 24 | ipBytes[1] << 16 | ipBytes[2] << 8 | ipBytes[3]);
            uint mask = prefixLen == 0 ? 0 : 0xFFFFFFFF << (32 - prefixLen);
            return (ipInt & mask, mask);
        }

        private static int CountBits(uint mask)
        {
            int count = 0;
            while (mask != 0)
            {
                count += (int)(mask & 1);
                mask >>= 1;
            }
            return count;
        }
    }
}
