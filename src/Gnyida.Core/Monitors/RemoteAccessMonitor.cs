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
    // Remote Access Monitor - detects RAT indicators (RDP, VNC, etc.)
    // 
    public sealed class RemoteAccessMonitor : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<RemoteAccessMonitor> _logger;
        // Per-PID dedup: once we alert on a PID, don't alert again until the process exits
        private readonly ConcurrentDictionary<int, DateTime> _alertedPids = new();

        // 35+ known remote access tools - both legitimate and commonly abused.
        // TeamViewer / AnyDesk / mstsc / cloudflared stay LogOnly (the 90).
        // ngrok / chisel / frpc / tailcat-class tunnels are kill-grade (v2.5.3).
        private static readonly string[] RemoteAccessProcessNames = new[]
        {
            // Commercial remote desktop/support
            "teamviewer", "teamviewer_service", "tv_w32", "tv_x64",
            "anydesk", "anydesk.exe",
            "rustdesk", "rustdesk-service",
            "radmin", "rserver3", "radminserver",
            "logmein", "logmeinrescue", "lmi_rescue",
            "bomgar", "bomgar-scc", "bomgar-rdp",
            "connectwise", "screenconnect",
            "splashtop", "splashtopstreamer", "srmanager",
            "supremo", "supremoservice",
            "ammyy", "ammyyadmin", "aa_v3",
            "ultraviewer", "ultraviewerservice",
            "parsec", "parsecd",
            "chrome remote desktop", "remoting_host",
            "dwservice", "dwagent",
            "meshagent", "meshcentral",
            "getscreen", "getscreen.me",
            // VNC implementations
            "vnc", "vncserver", "vncviewer", "winvnc", "tvnserver", "uvnc",
            "tightvnc", "tigervnc", "realvnc",
            // RDP-related (non-standard)
            "rdpwrap", "rdpcheck", "rdpclip",
            // Potentially unwanted - often deployed by attackers
            "ngrok", "frpc", "frps", "cloudflared", // Tunneling
            "chisel", "rathole", "bore", // Reverse tunnels
            "tailcat", "derper", "wireproxy", "onetun", "boringtun", // userspace WG / magicsock
            "innernet",
            "mstsc", // Standard RDP client - context matters
        }.Concat(IndicatorCatalog.Lower("remoteAccess.implantNames")).ToArray();

        // Implant names live in the compressed indicator resource (see IndicatorCatalog).
        private static readonly string[] ImplantTunnelNames = IndicatorCatalog.Lower("remoteAccess.implantNames");

        public RemoteAccessMonitor(DetectionEngine de, ILogger<RemoteAccessMonitor> l) { _detectionEngine = de; _logger = l; }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[RemoteAccessMonitor] Started - monitoring {Count} known remote access tools", RemoteAccessProcessNames.Length);

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(60000, ct);

                    // Prune alerted PIDs for processes that have exited (every cycle)
                    foreach (var pid in _alertedPids.Keys.ToArray())
                    {
                        try { Process.GetProcessById(pid); }
                        catch (ArgumentException) { _alertedPids.TryRemove(pid, out _); }
                    }

                    foreach (var proc in Process.GetProcesses())
                    {
                        try
                        {
                            var name = proc.ProcessName.ToLowerInvariant();
                            if (RemoteAccessProcessNames.Any(r => name.Contains(r)))
                            {
                                // Skip if we already alerted on this PID
                                if (_alertedPids.ContainsKey(proc.Id)) continue;
                                _alertedPids[proc.Id] = DateTime.UtcNow;
                                // Tunneling tools (ngrok, frpc, chisel, tailcat) ARE the attack.
                                // cloudflared is a homelab civilian - log only, like TeamViewer.
                                bool isTunnel = name.Contains("ngrok") || name.Contains("frpc") ||
                                                name.Contains("chisel") || name.Contains("rathole") ||
                                                name.Contains("bore") ||
                                                name.Contains("tailcat") || name.Contains("wireproxy") ||
                                                name.Contains("onetun") || name.Contains("boringtun") ||
                                                name.Contains("innernet") || name.Contains("derper") ||
                                                ImplantTunnelNames.Any(name.Contains);

                                string? imagePath = null;
                                try { imagePath = SecurityValidation.GetProcessImagePath(proc.Id); } catch (Exception ex) { _logger.LogDebug(ex, "[RemoteAccessMonitor] ExecuteAsync failed"); }

                                bool fromSuspiciousPath = imagePath != null &&
                                    (imagePath.Contains(@"\Temp\") ||
                                     imagePath.Contains(@"\Downloads\"));

                                var confidence = isTunnel ? (fromSuspiciousPath ? 0.90 : 0.86) : 0.55;
                                var tier = isTunnel
                                    ? DetectionTier.Tier1Behavioral
                                    : DetectionTier.Tier2Indicator;

                                await _detectionEngine.EmitAsync(new DetectionEvent
                                {
                                    RuleName = isTunnel
                                        ? "Remote Access: Tunneling Tool Detected"
                                        : "Remote Access: Known RAT Process Running",
                                    Evidence = $"Process '{proc.ProcessName}' (PID {proc.Id}) running{(imagePath != null ? $" from '{imagePath}'" : "")}",
                                    Reasoning = isTunnel
                                        ? "A reverse tunneling tool was detected (ngrok/chisel/frpc/tailcat-class). " +
                                          "Official Tailscale and cloudflared are not this rule. Kill-grade C2."
                                        : "A remote access tool process was detected. TeamViewer/AnyDesk/RDP are civilians - log only.",
                                    Confidence = confidence, Tier = tier,
                                    AuthorizedResponse = isTunnel
                                        ? ResponseAction.KillProcessTree
                                        : ResponseAction.LogOnly,
                                    SignalType = isTunnel ? SignalType.NetworkC2 : SignalType.SuspiciousProcess,
                                    ProcessName = proc.ProcessName, ProcessId = proc.Id
                                });
                            }
                        }
                        catch (Exception ex) { _logger.LogDebug(ex, "[RemoteAccessMonitor] ExecuteAsync failed"); }
                        finally { proc.Dispose(); }
                    }
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[RemoteAccessMonitor] Error"); }
            }
        }
    }
}
