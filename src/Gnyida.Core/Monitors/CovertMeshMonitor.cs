// NetworkIntegrity - userland coverage for UDP, ICMP, WFP net-event subscription,
// non-TCP/UDP IP protocols, and VoIP signaling/RTP-like binds.
// No kernel driver, no WinDivert, no raw sniffer, no audit-policy mutation.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core
{

    /// <summary>
    /// Tailcat-class userspace mesh: WireGuard-go + magicsock STUN + DERP HTTPS
    /// with no virtual NIC and no Tailscale control plane. Same shape as
    /// wireproxy, boringtun, sliver WG C2, innernet, renamed binaries.
    /// No packet capture - UDP bind table + TCP 443 + DNS sightings.
    /// </summary>
    public sealed class CovertMeshMonitor : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<CovertMeshMonitor> _logger;
        private readonly ProcessAncestryCache? _ancestry;
        private readonly HashSet<string> _alerted = new(StringComparer.OrdinalIgnoreCase);
        private static readonly TimeSpan ScanInterval = TimeSpan.FromSeconds(3);

        public CovertMeshMonitor(
            DetectionEngine detectionEngine,
            ILogger<CovertMeshMonitor> logger,
            ProcessAncestryCache? ancestry = null)
        {
            _detectionEngine = detectionEngine;
            _logger = logger;
            _ancestry = ancestry;
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[CovertMeshMonitor] Started - userspace WireGuard/DERP/STUN overlays (tailcat-class)");
            try { await Task.Delay(TimeSpan.FromSeconds(10), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }

            while (!ct.IsCancellationRequested)
            {
                try { await ScanAsync().ConfigureAwait(false); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[CovertMeshMonitor] scan error"); }

                try { await Task.Delay(ScanInterval, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
        }

        private async Task ScanAsync()
        {
            var udp = NativeUdpTable.Snapshot();
            var httpsPids = NativeTcpTable.HttpsOwnerPids();
            bool meshDns = CovertMeshSightings.SeenRecently(TimeSpan.FromMinutes(10));

            var udpCounts = new Dictionary<int, int>();
            var stunPids = new HashSet<int>();
            foreach (var b in udp)
            {
                if (b.Pid <= 4) continue;
                if (UserlandProtocolHeuristics.IsAmbientUdp(b.LocalPort, null))
                    continue;
                udpCounts[b.Pid] = udpCounts.TryGetValue(b.Pid, out var n) ? n + 1 : 1;
                if (UserlandProtocolHeuristics.IsStunTurnPort(b.LocalPort))
                    stunPids.Add(b.Pid);
            }

            int myPid = System.Net48Environment.ProcessId;
            var pids = new HashSet<int>(udpCounts.Keys);
            foreach (var p in httpsPids) pids.Add(p);

            foreach (var pid in pids)
            {
                if (pid <= 4 || pid == myPid) continue;
                var (name, path) = ProtocolProcessLookup.Resolve(pid, _ancestry);
                int udpN = udpCounts.TryGetValue(pid, out var c) ? c : 0;
                bool stun = stunPids.Contains(pid);
                bool https = httpsPids.Contains(pid);

                var kind = UserlandProtocolHeuristics.ClassifyCovertMesh(
                    name, path, udpN, stun, https, meshDns);
                if (kind == UserlandProtocolHeuristics.CovertMeshKind.None) continue;

                await EmitAsync(kind, name, path, pid, udpN, stun, https, meshDns).ConfigureAwait(false);
            }
        }

        private async Task EmitAsync(
            UserlandProtocolHeuristics.CovertMeshKind kind,
            string name, string? path, int pid, int udpN, bool stun, bool https, bool meshDns)
        {
            string rule = kind switch
            {
                UserlandProtocolHeuristics.CovertMeshKind.NamedTool =>
                    "Covert Mesh: Userspace Overlay Tool",
                UserlandProtocolHeuristics.CovertMeshKind.DerpRelay =>
                    "Covert Mesh: DERP Relay + UDP",
                UserlandProtocolHeuristics.CovertMeshKind.StunHolePunch =>
                    "Covert Mesh: STUN Hole-Punch Overlay",
                UserlandProtocolHeuristics.CovertMeshKind.UserWritableOverlay =>
                    "Covert Mesh: User-Writable UDP+HTTPS Overlay",
                _ => "Covert Mesh: Overlay",
            };

            string key = $"{rule}:{pid}";
            if (!ShouldAlert(key)) return;

            await _detectionEngine.EmitAsync(new DetectionEvent
            {
                RuleName = rule,
                Evidence = $"'{name}' (PID {pid}) udpBinds={udpN} https443={https} stun={stun} derpDns={meshDns}" +
                           (string.IsNullOrEmpty(path) ? "" : $", path={path}"),
                Reasoning = kind switch
                {
                    UserlandProtocolHeuristics.CovertMeshKind.NamedTool =>
                        "A userspace mesh/overlay binary (tailcat, wireproxy, boringtun, innernet, ...) " +
                        "is running. WireGuard in-process, no TAP/Wintun, no Tailscale control plane - covert C2. " +
                        "Official tailscale.exe is not this rule. Kill-grade C2.",
                    UserlandProtocolHeuristics.CovertMeshKind.DerpRelay =>
                        "UDP overlay plus DERP/tailcat bootstrap DNS from this PID. Magicsock C2, not the " +
                        "installed Tailscale client. Kill-grade C2.",
                    UserlandProtocolHeuristics.CovertMeshKind.StunHolePunch =>
                        "STUN/TURN plus UDP from a process that is not a browser, game, or comms app. " +
                        "Userspace hole-punch tunnel. Kill-grade C2.",
                    UserlandProtocolHeuristics.CovertMeshKind.UserWritableOverlay =>
                        "Temp/Downloads/script-host UDP overlay with HTTPS - tailcat-class bootstrap. Kill-grade C2.",
                    _ => "Userspace mesh overlay.",
                },
                Confidence = UserlandProtocolHeuristics.ConfidenceFor(kind),
                Tier = DetectionTier.Tier1Behavioral,
                AuthorizedResponse = ResponseAction.KillProcessTree,
                ProcessName = name,
                ProcessId = pid,
                SignalType = SignalType.NetworkC2,
                Family = TerminalFamily.C2Beacon,
                Metadata = ProtocolEmitMeta.Create(path, "mesh", udpN, weak: false, "UDP+HTTPS"),
            }).ConfigureAwait(false);
        }

        private bool ShouldAlert(string key)
        {
            lock (_alerted)
            {
                if (_alerted.Contains(key)) return false;
                _alerted.Add(key);
                if (_alerted.Count > 200) _alerted.Clear();
                return true;
            }
        }
    }
}
