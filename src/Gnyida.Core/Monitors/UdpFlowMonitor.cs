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

    // 
    // UDP Flow Monitor - GetExtendedUdpTable OWNER_PID
    // (bind table; remote peers come from Kernel-Network ETW)
    // 
    public sealed class UdpFlowMonitor : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<UdpFlowMonitor> _logger;
        private readonly ProcessAncestryCache? _ancestry;
        private readonly TelemetryFusionEngine? _fusion;
        private readonly ContextBus? _bus;
        private readonly HashSet<string> _alerted = new(StringComparer.OrdinalIgnoreCase);
        private static readonly TimeSpan ScanInterval = TimeSpan.FromSeconds(2);

        public UdpFlowMonitor(
            DetectionEngine detectionEngine,
            ILogger<UdpFlowMonitor> logger,
            ProcessAncestryCache? ancestry = null,
            TelemetryFusionEngine? fusion = null,
            ContextBus? bus = null)
        {
            _detectionEngine = detectionEngine;
            _logger = logger;
            _ancestry = ancestry;
            _fusion = fusion;
            _bus = bus;
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[UdpFlowMonitor] Started - UDP bind table (no kernel driver)");
            try { await Task.Delay(TimeSpan.FromSeconds(8), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }

            while (!ct.IsCancellationRequested)
            {
                try { ScanBinds(); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[UdpFlowMonitor] scan error"); }

                try { await Task.Delay(ScanInterval, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
        }

        private void ScanBinds()
        {
            var binds = NativeUdpTable.Snapshot();
            if (binds.Count == 0) return;

            var counts = new Dictionary<int, int>();
            foreach (var b in binds)
            {
                if (b.Pid <= 4) continue;
                counts[b.Pid] = counts.TryGetValue(b.Pid, out var c) ? c + 1 : 1;
            }

            int myPid = System.Net48Environment.ProcessId;
            foreach (var b in binds)
            {
                if (b.Pid <= 4 || b.Pid == myPid) continue;

                var (name, path) = ProtocolProcessLookup.Resolve(b.Pid, _ancestry);
                int n = counts.TryGetValue(b.Pid, out var c) ? c : 1;
                var kind = UserlandProtocolHeuristics.ClassifyUdpBind(name, path, b.LocalPort, n);
                if (kind == UserlandProtocolHeuristics.UdpVerdictKind.None) continue;

                _ = EmitUdpAsync(kind, name, path, b.Pid, b.LocalAddress, b.LocalPort, n);

                _bus?.Publish(new ProtocolFlowSignal
                {
                    SourceMonitor = nameof(UdpFlowMonitor),
                    ProcessId = b.Pid,
                    ProcessName = name,
                    Protocol = "UDP",
                    IpProtocol = UserlandProtocolHeuristics.ProtoUdp,
                    LocalAddress = b.LocalAddress,
                    LocalPort = b.LocalPort,
                    ImagePath = path ?? "",
                    Ttl = TimeSpan.FromMinutes(2),
                });
            }
        }

        private async Task EmitUdpAsync(
            UserlandProtocolHeuristics.UdpVerdictKind kind,
            string name, string? path, int pid, string local, int port, int sockets)
        {
            string rule = kind switch
            {
                UserlandProtocolHeuristics.UdpVerdictKind.LolbinDatagram =>
                    "Network UDP: LOLBin Datagram",
                UserlandProtocolHeuristics.UdpVerdictKind.SuspiciousPath =>
                    "Network UDP: Datagram from Suspicious Path",
                UserlandProtocolHeuristics.UdpVerdictKind.ClassicMalwarePort =>
                    "Network UDP: Classic Malware Port",
                UserlandProtocolHeuristics.UdpVerdictKind.SocketExplosion =>
                    "Network UDP: Socket Explosion",
                _ => "Network UDP: Anomaly",
            };

            string key = $"{rule}:{pid}:{port}";
            if (!ShouldAlert(key)) return;

            bool weak = kind == UserlandProtocolHeuristics.UdpVerdictKind.SuspiciousPath ||
                        kind == UserlandProtocolHeuristics.UdpVerdictKind.SocketExplosion;

            await _detectionEngine.EmitAsync(new DetectionEvent
            {
                RuleName = rule,
                Evidence = $"UDP bind {local}:{port} by '{name}' (PID {pid})" +
                           (sockets > 1 ? $", {sockets} UDP sockets" : ""),
                Reasoning = kind switch
                {
                    UserlandProtocolHeuristics.UdpVerdictKind.LolbinDatagram =>
                        "A script host / LOLBin bound a UDP socket. UDP is a common C2 and tunneling channel " +
                        "(DNS, QUIC, custom datagram C2) that TCP-only monitors miss. LogOnly; kill requires a chain.",
                    UserlandProtocolHeuristics.UdpVerdictKind.SuspiciousPath =>
                        "A binary from Temp/Downloads bound UDP. Common for portable tools; logged only.",
                    UserlandProtocolHeuristics.UdpVerdictKind.ClassicMalwarePort =>
                        $"UDP port {port} is a classic malware/legacy-service port (TFTP/SNMP/Slammer/RAT). Weak indicator.",
                    UserlandProtocolHeuristics.UdpVerdictKind.SocketExplosion =>
                        "One process holds an unusually large UDP bind set - scan, stun-harvest, or datagram C2 fan-out. LogOnly.",
                    _ => "UDP bind anomaly.",
                },
                Confidence = UserlandProtocolHeuristics.ConfidenceFor(kind),
                Tier = DetectionTier.Tier2Indicator,
                AuthorizedResponse = ResponseAction.LogOnly,
                ProcessName = name,
                ProcessId = pid,
                SignalType = SignalType.SuspiciousProcess,
                Metadata = ProtocolEmitMeta.Create(path, local, port, weak, "UDP"),
            }).ConfigureAwait(false);
        }

        private bool ShouldAlert(string key)
        {
            lock (_alerted)
            {
                if (_alerted.Contains(key)) return false;
                _alerted.Add(key);
                if (_alerted.Count > 400) _alerted.Clear();
                return true;
            }
        }
    }
}
