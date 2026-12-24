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
    // VoIP Session Monitor - SIP/STUN/H.323/IAX/MGCP + RTP-like binds
    // Work-first: Discord/Teams/Zoom/Steam/browsers never emit.
    // 
    public sealed class VoipSessionMonitor : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<VoipSessionMonitor> _logger;
        private readonly ProcessAncestryCache? _ancestry;
        private readonly ContextBus? _bus;
        private readonly HashSet<string> _alerted = new(StringComparer.OrdinalIgnoreCase);
        private IDisposable? _subscription;
        private static readonly TimeSpan ScanInterval = TimeSpan.FromSeconds(3);

        public VoipSessionMonitor(
            DetectionEngine detectionEngine,
            ILogger<VoipSessionMonitor> logger,
            ProcessAncestryCache? ancestry = null,
            ContextBus? bus = null)
        {
            _detectionEngine = detectionEngine;
            _logger = logger;
            _ancestry = ancestry;
            _bus = bus;
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[VoipSessionMonitor] Started - SIP/STUN/RTP-like UDP binds (no packet capture)");
            _subscription = _bus?.Subscribe<ProtocolFlowSignal>(OnProtocolFlowAsync, nameof(VoipSessionMonitor));

            try { await Task.Delay(TimeSpan.FromSeconds(10), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }

            while (!ct.IsCancellationRequested)
            {
                try { await ScanBindsAsync().ConfigureAwait(false); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[VoipSessionMonitor] scan error"); }

                try { await Task.Delay(ScanInterval, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }

            _subscription?.Dispose();
            _subscription = null;
        }

        public override async Task StopAsync(CancellationToken cancellationToken)
        {
            _subscription?.Dispose();
            _subscription = null;
            await base.StopAsync(cancellationToken).ConfigureAwait(false);
        }

        private Task OnProtocolFlowAsync(ProtocolFlowSignal signal)
        {
            if (signal == null || signal.IsExpired) return Task.CompletedTask;
            int port = signal.RemotePort > 0 ? signal.RemotePort : signal.LocalPort;
            if (!UserlandProtocolHeuristics.IsVoipSignalingPort(port)) return Task.CompletedTask;
            return ConsiderAsync(signal.ProcessName, signal.ImagePath, signal.ProcessId, port, rtpCount: 0, signaling: true);
        }

        private async Task ScanBindsAsync()
        {
            var binds = NativeUdpTable.Snapshot();
            var rtpCounts = new Dictionary<int, int>();
            foreach (var b in binds)
            {
                if (b.Pid <= 4) continue;
                if (UserlandProtocolHeuristics.IsClassicRtpPort(b.LocalPort))
                    rtpCounts[b.Pid] = rtpCounts.TryGetValue(b.Pid, out var n) ? n + 1 : 1;
            }

            int myPid = System.Net48Environment.ProcessId;
            foreach (var b in binds)
            {
                if (b.Pid <= 4 || b.Pid == myPid) continue;
                var (name, path) = ProtocolProcessLookup.Resolve(b.Pid, _ancestry);
                bool signaling = UserlandProtocolHeuristics.IsVoipSignalingPort(b.LocalPort);
                int rtp = rtpCounts.TryGetValue(b.Pid, out var c) ? c : 0;
                await ConsiderAsync(name, path, b.Pid, b.LocalPort, rtp, signaling).ConfigureAwait(false);
            }
        }

        private async Task ConsiderAsync(
            string name, string? path, int pid, int port, int rtpCount, bool signaling)
        {
            var kind = UserlandProtocolHeuristics.ClassifyVoip(name, path, port, rtpCount, signaling);
            if (kind == UserlandProtocolHeuristics.VoipVerdictKind.None) return;

            string rule = kind switch
            {
                UserlandProtocolHeuristics.VoipVerdictKind.SipUnexpected =>
                    "Network VoIP: SIP from Unexpected Process",
                UserlandProtocolHeuristics.VoipVerdictKind.StunUnexpected =>
                    "Network VoIP: STUN/TURN from Unexpected Process",
                UserlandProtocolHeuristics.VoipVerdictKind.HiddenRtpBinds =>
                    "Network VoIP: Hidden RTP-like Binds",
                _ => "Network VoIP: Session",
            };

            string key = $"{rule}:{pid}:{port}";
            if (!ShouldAlert(key)) return;

            bool script = UserlandProtocolHeuristics.IsScriptHost(name);
            string label = UserlandProtocolHeuristics.VoipPortLabel(port);

            await _detectionEngine.EmitAsync(new DetectionEvent
            {
                RuleName = rule,
                Evidence = $"{label} UDP port {port} on '{name}' (PID {pid})" +
                           (rtpCount > 0 ? $", {rtpCount} RTP-like binds" : "") +
                           (string.IsNullOrEmpty(path) ? "" : $", path={path}"),
                Reasoning = kind switch
                {
                    UserlandProtocolHeuristics.VoipVerdictKind.SipUnexpected =>
                        "SIP (5060/5061) from a process that is not a known comms/game/browser app. " +
                        "Stalkerware and covert RATs reuse SIP; Discord/Teams/Zoom are skipped. " +
                        "Userland cannot parse SIP payloads without a driver. LogOnly observe fuel.",
                    UserlandProtocolHeuristics.VoipVerdictKind.StunUnexpected =>
                        "STUN/TURN/H.323/IAX signaling from an unexpected process. WebRTC in Chrome/Edge is skipped. " +
                        "A LOLBin doing STUN is a hidden media/C2 channel. LogOnly.",
                    UserlandProtocolHeuristics.VoipVerdictKind.HiddenRtpBinds =>
                        "A script host or Temp/Downloads binary holds multiple even UDP ports in the classic RTP band. " +
                        "That is the userland shape of a hidden voice session. Known comms apps never reach this rule.",
                    _ => "VoIP-like UDP session.",
                },
                Confidence = UserlandProtocolHeuristics.ConfidenceFor(kind, script),
                Tier = DetectionTier.Tier2Indicator,
                AuthorizedResponse = ResponseAction.LogOnly,
                ProcessName = name,
                ProcessId = pid,
                SignalType = script ? SignalType.SuspiciousProcess : SignalType.Generic,
                Metadata = ProtocolEmitMeta.Create(path, "udp", port, weak: false, label),
            }).ConfigureAwait(false);
        }

        private bool ShouldAlert(string key)
        {
            lock (_alerted)
            {
                if (_alerted.Contains(key)) return false;
                _alerted.Add(key);
                if (_alerted.Count > 300) _alerted.Clear();
                return true;
            }
        }
    }
}
