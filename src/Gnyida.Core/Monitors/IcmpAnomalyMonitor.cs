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
    // ICMP Anomaly Monitor - GetIcmpStatisticsEx (IPv4+IPv6)
    // 
    public sealed class IcmpAnomalyMonitor : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<IcmpAnomalyMonitor> _logger;
        private readonly HashSet<string> _alerted = new(StringComparer.OrdinalIgnoreCase);
        private static readonly TimeSpan ScanInterval = TimeSpan.FromSeconds(5);

        private NativeIcmp.Snapshot? _prev;
        private DateTime _prevAt;
        private int _baselineTicks;
        private const int BaselineTicksRequired = 3;

        public IcmpAnomalyMonitor(DetectionEngine detectionEngine, ILogger<IcmpAnomalyMonitor> logger)
        {
            _detectionEngine = detectionEngine;
            _logger = logger;
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[IcmpAnomalyMonitor] Started - ICMP type counters (no kernel driver)");
            try { await Task.Delay(TimeSpan.FromSeconds(10), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }

            while (!ct.IsCancellationRequested)
            {
                try { await ScanAsync().ConfigureAwait(false); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[IcmpAnomalyMonitor] scan error"); }

                try { await Task.Delay(ScanInterval, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
        }

        private async Task ScanAsync()
        {
            var cur = NativeIcmp.Read();
            var now = DateTime.UtcNow;
            if (_prev == null)
            {
                _prev = cur;
                _prevAt = now;
                return;
            }

            double secs = Math.Max(1.0, (now - _prevAt).TotalSeconds);
            uint echoDelta = SaturatingAdd(
                SaturatingSub(cur.InEcho, _prev.InEcho),
                SaturatingSub(cur.OutEcho, _prev.OutEcho));
            uint unreachDelta = SaturatingSub(cur.InUnreach, _prev.InUnreach);
            uint redirectDelta = SaturatingSub(cur.InRedirect, _prev.InRedirect);

            uint echoPerSec = (uint)(echoDelta / secs);
            uint unreachPerSec = (uint)(unreachDelta / secs);

            _prev = cur;
            _prevAt = now;
            if (_baselineTicks < BaselineTicksRequired)
            {
                _baselineTicks++;
                return;
            }

            var kind = UserlandProtocolHeuristics.ClassifyIcmpDelta(
                echoPerSec, redirectDelta, unreachPerSec, true);
            if (kind == UserlandProtocolHeuristics.IcmpVerdictKind.None) return;

            string rule = kind switch
            {
                UserlandProtocolHeuristics.IcmpVerdictKind.RedirectInbound =>
                    "Network ICMP: Redirect Inbound",
                UserlandProtocolHeuristics.IcmpVerdictKind.EchoFlood =>
                    "Network ICMP: Echo Flood",
                UserlandProtocolHeuristics.IcmpVerdictKind.UnreachableStorm =>
                    "Network ICMP: Unreachable Storm",
                _ => "Network ICMP: Anomaly",
            };

            string key = rule;
            if (!ShouldAlert(key)) return;

            bool weak = kind != UserlandProtocolHeuristics.IcmpVerdictKind.RedirectInbound;

            await _detectionEngine.EmitAsync(new DetectionEvent
            {
                RuleName = rule,
                Evidence = $"ICMP delta {secs:0.0}s: echo={echoPerSec}/s unreach={unreachPerSec}/s inbound-redirects={redirectDelta}",
                Reasoning = kind switch
                {
                    UserlandProtocolHeuristics.IcmpVerdictKind.RedirectInbound =>
                        "Inbound ICMP Redirects (type 5 / ICMPv6 137) after a quiet baseline. Classic on-path MITM " +
                        "to poison the host route table. Userland cannot see the packet payload without a driver; " +
                        "the type counter is the honest signal. LogOnly.",
                    UserlandProtocolHeuristics.IcmpVerdictKind.EchoFlood =>
                        "ICMP echo rate exceeded the observe threshold. Could be a ping flood, ICMP tunnel, or a " +
                        "noisy diagnostic. Games and user pings are common; LogOnly.",
                    UserlandProtocolHeuristics.IcmpVerdictKind.UnreachableStorm =>
                        "Destination-unreachable storm - port/host scan residue or path failure. LogOnly.",
                    _ => "ICMP anomaly.",
                },
                Confidence = UserlandProtocolHeuristics.ConfidenceFor(kind),
                Tier = DetectionTier.Tier2Indicator,
                AuthorizedResponse = ResponseAction.LogOnly,
                ProcessName = "SYSTEM",
                ProcessId = 0,
                SignalType = SignalType.Generic,
                Metadata = new Dictionary<string, string>
                {
                    ["Protocol"] = "ICMP",
                    ["EchoPerSec"] = echoPerSec.ToString(),
                    ["UnreachPerSec"] = unreachPerSec.ToString(),
                    ["InboundRedirects"] = redirectDelta.ToString(),
                    ["WeakObserveSeed"] = weak ? "true" : "false",
                },
            }).ConfigureAwait(false);
        }

        private bool ShouldAlert(string key)
        {
            lock (_alerted)
            {
                if (_alerted.Contains(key)) return false;
                _alerted.Add(key);
                if (_alerted.Count > 32) _alerted.Clear();
                return true;
            }
        }

        private static uint SaturatingSub(uint a, uint b) => a >= b ? a - b : 0;
        private static uint SaturatingAdd(uint a, uint b) => a > uint.MaxValue - b ? uint.MaxValue : a + b;
    }
}
