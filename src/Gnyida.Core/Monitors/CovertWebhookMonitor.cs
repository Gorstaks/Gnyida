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
    /// Stealers' webhook exfil without TLS intercept: DNS to a callback sink
    /// or Discord/Telegram/Slack bot host, plus HTTPS, from a script host or
    /// Temp/Downloads. Official Discord/Slack/Telegram and browsers skipped.
    /// </summary>
    public sealed class CovertWebhookMonitor : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<CovertWebhookMonitor> _logger;
        private readonly ProcessAncestryCache? _ancestry;
        private readonly HashSet<string> _alerted = new(StringComparer.OrdinalIgnoreCase);
        private static readonly TimeSpan ScanInterval = TimeSpan.FromSeconds(4);

        public CovertWebhookMonitor(
            DetectionEngine detectionEngine,
            ILogger<CovertWebhookMonitor> logger,
            ProcessAncestryCache? ancestry = null)
        {
            _detectionEngine = detectionEngine;
            _logger = logger;
            _ancestry = ancestry;
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[CovertWebhookMonitor] Started - webhook/bot-API exfil from unexpected processes");
            try { await Task.Delay(TimeSpan.FromSeconds(12), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }

            while (!ct.IsCancellationRequested)
            {
                try { await ScanAsync().ConfigureAwait(false); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[CovertWebhookMonitor] scan error"); }

                try { await Task.Delay(ScanInterval, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
        }

        private async Task ScanAsync()
        {
            var httpsPids = NativeTcpTable.HttpsOwnerPids();
            bool dedicatedDns = CovertWebhookSightings.SeenDedicatedRecently(TimeSpan.FromMinutes(10));
            if (!dedicatedDns && httpsPids.Count == 0)
                return;

            int myPid = System.Net48Environment.ProcessId;
            foreach (var pid in httpsPids)
            {
                if (pid <= 4 || pid == myPid) continue;
                var (name, path) = ProtocolProcessLookup.Resolve(pid, _ancestry);
                bool commsDns = CovertWebhookSightings.SeenCommsFor(pid, TimeSpan.FromMinutes(10));
                var kind = UserlandProtocolHeuristics.ClassifyWebhook(
                    name, path, hasHttps: true, dedicatedDns, commsDns, urlInContent: false);
                if (kind == UserlandProtocolHeuristics.WebhookKind.None) continue;

                await EmitAsync(kind, name, path, pid, https: true, dedicatedDns, commsDns, urlInContent: false)
                    .ConfigureAwait(false);
            }

            if (!dedicatedDns) return;

            // Dedicated-sink DNS with no HTTPS yet (lookup then POST). Script hosts only.
            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    if (p.Id <= 4 || p.Id == myPid || httpsPids.Contains(p.Id)) continue;
                    if (!UserlandProtocolHeuristics.IsScriptHost(p.ProcessName)) continue;
                    var (name, path) = ProtocolProcessLookup.Resolve(p.Id, _ancestry);
                    var kind = UserlandProtocolHeuristics.ClassifyWebhook(
                        name, path, hasHttps: false, dedicatedDnsRecently: true,
                        commsDnsRecently: false, urlInContent: false);
                    if (kind == UserlandProtocolHeuristics.WebhookKind.None) continue;
                    await EmitAsync(kind, name, path, p.Id, https: false, dedicatedDns, commsDns: false, urlInContent: false)
                        .ConfigureAwait(false);
                }
                catch (Exception ex) { /* process exited */ _logger.LogDebug(ex, "[CovertWebhookMonitor] ScanAsync failed"); }
                finally { p.Dispose(); }
            }
        }

        private async Task EmitAsync(
            UserlandProtocolHeuristics.WebhookKind kind,
            string name, string? path, int pid, bool https, bool dedicatedDns, bool commsDns, bool urlInContent)
        {
            string rule = kind switch
            {
                UserlandProtocolHeuristics.WebhookKind.DedicatedSink =>
                    "Covert Webhook: Disposable Sink",
                UserlandProtocolHeuristics.WebhookKind.CommsPlatformAbuse =>
                    "Covert Webhook: Comms Platform from Unexpected Process",
                UserlandProtocolHeuristics.WebhookKind.UrlInContent =>
                    "Covert Webhook: URL in Command Line",
                UserlandProtocolHeuristics.WebhookKind.CommsPlatformUnstaged =>
                    UserlandProtocolHeuristics.CommsUnstagedRuleName,
                _ => "Covert Webhook: Exfil",
            };

            string key = $"{rule}:{pid}";
            if (!ShouldAlert(key)) return;

            if (kind == UserlandProtocolHeuristics.WebhookKind.CommsPlatformUnstaged)
            {
                // Observe-only seed. Never kill-grade alone: BehavioralCorrelationEngine promotes it only
                // together with a credential-store read from the same process lifetime.
                var meta = ProtocolEmitMeta.Create(path, "comms-platform", 443, weak: false, "HTTPS");
                meta[UserlandProtocolHeuristics.CommsUnstagedMarker] = "true";
                await _detectionEngine.EmitAsync(new DetectionEvent
                {
                    RuleName = rule,
                    Evidence = $"'{name}' (PID {pid}) https={https} commsDns={commsDns}" +
                               (string.IsNullOrEmpty(path) ? "" : $", path={path}"),
                    Reasoning = "A process that is not a verified Discord/Telegram/Slack identity resolved a comms-platform " +
                        "bot-API host and holds HTTPS. Unsigned apps do this legitimately, so this alone is observe-only; " +
                        "with a credential-store read from the same process it completes the credential-harvest chain.",
                    Confidence = UserlandProtocolHeuristics.ConfidenceFor(kind),
                    Tier = DetectionTier.Tier2Indicator,
                    AuthorizedResponse = ResponseAction.LogOnly,
                    ProcessName = name,
                    ProcessId = pid,
                    SignalType = SignalType.Generic,
                    Metadata = meta,
                }).ConfigureAwait(false);
                return;
            }

            await _detectionEngine.EmitAsync(new DetectionEvent
            {
                RuleName = rule,
                Evidence = $"'{name}' (PID {pid}) https={https} dedicatedSinkDns={dedicatedDns} " +
                           $"commsDns={commsDns} urlInCmd={urlInContent}" +
                           (string.IsNullOrEmpty(path) ? "" : $", path={path}"),
                Reasoning = kind switch
                {
                    UserlandProtocolHeuristics.WebhookKind.DedicatedSink =>
                        "A non-browser process contacted a disposable HTTP callback host " +
                        "(disposable request-capture service). Credential-exfil sink. Kill-grade C2.",
                    UserlandProtocolHeuristics.WebhookKind.CommsPlatformAbuse =>
                        "Script host or Temp/Downloads binary has HTTPS after Discord/Telegram/Slack bot-API DNS " +
                        "from this PID. Official Discord/Telegram/Slack apps never emit this rule. Kill-grade C2.",
                    UserlandProtocolHeuristics.WebhookKind.UrlInContent =>
                        "A webhook URL is on the command line (scripted exfil). Kill-grade C2.",
                    _ => "Webhook-shaped exfil.",
                },
                Confidence = UserlandProtocolHeuristics.ConfidenceFor(kind),
                Tier = DetectionTier.Tier1Behavioral,
                AuthorizedResponse = ResponseAction.KillProcessTree,
                ProcessName = name,
                ProcessId = pid,
                SignalType = SignalType.NetworkC2,
                Family = TerminalFamily.C2Beacon,
                Metadata = ProtocolEmitMeta.Create(path, "webhook", 443, weak: false, "HTTPS"),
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
