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
    // WFP Net Event Monitor - FwpmNetEventSubscribe0 (user-mode BFE)
    // Covers TCP/UDP/ICMP plus GRE/ESP/AH/SCTP/L2TP/encap.
    // Does not add filters, does not enable audit policy.
    // 
    public sealed class WfpNetEventMonitor : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<WfpNetEventMonitor> _logger;
        private readonly ProcessAncestryCache? _ancestry;
        private readonly TelemetryFusionEngine? _fusion;
        private readonly ContextBus? _bus;
        private readonly HashSet<string> _alerted = new(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<int, int> _dropBurst = new();
        private DateTime _dropWindowStart = DateTime.UtcNow;

        private IntPtr _engine;
        private IntPtr _subscription;
        private FwpmNative.NetEventCallback? _callback;
        private bool _subscribed;
        private DateTime _wfpLastEventUtc;

        public WfpNetEventMonitor(
            DetectionEngine detectionEngine,
            ILogger<WfpNetEventMonitor> logger,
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
            _logger.LogInformation("[WfpNetEventMonitor] Started - WFP net-event subscribe (fwpuclnt, no callout driver)");
            try { await Task.Delay(TimeSpan.FromSeconds(12), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }

            TrySubscribe();

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    if (!_subscribed)
                        TrySubscribe();
                    else if (DateTime.UtcNow - _wfpLastEventUtc > TimeSpan.FromMinutes(8) &&
                             _wfpLastEventUtc != default)
                    {
                        Unsubscribe();
                        TrySubscribe();
                    }
                    await PollUnknownProtosAsync().ConfigureAwait(false);
                    PruneDropWindow();
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[WfpNetEventMonitor] loop error"); }

                try { await Task.Delay(TimeSpan.FromSeconds(15), ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }

            Unsubscribe();
        }

        public override async Task StopAsync(CancellationToken cancellationToken)
        {
            Unsubscribe();
            await base.StopAsync(cancellationToken).ConfigureAwait(false);
        }

        private void TrySubscribe()
        {
            if (_subscribed) return;
            try
            {
                uint err = FwpmNative.FwpmEngineOpen0(null, FwpmNative.RpcCAuthnWinnt, IntPtr.Zero, IntPtr.Zero, out _engine);
                if (err != 0 || _engine == IntPtr.Zero)
                {
                    _logger.LogDebug("[WfpNetEventMonitor] FwpmEngineOpen0 failed 0x{Err:X8} - will retry; ICMP/UDP monitors still cover datagrams", err);
                    return;
                }

                FwpmNative.TryEnableNetEventCollection(_engine);

                _callback = OnNetEvent;
                var sub = new FwpmNative.FWPM_NET_EVENT_SUBSCRIPTION0
                {
                    enumTemplate = IntPtr.Zero,
                    flags = 0,
                    sessionKey = Guid.Empty,
                };
                err = FwpmNative.FwpmNetEventSubscribe0(
                    _engine, ref sub, Marshal.GetFunctionPointerForDelegate(_callback), IntPtr.Zero, out _subscription);
                if (err != 0)
                {
                    _logger.LogDebug("[WfpNetEventMonitor] FwpmNetEventSubscribe0 failed 0x{Err:X8} - BFE net events unavailable on this host", err);
                    FwpmNative.FwpmEngineClose0(_engine);
                    _engine = IntPtr.Zero;
                    _callback = null;
                    return;
                }

                _subscribed = true;
                _wfpLastEventUtc = DateTime.UtcNow;
                _logger.LogInformation("[WfpNetEventMonitor] Subscribed to WFP net events");
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[WfpNetEventMonitor] subscribe failed - graceful degrade");
                Unsubscribe();
            }
        }

        private void Unsubscribe()
        {
            _subscribed = false;
            try
            {
                if (_engine != IntPtr.Zero && _subscription != IntPtr.Zero)
                    FwpmNative.FwpmNetEventUnsubscribe0(_engine, _subscription);
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[WfpNetEventMonitor] unsubscribe"); }
            _subscription = IntPtr.Zero;
            try
            {
                if (_engine != IntPtr.Zero)
                    FwpmNative.FwpmEngineClose0(_engine);
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[WfpNetEventMonitor] engine close"); }
            _engine = IntPtr.Zero;
            _callback = null;
        }

        private void OnNetEvent(IntPtr context, IntPtr netEvent)
        {
            if (netEvent == IntPtr.Zero) return;
            _wfpLastEventUtc = DateTime.UtcNow;
            try
            {
                if (!FwpmNative.TryParseHeader(netEvent, out var parsed)) return;
                HandleParsed(parsed);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[WfpNetEventMonitor] callback parse");
            }
        }

        private void HandleParsed(FwpmNative.ParsedNetEvent ev)
        {
            var (name, path) = string.IsNullOrEmpty(ev.AppPath)
                ? ProtocolProcessLookup.Resolve(ev.Pid, _ancestry)
                : (ProtocolProcessLookup.NameFromPath(ev.AppPath), ev.AppPath);

            if (ev.Pid > 4)
            {
                var telemetry = new NetworkTelemetry
                {
                    Type = "WfpNetEvent",
                    ProcessId = ev.Pid,
                    ProcessName = name,
                    LocalAddress = ev.LocalAddress,
                    LocalPort = ev.LocalPort,
                    RemoteAddress = ev.RemoteAddress,
                    RemotePort = ev.RemotePort,
                    Protocol = UserlandProtocolHeuristics.IpProtocolName(ev.IpProtocol),
                    State = ev.EventType == UserlandProtocolHeuristics.WfpTypeClassifyDrop ? "DROP" : "EVENT",
                    Timestamp = DateTime.UtcNow,
                };
                if (_fusion != null)
                {
                    var ctx = _fusion.FeedEvent(telemetry);
                    _detectionEngine.SubmitTelemetry(ctx);
                }

                _bus?.Publish(new ProtocolFlowSignal
                {
                    SourceMonitor = nameof(WfpNetEventMonitor),
                    ProcessId = ev.Pid,
                    ProcessName = name,
                    Protocol = telemetry.Protocol,
                    IpProtocol = ev.IpProtocol,
                    LocalAddress = ev.LocalAddress,
                    LocalPort = ev.LocalPort,
                    RemoteAddress = ev.RemoteAddress,
                    RemotePort = ev.RemotePort,
                    ImagePath = path ?? "",
                    WfpEventType = ev.EventType.ToString(),
                    Ttl = TimeSpan.FromMinutes(2),
                });
            }

            var kind = UserlandProtocolHeuristics.ClassifyWfpEvent(ev.IpProtocol, ev.EventType, name, path);
            if (kind == UserlandProtocolHeuristics.WfpVerdictKind.None) return;

            if (kind == UserlandProtocolHeuristics.WfpVerdictKind.ClassifyDrop)
            {
                int pidKey = ev.Pid > 0 ? ev.Pid : 0;
                int n = _dropBurst.AddOrUpdate(pidKey, 1, (_, old) => old + 1);
                if (n < 25) return;
                kind = UserlandProtocolHeuristics.WfpVerdictKind.ClassifyDrop;
            }

            _ = EmitWfpAsync(kind, name, path, ev);
        }

        private async Task EmitWfpAsync(
            UserlandProtocolHeuristics.WfpVerdictKind kind,
            string name, string? path, FwpmNative.ParsedNetEvent ev)
        {
            string rule = kind switch
            {
                UserlandProtocolHeuristics.WfpVerdictKind.UnusualIpProtocol =>
                    "Network WFP: Unusual IP Protocol",
                UserlandProtocolHeuristics.WfpVerdictKind.IPsecKernelDrop =>
                    "Network WFP: IPsec Kernel Drop",
                UserlandProtocolHeuristics.WfpVerdictKind.ClassifyDrop =>
                    "Network WFP: Classify Drop Burst",
                _ => "Network WFP: Net Event",
            };

            string proto = UserlandProtocolHeuristics.IpProtocolName(ev.IpProtocol);
            string key = $"{rule}:{ev.Pid}:{proto}:{ev.RemotePort}";
            if (!ShouldAlert(key)) return;

            bool weak = kind == UserlandProtocolHeuristics.WfpVerdictKind.ClassifyDrop;

            await _detectionEngine.EmitAsync(new DetectionEvent
            {
                RuleName = rule,
                Evidence = $"WFP type={ev.EventType} proto={proto}({ev.IpProtocol}) " +
                           $"{ev.LocalAddress}:{ev.LocalPort} -> {ev.RemoteAddress}:{ev.RemotePort} " +
                           $"app='{name}' PID={ev.Pid}",
                Reasoning = kind switch
                {
                    UserlandProtocolHeuristics.WfpVerdictKind.UnusualIpProtocol =>
                        $"Non-TCP/UDP IP protocol {proto} observed via the Windows Filtering Platform user-mode " +
                        "subscription (FwpmNetEventSubscribe). Covers GRE/ESP/AH/SCTP/L2TP/IPv6-encap without a " +
                        "callout driver. VPN IKE/ESP from svchost is skipped. LogOnly.",
                    UserlandProtocolHeuristics.WfpVerdictKind.IPsecKernelDrop =>
                        "WFP reported an IPsec kernel drop. Can be a broken VPN or an attempt to inject into an " +
                        "IPsec SA. LogOnly.",
                    UserlandProtocolHeuristics.WfpVerdictKind.ClassifyDrop =>
                        "Burst of WFP classify-drops for one app - scan, exploit spray, or a firewall fight. LogOnly.",
                    _ => "WFP net event.",
                },
                Confidence = UserlandProtocolHeuristics.ConfidenceFor(kind),
                Tier = DetectionTier.Tier2Indicator,
                AuthorizedResponse = ResponseAction.LogOnly,
                ProcessName = string.IsNullOrEmpty(name) ? "SYSTEM" : name,
                ProcessId = ev.Pid,
                SignalType = SignalType.SuspiciousProcess,
                Metadata = ProtocolEmitMeta.Create(path, ev.RemoteAddress, ev.RemotePort, weak, proto),
            }).ConfigureAwait(false);
        }

        private uint _lastUnknownProtos;
        private bool _unknownBaseline;

        private async Task PollUnknownProtosAsync()
        {
            uint unknown = NativeIpStats.InUnknownProtos();
            if (!_unknownBaseline)
            {
                _lastUnknownProtos = unknown;
                _unknownBaseline = true;
                return;
            }

            if (unknown <= _lastUnknownProtos)
            {
                _lastUnknownProtos = unknown;
                return;
            }

            uint delta = unknown - _lastUnknownProtos;
            _lastUnknownProtos = unknown;
            if (delta < 32) return;
            if (!ShouldAlert("Network WFP: Unknown IP Protocol Counter")) return;

            await _detectionEngine.EmitAsync(new DetectionEvent
            {
                RuleName = "Network WFP: Unusual IP Protocol",
                Evidence = $"GetIpStatisticsEx dwInUnknownProtos rose by {delta} (now {unknown})",
                Reasoning = "The IP stack delivered datagrams with a protocol number it does not handle. " +
                            "Fallback when WFP net events are not collected on this host. LogOnly.",
                Confidence = 0.48,
                Tier = DetectionTier.Tier2Indicator,
                AuthorizedResponse = ResponseAction.LogOnly,
                ProcessName = "SYSTEM",
                ProcessId = 0,
                SignalType = SignalType.Generic,
                Metadata = new Dictionary<string, string>
                {
                    ["Protocol"] = "IP-unknown",
                    ["UnknownProtoDelta"] = delta.ToString(),
                    ["WeakObserveSeed"] = "true",
                },
            }).ConfigureAwait(false);
        }

        private void PruneDropWindow()
        {
            var now = DateTime.UtcNow;
            if (now - _dropWindowStart < TimeSpan.FromSeconds(30)) return;
            _dropWindowStart = now;
            _dropBurst.Clear();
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
