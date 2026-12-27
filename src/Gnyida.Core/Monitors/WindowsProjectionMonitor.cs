using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net.NetworkInformation;
using System.ServiceProcess;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core
{
    /// <summary>
    /// Windows screen-projection watch (Miracast, "Projecting to this PC", Wi-Fi Direct). CastDeviceGuard only
    /// covers browser Cast (8008/8009); this covers the Windows side:
    ///   - a listener on TCP 7236 (Miracast/Wi-Fi Display session control) or 7250 (Miracast over
    ///     infrastructure, MS-MICE): this PC accepting projection;
    ///   - a Wi-Fi Direct virtual adapter that is up: a peer-to-peer link to another device;
    ///   - the Wi-Fi Direct Services Connection Manager (WFDSConMgrSvc) running.
    /// The first sweep reports what is already present (once); later sweeps report what appears. A state that
    /// goes away and comes back is reported again. Observe-only, Tier2 / LogOnly: nothing is stopped.
    /// Polls every 15 s, which fits projection sessions (they last minutes); a sub-15-second listener can be missed.
    /// </summary>
    public sealed class WindowsProjectionMonitor : BackgroundService
    {
        private static readonly TimeSpan ScanInterval = TimeSpan.FromSeconds(15);
        internal const string WifiDirectService = "WFDSConMgrSvc";

        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<WindowsProjectionMonitor> _logger;
        private HashSet<string> _present = new(StringComparer.Ordinal);

        public WindowsProjectionMonitor(DetectionEngine detectionEngine, ILogger<WindowsProjectionMonitor> logger)
        {
            _detectionEngine = detectionEngine;
            _logger = logger;
        }

        internal enum FindingKind { ProjectionListener, WifiDirectAdapter, WifiDirectService }

        internal readonly struct Finding
        {
            public Finding(FindingKind kind, string key, string detail, int pid = 0, string processName = "")
            {
                Kind = kind; Key = key; Detail = detail; Pid = pid; ProcessName = processName;
            }
            public FindingKind Kind { get; }
            /// <summary>Identity used for "new since last sweep".</summary>
            public string Key { get; }
            public string Detail { get; }
            public int Pid { get; }
            public string ProcessName { get; }
        }

        internal static bool IsProjectionPort(int port) => port == 7236 || port == 7250;

        internal static bool IsWifiDirectAdapter(string? description) =>
            !string.IsNullOrEmpty(description) &&
            description!.IndexOf("Wi-Fi Direct", StringComparison.OrdinalIgnoreCase) >= 0;

        /// <summary>Findings whose key was not present in the previous sweep. Pure (InternalsVisibleTo Gnyida.Tests).</summary>
        internal static List<Finding> NewSince(ISet<string> previous, IEnumerable<Finding> current) =>
            current.Where(f => !previous.Contains(f.Key)).GroupBy(f => f.Key).Select(g => g.First()).ToList();

        /// <summary>Builds the Tier2 report for one finding. Pure (InternalsVisibleTo Gnyida.Tests).</summary>
        internal static DetectionEvent BuildDetection(Finding f, bool presentAtStartup)
        {
            string rule, reasoning; double confidence;
            switch (f.Kind)
            {
                case FindingKind.ProjectionListener:
                    rule = "Projection: PC Accepting Screen Projection";
                    confidence = 0.60;
                    reasoning = "A listener on the Miracast ports means another device can project to, or open a display " +
                                "session with, this PC. On a PC that never receives projection this is unexpected.";
                    break;
                case FindingKind.WifiDirectAdapter:
                    rule = "Projection: Wi-Fi Direct Link Up";
                    confidence = 0.50;
                    reasoning = "A Wi-Fi Direct link is a peer-to-peer network to a nearby device (projection, phone " +
                                "link, printers). It bypasses the router and its firewall.";
                    break;
                default:
                    rule = "Projection: Wi-Fi Direct Service Running";
                    confidence = 0.40;
                    reasoning = "The Wi-Fi Direct connection manager runs while Windows pairs with or talks to a " +
                                "Wi-Fi Direct device (projection, wireless displays, printers).";
                    break;
            }
            var metadata = new Dictionary<string, string> { ["ProjectionKind"] = f.Kind.ToString(), ["Detail"] = f.Detail };
            if (f.Pid > 0) metadata["OwningPid"] = f.Pid.ToString(System.Globalization.CultureInfo.InvariantCulture);
            return new DetectionEvent
            {
                RuleName = rule,
                ProcessName = string.IsNullOrEmpty(f.ProcessName) ? "unknown" : f.ProcessName,
                ProcessId = f.Pid,
                Tier = DetectionTier.Tier2Indicator,
                AuthorizedResponse = ResponseAction.LogOnly,
                SignalType = SignalType.Generic,
                Confidence = confidence,
                Evidence = f.Detail + (presentAtStartup ? " (present when Gnyida started)" : " (new)"),
                Reasoning = reasoning + " Tier2 indicator only (LogOnly).",
                Metadata = metadata
            };
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[WindowsProjectionMonitor] Started - Miracast listeners, Wi-Fi Direct link/service, observe-only");
            try { await Task.Delay(TimeSpan.FromSeconds(20), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }

            bool first = true;
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    var current = Collect();
                    foreach (var f in NewSince(_present, current))
                    {
                        ct.ThrowIfCancellationRequested();
                        await _detectionEngine.EmitAsync(BuildDetection(f, first)).ConfigureAwait(false);
                    }
                    _present = new HashSet<string>(current.Select(f => f.Key), StringComparer.Ordinal);
                    first = false;
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[WindowsProjectionMonitor] Sweep failed"); }
                try { await Task.Delay(ScanInterval, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
        }

        private List<Finding> Collect()
        {
            var findings = new List<Finding>();

            var listeners = new List<(int Port, int Pid)>();
            NativeConnectionTable.Enumerate(includeUdp: false, row =>
            {
                if (row.IsListening && IsProjectionPort(row.LocalPort)) listeners.Add((row.LocalPort, row.Pid));
                return listeners.Count < 32;
            });
            foreach (var (port, pid) in listeners.Distinct())
            {
                string name = ProcessName(pid);
                findings.Add(new Finding(FindingKind.ProjectionListener, $"listen:{port}:{pid}",
                    $"TCP {port} listening, owned by '{name}' (PID {pid})", pid, name));
            }

            try
            {
                foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != OperationalStatus.Up || !IsWifiDirectAdapter(nic.Description)) continue;
                    findings.Add(new Finding(FindingKind.WifiDirectAdapter, "adapter:" + nic.Id,
                        $"Wi-Fi Direct adapter '{nic.Description}' ({nic.Name}) is up"));
                }
            }
            catch (NetworkInformationException ex) { _logger.LogDebug(ex, "[WindowsProjectionMonitor] Adapter enumeration failed"); }

            try
            {
                using var sc = new ServiceController(WifiDirectService);
                if (sc.Status == ServiceControllerStatus.Running)
                    findings.Add(new Finding(FindingKind.WifiDirectService, "service:" + WifiDirectService,
                        $"Service {WifiDirectService} (Wi-Fi Direct Services Connection Manager) is running"));
            }
            catch (InvalidOperationException ex)
            {
                // Service not installed on this edition.
                _logger.LogDebug(ex, "[WindowsProjectionMonitor] {Service} not available", WifiDirectService);
            }
            return findings;
        }

        private string ProcessName(int pid)
        {
            if (pid <= 4) return pid == 4 ? "System" : "unknown";
            try
            {
                using var p = Process.GetProcessById(pid);
                return p.ProcessName;
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[WindowsProjectionMonitor] Name lookup failed for PID {Pid}", pid);
                return "unknown";
            }
        }
    }
}
