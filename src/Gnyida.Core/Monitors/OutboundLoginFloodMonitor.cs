using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
namespace Gnyida.Core
{
    /// <summary>
    /// Catches an online login cracker running on this machine under any file name. The cracker makes one connection
    /// per guess to a single service port and keeps many open in parallel; that shape (see
    /// <see cref="ConnectionFanOutTracker"/>) is read from the kernel TCP table every two seconds.
    ///
    /// Tiers:
    ///   - Tier1 / KillProcessTree: remote-logon service ports (SSH, FTP, Telnet, mail, SMB, RDP, VNC, WinRM, LDAP) when
    ///     the process image is known and is not a Windows system image. Kill authority rests on the connection
    ///     behavior, which the process cannot hide by renaming itself.
    ///   - Tier2 / LogOnly: database and cache ports, where connection pools and per-request clients make the same
    ///     shape without malice, and any process whose image could not be resolved (identity unknown never authorizes a kill).
    ///
    /// Web ports (80, 443, 8080) are not watched: browsers and downloaders open many parallel connections there.
    /// Form-based HTTP guessing is covered by the command-line rule instead. Loopback targets are ignored.
    /// </summary>
    public sealed class OutboundLoginFloodMonitor : BackgroundService
    {
        private static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(2);
        // Ports where a login cracker is a plausible cause and ordinary software rarely churns connections.
        private static readonly HashSet<int> LogonPorts = new()
        {
            21, 22, 23, 25, 110, 119, 139, 143, 389, 445, 465, 587, 636, 993, 995, 1080, 3389, 5060, 5222, 5900, 5901, 5985, 5986
        };
        // Pooled or per-request clients make the same shape legitimately: observe only.
        private static readonly HashSet<int> PooledPorts = new() { 1433, 1521, 3306, 5432, 6379, 11211, 27017 };
        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<OutboundLoginFloodMonitor> _logger;
        private readonly ConnectionFanOutTracker _tracker = new();
        public OutboundLoginFloodMonitor(DetectionEngine detectionEngine, ILogger<OutboundLoginFloodMonitor> logger)
        {
            _detectionEngine = detectionEngine;
            _logger = logger;
        }
        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[OutboundLoginFloodMonitor] Started - per-process connection churn to remote logon ports");
            try { await Task.Delay(TimeSpan.FromSeconds(10), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    var verdicts = _tracker.Observe(ReadSnapshot(), DateTime.UtcNow);
                    foreach (var verdict in verdicts)
                        await EmitAsync(verdict).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[OutboundLoginFloodMonitor] Scan failed"); }
                try { await Task.Delay(PollInterval, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
        }
        private static List<FanOutSample> ReadSnapshot()
        {
            var samples = new List<FanOutSample>();
            NativeConnectionTable.Enumerate(includeUdp: false, row =>
            {
                if (row.Protocol != "TCP" || row.Pid <= 4) return true;
                if (!LogonPorts.Contains(row.RemotePort) && !PooledPorts.Contains(row.RemotePort)) return true;
                if (row.RemoteAddress.StartsWith("127.", StringComparison.Ordinal) || row.RemoteAddress == "[::1]" ||
                    row.RemoteAddress == "0.0.0.0" || row.RemoteAddress == "[::]") return true;
                bool active = row.State == "ESTABLISHED" || row.State == "SYN_SENT" || row.State == "SYN_RECEIVED";
                samples.Add(new FanOutSample(row.Pid, row.RemoteAddress, row.RemotePort, row.LocalPort, active));
                return true;
            });
            return samples;
        }
        private static string ResolveImage(int pid, out string name)
        {
            name = "unknown";
            try
            {
                using var proc = Process.GetProcessById(pid);
                name = proc.ProcessName;
                return proc.MainModule?.FileName ?? "";
            }
            catch (Exception) { return ""; } // exited, protected or inaccessible: identity stays unknown
        }
        private Task EmitAsync(FanOutVerdict v)
        {
            var image = ResolveImage(v.Pid, out var name);
            bool imageKnown = image.Length > 0;
            bool systemImage = imageKnown && SecurityValidation.IsWindowsSystemImage(image);
            bool killable = LogonPorts.Contains(v.RemotePort) && imageKnown && !systemImage;
            string evidence = $"Process {name} (PID {v.Pid}) used {v.DistinctLocalPorts} different local ports within {v.WindowSeconds} s " +
                              $"(peak {v.PeakConcurrent} open at once) to reach {v.Remote}:{v.RemotePort}. " +
                              (killable ? "" : imageKnown ? "Observation only for this port or image." : "Image path unavailable, so identity is unknown: observation only.");
            var metadata = new Dictionary<string, string>
            {
                ["RemoteAddress"] = v.Remote,
                ["RemotePort"] = v.RemotePort.ToString(CultureInfo.InvariantCulture),
                ["DistinctLocalPorts"] = v.DistinctLocalPorts.ToString(CultureInfo.InvariantCulture),
                ["PeakConcurrent"] = v.PeakConcurrent.ToString(CultureInfo.InvariantCulture),
                ["ImageKnown"] = imageKnown ? "true" : "false",
                ["Technique"] = "T1110"
            };
            _logger.LogWarning("[OutboundLoginFloodMonitor] {Name} (PID {Pid}) -> {Remote}:{Port} ports={Ports} peak={Peak} killable={Killable}",
                name, v.Pid, v.Remote, v.RemotePort, v.DistinctLocalPorts, v.PeakConcurrent, killable);
            if (!killable)
            {
                return _detectionEngine.EmitAsync(new DetectionEvent
                {
                    RuleName = "Credential Attack: Connection Churn To Logon Service",
                    ProcessName = name,
                    ProcessId = v.Pid,
                    SignalType = SignalType.Generic, // keep a terminal SignalType off an observation
                    Confidence = 0.65,
                    Tier = DetectionTier.Tier2Indicator,
                    AuthorizedResponse = ResponseAction.LogOnly,
                    Evidence = evidence,
                    Reasoning = "One process opened many short connections to a single service port, which is how an online password guesser behaves. Pooled database clients and some admin tools do the same, so this is observation only.",
                    Metadata = metadata
                });
            }
            return _detectionEngine.EmitAsync(new DetectionEvent
            {
                RuleName = "Credential Attack: Login Flood Against Remote Service",
                ProcessName = name,
                ProcessId = v.Pid,
                SignalType = SignalType.SuspiciousProcess,
                Family = TerminalFamily.CredentialDump,
                Confidence = 0.90,
                Tier = DetectionTier.Tier1Behavioral,
                AuthorizedResponse = ResponseAction.KillProcessTree,
                Evidence = evidence,
                Reasoning = "A non-system process is making a new connection per attempt to a remote logon service, many in parallel. That is the traffic of an online login cracker (MITRE T1110) regardless of the file name.",
                Metadata = metadata
            });
        }
    }
}
