using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.ServiceProcess;
using Microsoft.Win32;
using System.Linq;
using System.Management;
using System.Threading;
using System.Threading.Tasks;
using System.Xml;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core
{
    // Each reader runs independently. No observation is passed to the isolation tracker.
    public abstract class CoverageReader : BackgroundService, ISensorProgressSource
    {
        public SensorProgress Progress { get; } = new(TimeSpan.FromMinutes(3));
        protected string Scope { get; set; } = "";
        private readonly DetectionEngine _engine;
        private readonly ILogger _log;
        private readonly string _name;
        private readonly Dictionary<string, DateTime> _last = new(StringComparer.Ordinal);
        protected CoverageReader(DetectionEngine engine, ILogger log, string name)
        {
            _engine = engine;
            _log = log;
            _name = name;
        }

        protected abstract List<DetectionEvent> Read(DateTime now, CancellationToken ct);

        internal static DetectionEvent Notice(string name, string evidence) => new()
        {
            RuleName = name,
            Evidence = evidence,
            Reasoning = "Check the original records and authorized administrative activity before drawing conclusions.",
            ProcessName = "SYSTEM",
            SignalType = SignalType.Generic,
            Tier = DetectionTier.Tier2Indicator,
            AuthorizedResponse = ResponseAction.LogOnly,
            Confidence = 0.45,
            Metadata = new Dictionary<string, string> { ["CoverageObservation"] = "true" }
        };

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            // Keep synchronous WMI and event log reads off the service startup path.
            await Task.Yield();
            bool failed = false;
            while (!ct.IsCancellationRequested)
            {
                var now = DateTime.UtcNow;
                List<DetectionEvent> findings;
                try
                {
                    Scope = _name;
                    findings = Read(now, ct);
                    Progress.Scope = Scope;
                    if (Scope.StartsWith("Limited: ", StringComparison.Ordinal)) Progress.Failed(Scope);
                    else Progress.Succeeded();
                    if (failed) findings.Add(Notice(_name + " reader recovered", "The read error cleared. Check that the source is still configured."));
                    failed = false;
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
                catch (Exception ex)
                {
                    Progress.Scope = _name;
                    Progress.Failed(_name + " reader unavailable. Check source configuration and permissions.");
                    _log.LogDebug(ex, "{Reader} read failed", _name);
                    findings = new List<DetectionEvent> { Notice(_name + " reader unavailable",
                        "Check permissions and source configuration. Observations may be missing.") };
                    failed = true;
                }
                var present = new HashSet<string>(findings.Select(x => x.RuleName), StringComparer.Ordinal);
                foreach (var key in _last.Keys.Where(k => !present.Contains(k)).ToArray()) _last.Remove(key);
                foreach (var finding in findings)
                {
                    if (_last.TryGetValue(finding.RuleName, out var previous) && now - previous < TimeSpan.FromMinutes(15)) continue;
                    try
                    {
                        await _engine.EmitAsync(finding).ConfigureAwait(false);
                        _last[finding.RuleName] = now;
                    }
                    catch (Exception ex) when (!(ex is OperationCanceledException))
                    {
                        _log.LogWarning(ex, "{Reader} notice delivery failed", _name);
                    }
                }
                await Task.Delay(TimeSpan.FromMinutes(1), ct).ConfigureAwait(false);
            }
        }
    }

    public sealed class AdapterCaptureMonitor : CoverageReader
    {
        public AdapterCaptureMonitor(DetectionEngine engine, ILogger<AdapterCaptureMonitor> log)
            : base(engine, log, "Adapter capture") { }

        protected override List<DetectionEvent> Read(DateTime now, CancellationToken ct)
        {
            var states = new List<(uint Index, bool? Enabled)>();
            var filters = new List<uint>();
            bool adapterOk = Query(@"root\StandardCimv2",
                "SELECT InterfaceIndex, PromiscuousMode FROM MSFT_NetAdapter WHERE HardwareInterface = TRUE AND InterfaceOperationalStatus = 1",
                row => states.Add((Convert.ToUInt32(row["InterfaceIndex"], CultureInfo.InvariantCulture), row["PromiscuousMode"] as bool?)), ct);
            bool ndisOk = Query(@"root\wmi",
                "SELECT NdisCurrentPacketFilter FROM MSNdis_CurrentPacketFilter WHERE Active = TRUE",
                row => { if (row["NdisCurrentPacketFilter"] is uint filter) filters.Add(filter); }, ct);

            if (!adapterOk && !ndisOk) throw new InvalidOperationException("No adapter status provider available");
            var results = Evaluate(states);
            if (filters.Any(Promiscuous) && !states.Any(x => x.Enabled == true))
                results.Add(Notice("Local driver reports promiscuous mode",
                    "An active network filter accepts promiscuous traffic. Check authorized tracing and virtualization. No packet contents were collected."));
            Scope = !adapterOk || !ndisOk || states.Any(x => !x.Enabled.HasValue)
                ? "Limited: some adapter capture status checks were unavailable."
                : states.Count == 0 && filters.Count == 0 ? "Standby: no active adapter reported."
                : $"Checked {states.Count} physical adapter(s) and {filters.Count} active network filter(s).";
            return results;
        }

        internal static bool Promiscuous(uint flags) => (flags & 0x20u) != 0;

        private static bool Query(string scope, string query, Action<ManagementObject> visit, CancellationToken ct)
        {
            try
            {
                using var search = new ManagementObjectSearcher(scope, query);
                search.Options.Timeout = TimeSpan.FromSeconds(10);
                using var rows = search.Get();
                foreach (ManagementObject row in rows)
                {
                    using (row)
                    {
                        ct.ThrowIfCancellationRequested();
                        visit(row);
                    }
                }
                return true;
            }
            catch (Exception ex) when (ex is ManagementException || ex is UnauthorizedAccessException ||
                                       ex is System.Runtime.InteropServices.COMException)
            {
                BestEffort.Debug(ex, "AdapterCaptureMonitor.Query");
                return false;
            }
        }

        internal static List<DetectionEvent> Evaluate(IEnumerable<(uint Index, bool? Enabled)> states)
        {
            var results = new List<DetectionEvent>();
            var active = new SortedSet<uint>();
            bool missing = false;
            foreach (var item in states)
            {
                if (item.Enabled == true) active.Add(item.Index);
                if (!item.Enabled.HasValue) missing = true;
            }
            if (active.Count > 0) results.Add(Notice("Local adapter in promiscuous mode",
                "Physical interface index " + string.Join(", ", active.Take(8)) +
                " reports promiscuous mode. Diagnostic capture or virtualization can cause this. No packet contents were collected."));
            if (missing) results.Add(Notice("Adapter capture status unknown", "At least one active physical adapter did not report its capture mode."));
            return results;
        }
    }

    public sealed class ForwardedSignInMonitor : CoverageReader
    {
        internal const int Limit = 4096;
        private bool _seenEnabled;
        public ForwardedSignInMonitor(DetectionEngine engine, ILogger<ForwardedSignInMonitor> log)
            : base(engine, log, "Forwarded sign-ins") { }

        protected override List<DetectionEvent> Read(DateTime now, CancellationToken ct)
        {
            const string channel = "ForwardedEvents";
            using var config = new EventLogConfiguration(channel);
            using var subscriptions = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\EventCollector\Subscriptions");
            bool configured = subscriptions != null && subscriptions.SubKeyCount > 0;
            if (!config.IsEnabled)
            {
                if (_seenEnabled || configured) throw new InvalidOperationException("ForwardedEvents was disabled");
                Scope = "Standby: ForwardedEvents is disabled. Other computers are outside this check.";
                return new List<DetectionEvent>();
            }
            _seenEnabled = true;
            var query = new EventLogQuery(channel, PathType.LogName,
                "*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and (EventID=4625 or EventID=4771) and TimeCreated[timediff(@SystemTime) <= 900000]]]")
                { ReverseDirection = true };
            using var reader = new EventLogReader(query);
            int reviewed = 0, kerberos = 0;
            var events = new List<(string Host, long Id, LogonObservation Item)>();
            bool incomplete = false;
            for (int i = 0; i <= Limit; i++)
            {
                ct.ThrowIfCancellationRequested();
                using var record = reader.ReadEvent();
                if (record == null) break;
                if (i == Limit) { incomplete = true; break; }
                try
                {
                    reviewed++;
                    if (record.Id == 4771) kerberos++;
                    var item = BruteForceLogonMonitor.ParseLogon(record.ToXml());
                    if (item.HasValue) events.Add((record.MachineName ?? "", record.RecordId ?? 0, item.Value));
                }
                catch (XmlException) { incomplete = true; }
            }
            var results = Evaluate(events, now, out int eligible, out int computers);
            using var collector = new ServiceController("Wecsvc");
            bool stopped = collector.Status != ServiceControllerStatus.Running;
            var status = stopped ? null : CollectorHealth.Inspect(ct);
            var warning = status?.Warning();
            if (warning != null)
                results.Add(Notice("Event forwarding coverage gap", warning));
            Scope = stopped ? "Limited: Windows Event Collector is stopped." :
                warning != null ? "Limited: " + warning :
                incomplete ? "Limited: some forwarded events were skipped." :
                $"Reviewed {reviewed} forwarded Security record(s) in 15 minutes (4625: {reviewed - kerberos}, 4771: {kerberos}). {eligible} eligible failures from {computers} computer(s). {status?.Checked} collector source(s) active. Delivery may still be incomplete.";
            if (stopped)
                results.Add(Notice("Event collector stopped", "ForwardedEvents is enabled but Windows Event Collector is not running. Recent events from other computers may be missing."));
            if (incomplete) results.Add(Notice("Partial forwarded sign-in coverage",
                "Some forwarded records were malformed or the 4,096-record review limit was reached."));
            return results;
        }

        internal static List<DetectionEvent> Evaluate(IEnumerable<(string Host, long Id, LogonObservation Item)> events, DateTime now) =>
            Evaluate(events, now, out _, out _);

        internal static List<DetectionEvent> Evaluate(IEnumerable<(string Host, long Id, LogonObservation Item)> events, DateTime now,
            out int eligible, out int computers)
        {
            var seen = new HashSet<(string, long, DateTime)>();
            var accepted = new List<(string Host, string Source)>();
            foreach (var e in events.Take(Limit))
            {
                var host = (e.Host ?? "").Trim().TrimEnd('.').ToUpperInvariant();
                var item = e.Item;
                if (host.Length == 0 || host.Length > 255 || host.Any(c => !char.IsLetterOrDigit(c) && c != '.' && c != '-' && c != '_') || e.Id <= 0 || item.Success ||
                    (!item.PasswordEvidence && !item.UnknownAccount) || item.TimeUtc > now ||
                    now - item.TimeUtc > TimeSpan.FromMinutes(15)) continue;
                var source = BruteForceTracker.NormalizeSource(item.Source);
                if (source.Length == 0 || !seen.Add((host, e.Id, item.TimeUtc))) continue;
                accepted.Add((host, source));
            }

            var results = new List<DetectionEvent>();
            eligible = accepted.Count;
            computers = accepted.Select(x => x.Host).Distinct().Count();
            var concentrated = accepted.GroupBy(x => (x.Host, x.Source)).OrderByDescending(g => g.Count()).FirstOrDefault();
            if (concentrated != null && concentrated.Count() >= 10)
                results.Add(Notice("Repeated failures on a reporting computer",
                    $"{concentrated.Count()} failed sign-ins from {concentrated.Key.Source} on {concentrated.Key.Host} in 15 minutes. Check the original Security log."));
            var broad = accepted.GroupBy(x => x.Source)
                .Select(g => new { Source = g.Key, Count = g.Count(), Hosts = g.Select(x => x.Host).Distinct().Count() })
                .Where(g => g.Count >= 12 && g.Hosts >= 3).OrderByDescending(g => g.Hosts).ThenByDescending(g => g.Count).FirstOrDefault();
            if (broad != null) results.Add(Notice("Sign-in failures across multiple computers",
                $"In 15 minutes {broad.Source} appeared in {broad.Count} failures across {broad.Hosts} reporting computers. Review ForwardedEvents and shared service credentials."));
            int hosts = accepted.Select(x => x.Host).Distinct().Count();
            int sources = accepted.Select(x => x.Source).Distinct().Count();
            if (hosts >= 3 && sources >= 8 && accepted.Count >= 24)
                results.Add(Notice("Distributed failures across reporting computers",
                    $"{accepted.Count} failures from {sources} addresses across {hosts} reporting computers in 15 minutes. Shared infrastructure can produce this pattern."));
            return results;
        }
    }
}
