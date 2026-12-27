using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Xml;
using System.Xml.Linq;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
namespace Gnyida.Core
{
    /// <summary>
    /// Watches remote logon results in the Security log (4625 failed logon, 4771 Kerberos pre-authentication failure,
    /// 4624 successful logon) and reports a source address that is guessing credentials. This is the inbound half of
    /// the defense against online login crackers such as THC Hydra, which guess against RDP, SMB, SSH, SQL, FTP and
    /// similar services over the network.
    ///
    /// Tiers:
    ///   - Guessing / Spray / Sustained: Tier2, LogOnly. A burst of failures is a signal, not proof: a person with a stale saved
    ///     password or a misconfigured service produces the same lines.
    ///   - Compromise: a success from a source that failed against the same account several times in the window.
    ///     Tier1 with <see cref="ResponseAction.NetworkIsolate"/> when active response is on. The response engine
    ///     only firewalls public addresses, so a LAN source is reported with the full evidence and not blocked.
    ///
    /// The source address is what the target's TCP stack saw. It is an observation, not attacker identity: NAT and
    /// proxies hide the real origin.
    /// </summary>
    public sealed class BruteForceLogonMonitor : BackgroundService, ISensorProgressSource
    {
        public SensorProgress Progress { get; } = new(TimeSpan.FromSeconds(45)) { Scope = "Windows Security log reads. Audit policy determines which events are recorded." };
        private static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(5);
        private const int MaxEventsPerPoll = 5000;
        private readonly DetectionEngine _detectionEngine;
        private readonly GnyidaConfig _config;
        private readonly ILogger<BruteForceLogonMonitor> _logger;
        private BruteForceTracker _tracker = new();
        private DistributedLogonTracker _distributed = new();
        private readonly LoginLogHealth _health = new();
        private long _lastRecordId;
        public BruteForceLogonMonitor(DetectionEngine detectionEngine, GnyidaConfig config, ILogger<BruteForceLogonMonitor> logger)
        {
            _detectionEngine = detectionEngine;
            _config = config ?? new GnyidaConfig();
            _logger = logger;
        }
        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[BruteForceLogonMonitor] Started - per-source failed-logon tracking (4625/4771/4624)");
            try { await Task.Delay(TimeSpan.FromSeconds(12), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
            bool loggedUnavailable = false;
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await PollAsync(loggedUnavailable, ct).ConfigureAwait(false);
                    loggedUnavailable = false;
                }
                catch (OperationCanceledException) { break; }
                catch (UnauthorizedAccessException ex)
                {
                    if (!loggedUnavailable) _logger.LogWarning(ex, "[BruteForceLogonMonitor] Security log is not readable; brute-force detection has no coverage");
                    loggedUnavailable = true;
                }
                catch (Exception ex)
                {
                    if (!loggedUnavailable) _logger.LogWarning(ex, "[BruteForceLogonMonitor] Poll failed; will retry");
                    loggedUnavailable = true;
                }
                if (loggedUnavailable) Progress.Failed("Windows Security log polling failed. Sign-ins may be missing.");
                var transition = _health.Update("Windows Security", !loggedUnavailable);
                if (transition != null) await _detectionEngine.EmitAsync(transition).ConfigureAwait(false);
                try { await Task.Delay(PollInterval, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
        }
        internal static bool LogRestarted(long cursor, long newest) => newest > 0 && newest < cursor;

        internal static bool EligibleForResponseTracking(DateTime eventUtc, DateTime nowUtc)
            => eventUtc >= nowUtc.AddSeconds(-30) && eventUtc <= nowUtc;

        internal static string? AuditGap(string? provider, int id)
        {
            if (!string.Equals(provider, "Microsoft-Windows-Eventlog", StringComparison.OrdinalIgnoreCase)) return null;
            return id switch
            {
                1101 => "Audit events were dropped.",
                1102 => "The Security log was cleared.",
                1104 => "The Security log filled up.",
                1108 => "Windows reported an event processing error.",
                _ => null
            };
        }

        private async Task PollAsync(bool recovering, CancellationToken ct)
        {
            // Never authorize isolation from evidence straddling a blind interval.
            if (recovering) _tracker = new BruteForceTracker();
            if (_lastRecordId > 0)
            {
                var latest = new EventLogQuery("Security", PathType.LogName, "*") { ReverseDirection = true };
                using var tail = new EventLogReader(latest);
                using var newest = tail.ReadEvent();
                if (LogRestarted(_lastRecordId, newest?.RecordId ?? 0))
                {
                    _logger.LogWarning("Security log record numbers restarted. Clearing remote logon history.");
                    _lastRecordId = 0;
                    _tracker = new BruteForceTracker();
                    _distributed = new DistributedLogonTracker();
                    await _detectionEngine.EmitAsync(LoginNotice.Create("Security log restarted", "Windows Security",
                        "Record numbers restarted. Prior sign-in history was cleared and some events may be missing.")).ConfigureAwait(false);
                }
            }
            // Filter before applying the batch limit so overlapping polls cannot
            // spend their entire budget rereading records already processed.
            var cursor = _lastRecordId.ToString(CultureInfo.InvariantCulture);
            int lookback = recovering && _lastRecordId > 0 ? 300000 : 30000;
            var query = new EventLogQuery("Security", PathType.LogName,
                $"*[System[EventRecordID > {cursor} and (EventID=4625 or EventID=4771 or EventID=4624 or EventID=1101 or EventID=1102 or EventID=1104 or EventID=1108) and TimeCreated[timediff(@SystemTime) <= {lookback}]]]");
            var observations = new List<LogonObservation>();
            var gaps = new HashSet<string>();
            bool partial = false;
            using (var reader = new EventLogReader(query))
            {
                EventRecord? record;
                int read = 0;
                while (read++ < MaxEventsPerPoll && (record = reader.ReadEvent()) != null)
                {
                    using (record)
                    {
                        ct.ThrowIfCancellationRequested();
                        long id = record.RecordId ?? 0;
                        if (id != 0 && id <= _lastRecordId) continue;
                        if (id > _lastRecordId) _lastRecordId = id;
                        if (record.Id < 2000)
                        {
                            var gap = AuditGap(record.ProviderName, record.Id);
                            if (gap != null)
                            {
                                gaps.Add(gap);
                                observations.Clear();
                                _tracker = new BruteForceTracker();
                                _distributed = new DistributedLogonTracker();
                            }
                            continue;
                        }
                        try
                        {
                            var obs = ParseLogon(record.ToXml());
                            if (obs.HasValue) observations.Add(obs.Value);
                        }
                        catch (XmlException ex)
                        {
                            partial = true;
                            observations.Clear();
                            _tracker = new BruteForceTracker();
                            _logger.LogWarning(ex, "Invalid Security event {RecordId}", id);
                        }
                    }
                }
                if (read > MaxEventsPerPoll) partial = true;
            }
            if (partial) Progress.Failed("Limited: malformed records or Security poll limit reached.");
            else Progress.Succeeded(observations.Count);
            if (gaps.Count > 0)
                await _detectionEngine.EmitAsync(LoginNotice.Create("Security audit history interrupted", "Windows Security",
                    string.Join(" ", gaps) + " Gnyida cleared prior sign-in evidence. Check auditing and log retention.")).ConfigureAwait(false);
            foreach (var obs in observations)
            {
                var now = DateTime.UtcNow;
                if (obs.TimeUtc > now) continue;
                if (EligibleForResponseTracking(obs.TimeUtc, now))
                {
                    var verdict = _tracker.Observe(obs);
                    if (verdict.Kind != BruteForceKind.None) await EmitAsync(verdict).ConfigureAwait(false);
                }
                var distributed = _distributed.Observe(obs, "Windows Security");
                if (distributed != null) await _detectionEngine.EmitAsync(distributed).ConfigureAwait(false);
            }
        }
        /// <summary>
        /// Decodes one Security event into a remote logon observation, or null when it is not a remote user logon.
        /// Network (3), network-cleartext (8) and remote-interactive (10) logons count; service, batch, interactive,
        /// unlock and machine-account logons never do. Kerberos pre-authentication failures carry no logon type.
        /// </summary>
        internal static LogonObservation? ParseLogon(string xml)
        {
            if (string.IsNullOrEmpty(xml) || xml.Length > 1024 * 1024) return null;
            XElement? root;
            using (var input = new StringReader(xml))
            using (var reader = XmlReader.Create(input, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 1024 * 1024 }))
                root = XDocument.Load(reader).Root;
            XNamespace ns = "http://schemas.microsoft.com/win/2004/08/events/event";
            var system = root?.Element(ns + "System");
            if (!int.TryParse(system?.Element(ns + "EventID")?.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int id)) return null;
            var data = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var field in root?.Element(ns + "EventData")?.Elements(ns + "Data") ?? Enumerable.Empty<XElement>())
            {
                var name = field.Attribute("Name")?.Value;
                if (name != null) data[name] = field.Value ?? "";
            }
            string Get(string key) => data.TryGetValue(key, out var v) ? v.Trim() : "";
            bool success;
            switch (id)
            {
                case 4624: success = true; break;
                case 4625:
                case 4771: success = false; break;
                default: return null;
            }
            if (id != 4771)
            {
                var type = Get("LogonType");
                if (type != "3" && type != "8" && type != "10") return null;
            }
            var account = Get("TargetUserName");
            if (account.Length == 0 || account == "-" || account.EndsWith("$", StringComparison.Ordinal)) return null;
            if (success && (account.Equals("ANONYMOUS LOGON", StringComparison.OrdinalIgnoreCase))) return null;
            var source = BruteForceTracker.NormalizeSource(Get("IpAddress"));
            if (source.Length == 0) return null;
            if (!DateTime.TryParse(system?.Element(ns + "TimeCreated")?.Attribute("SystemTime")?.Value,
                CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var time))
                return null;
            bool unknown = false, passwordEvidence = false;
            if (!success)
            {
                string code = Get("Status");
                var sub = Get("SubStatus");
                if (id == 4625 && sub.Length > 0 && sub != "-" && sub.TrimStart('0', 'x', 'X').Length > 0)
                    code = sub;
                if (code.Length > 0)
                {
                    if (code.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) code = code.Substring(2);
                    if (!uint.TryParse(code, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var value)) return null;
                    passwordEvidence = id == 4625 ? value == 0xC000006A : value == 0x18;
                    unknown = id == 4625 ? value == 0xC0000064 : value == 6;
                    if (!unknown && (id == 4771 ? value != 0x18 : value != 0xC000006A && value != 0xC000006D))
                        return null;
                }
            }
            return new LogonObservation(time, source, account, success, unknown, passwordEvidence);
        }
        private Task EmitAsync(BruteForceVerdict v)
        {
            bool isPrivate = SecurityValidation.IsPrivateIpAddress(v.Source);
            var metadata = new Dictionary<string, string>
            {
                ["SourceAddress"] = v.Source,
                ["SourceScope"] = isPrivate ? "private" : "public",
                ["Failures"] = v.Failures.ToString(CultureInfo.InvariantCulture),
                ["DistinctAccounts"] = v.DistinctAccounts.ToString(CultureInfo.InvariantCulture),
                ["WindowSeconds"] = v.WindowSeconds.ToString(CultureInfo.InvariantCulture),
                ["Technique"] = v.Kind == BruteForceKind.Spray ? "T1110.003" : "T1110.001"
            };
            if (v.Kind == BruteForceKind.Compromise)
            {
                metadata["Account"] = v.Account;
                metadata["TargetIP"] = v.Source;
                var action = _config.ActiveResponse && !isPrivate ? ResponseAction.NetworkIsolate : ResponseAction.LogOnly;
                _logger.LogWarning("[BruteForceLogonMonitor] Logon succeeded for {Account} from {Source} after {Failures} failures (response={Action})",
                    v.Account, v.Source, v.Failures, action);
                return _detectionEngine.EmitAsync(new DetectionEvent
                {
                    RuleName = "Credential Attack: Remote Logon Succeeded After Repeated Failures",
                    ProcessName = "SYSTEM",
                    ProcessId = 0,
                    SignalType = SignalType.CredentialTheft,
                    Family = TerminalFamily.CredentialDump,
                    Confidence = 0.93,
                    Tier = DetectionTier.Tier1Behavioral,
                    AuthorizedResponse = action,
                    Evidence = $"Remote logon for '{v.Account}' succeeded from {v.Source} after {v.Failures} failed logons in {v.WindowSeconds} s " +
                               $"({v.DistinctAccounts} account(s) tried). " +
                               (isPrivate ? "The source is a private address: reported, not firewalled." : "Public source: the response engine may firewall this address."),
                    Reasoning = "A source that fails repeatedly against an account and then succeeds may have guessed a password or corrected a typing error (MITRE T1110). " +
                                "The address is the peer the target's network stack saw, not proof of who is behind it.",
                    Metadata = metadata
                });
            }
            metadata["AuthenticationObservation"] = "true";
            string rule = v.Kind == BruteForceKind.Sustained
                ? "Credential Attack: Sustained Remote Logon Failures"
                : v.Kind == BruteForceKind.Spray
                ? "Credential Attack: Password Spray Against Remote Logon"
                : "Credential Attack: Remote Logon Guessing Burst";
            _logger.LogWarning("[BruteForceLogonMonitor] {Kind} from {Source}: {Failures} failures, {Accounts} account(s) in {Window} s",
                v.Kind, v.Source, v.Failures, v.DistinctAccounts, v.WindowSeconds);
            return _detectionEngine.EmitAsync(new DetectionEvent
            {
                RuleName = rule,
                ProcessName = "SYSTEM",
                ProcessId = 0,
                SignalType = SignalType.Generic, // a terminal SignalType would classify this observation as kill-grade
                Confidence = 0.70,
                Tier = DetectionTier.Tier2Indicator,
                AuthorizedResponse = ResponseAction.LogOnly,
                Evidence = $"{v.Failures} failed remote logons from {v.Source} in {v.WindowSeconds} s across {v.DistinctAccounts} account(s).",
                Reasoning = "Repeated failed network logons from one address match an online password-guessing tool. A person or service with a stale password produces the same pattern, so this is observation only.",
                Metadata = metadata
            });
        }
    }
}
