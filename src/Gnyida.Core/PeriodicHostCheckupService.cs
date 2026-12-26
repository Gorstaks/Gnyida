using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core
{
    /// <summary>
    /// Periodic host checkup. Runs the read-only <see cref="SecurityAuditService"/> hardening audit about every
    /// four hours (jittered) and reports drift: a protection that was configured and no longer is, and, the
    /// first time a check is seen, a baseline gap. The previous result is kept on disk, so a restart neither
    /// re-reports known gaps nor misses a change made while the service was stopped.
    /// <para>
    /// Findings are context only: Tier2, LogOnly, no terminal family, marked as weak observe seeds so they
    /// never fill a kill chain. The checkup reads configuration; it changes nothing.
    /// </para>
    /// </summary>
    public sealed class PeriodicHostCheckupService : BackgroundService
    {
        internal const string WeakenedRuleName = "Host Checkup: Protection Weakened";
        internal const string GapRuleName = "Host Checkup: Hardening Gap";
        internal static readonly TimeSpan Period = TimeSpan.FromHours(4);
        private static readonly TimeSpan StartupGrace = TimeSpan.FromMinutes(10);
        private static readonly TimeSpan CheckInterval = TimeSpan.FromMinutes(15);

        // Audit states (SecurityAuditService.Evaluate). Only these two carry a verdict; Unknown and
        // Unsupported mean the setting could not be read and are never reported as drift.
        private const string Configured = "Configured";
        private const string NeedsReview = "NeedsReview";
        private const string ContextDependent = "ContextDependent";

        private readonly SecurityAuditService _audit;
        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<PeriodicHostCheckupService> _logger;
        private readonly string _statePath;
        private readonly Random _random = new();

        public PeriodicHostCheckupService(SecurityAuditService audit, DetectionEngine detectionEngine,
            ILogger<PeriodicHostCheckupService> logger)
        {
            _audit = audit;
            _detectionEngine = detectionEngine;
            _logger = logger;
            _statePath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Gnyida", "host-checkup.json");
        }

        internal static bool IsDue(DateTime? lastRunUtc, DateTime nowUtc, TimeSpan period)
            => lastRunUtc == null || nowUtc - lastRunUtc.Value >= period || lastRunUtc.Value > nowUtc;

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[HostCheckup] Started (read-only hardening audit about every {Hours}h)", Period.TotalHours);
            try { await Task.Delay(StartupGrace, ct).ConfigureAwait(false); } catch (OperationCanceledException) { return; }
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    // +/-15% jitter so the run time is not a fixed, predictable fingerprint.
                    var period = TimeSpan.FromMinutes(Period.TotalMinutes * (0.85 + _random.NextDouble() * 0.30));
                    var state = ReadState();
                    if (IsDue(state?.LastRunUtc, DateTime.UtcNow, period))
                        await RunOnceAsync(state, ct).ConfigureAwait(false);
                    await Task.Delay(CheckInterval, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "[HostCheckup] Run failed");
                    try { await Task.Delay(CheckInterval, ct).ConfigureAwait(false); } catch (OperationCanceledException) { break; }
                }
            }
        }

        private async Task RunOnceAsync(CheckupState? previous, CancellationToken ct)
        {
            var now = DateTime.UtcNow;
            var report = await Task.Run(() => _audit.Collect(now, ct), ct).ConfigureAwait(false);
            var findings = Compare(previous?.Checks, report.Hardening);
            foreach (var finding in findings)
                await _detectionEngine.EmitAsync(finding).ConfigureAwait(false);
            WriteState(new CheckupState { LastRunUtc = now, Checks = Snapshot(report.Hardening) });
            _logger.LogInformation("[HostCheckup] Checked {Checks} setting(s); {Findings} change(s) reported",
                report.Hardening.Count, findings.Count);
        }

        // ---- Pure logic (unit tested) ----

        /// <summary>
        /// Findings for the transition from <paramref name="previous"/> (null on the first run) to
        /// <paramref name="current"/>. A configured protection that now needs review is "weakened"; a check that
        /// needs review and was never recorded before is a "gap". Everything else, including a repeat of a known
        /// gap and any unreadable state, produces nothing.
        /// </summary>
        internal static IReadOnlyList<DetectionEvent> Compare(
            IReadOnlyDictionary<string, string>? previous, IEnumerable<HardeningAuditCheck> current)
        {
            var findings = new List<DetectionEvent>();
            foreach (var check in current.Where(c => !string.IsNullOrWhiteSpace(c.Name))
                                         .GroupBy(c => c.Name, StringComparer.Ordinal).Select(g => g.First()))
            {
                string? before = null;
                bool known = previous != null && previous.TryGetValue(check.Name, out before);
                if (known && before == Configured && IsWeak(check.State))
                    findings.Add(Build(WeakenedRuleName, 0.55, check, before!,
                        "A protection that the previous checkup found configured no longer matches the baseline. " +
                        "Turning off hardening is a common step before credential theft or persistence."));
                else if (!known && check.State == NeedsReview)
                    findings.Add(Build(GapRuleName, 0.35, check, "NotRecorded",
                        "The setting differs from the hardening baseline. Review OS defaults and enterprise policy before changing it."));
            }
            return findings;
        }

        /// <summary>Check name -> state, for the next comparison. Duplicate names keep the first entry.</summary>
        internal static Dictionary<string, string> Snapshot(IEnumerable<HardeningAuditCheck> checks)
        {
            var map = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var check in checks)
                if (!string.IsNullOrWhiteSpace(check.Name) && !map.ContainsKey(check.Name))
                    map[check.Name] = check.State ?? "Unknown";
            return map;
        }

        private static bool IsWeak(string? state) => state == NeedsReview || state == ContextDependent;

        private static DetectionEvent Build(string ruleName, double confidence, HardeningAuditCheck check,
            string previousState, string reasoning)
        {
            var observed = string.IsNullOrEmpty(check.Observed) ? "not set" : check.Observed;
            return new DetectionEvent
            {
                RuleName = ruleName,
                Evidence = $"{check.Name}: {previousState} -> {check.State} (observed value: {observed}). {check.Detail}".TrimEnd(),
                Reasoning = reasoning + " Reported by the read-only periodic host checkup; it takes no action.",
                Confidence = confidence,
                Tier = DetectionTier.Tier2Indicator,
                AuthorizedResponse = ResponseAction.LogOnly,
                SignalType = SignalType.Generic,
                ProcessName = "",
                ProcessId = 0,
                Metadata = new Dictionary<string, string>
                {
                    ["Source"] = "HostCheckup",
                    ["Check"] = check.Name,
                    ["PreviousState"] = previousState,
                    ["CurrentState"] = check.State ?? "Unknown",
                    ["Observed"] = observed,
                    ["WeakObserveSeed"] = "true",
                },
            };
        }

        // ---- State ----

        internal sealed class CheckupState
        {
            public DateTime? LastRunUtc { get; set; }
            public Dictionary<string, string> Checks { get; set; } = new(StringComparer.Ordinal);
        }

        private CheckupState? ReadState()
        {
            try
            {
                if (!File.Exists(_statePath)) return null;
                var state = JsonSerializer.Deserialize<CheckupState>(File.ReadAllText(_statePath));
                if (state?.Checks != null)
                    state.Checks = new Dictionary<string, string>(state.Checks, StringComparer.Ordinal);
                return state;
            }
            catch (Exception ex)
            {
                // Unreadable state behaves like a first run: known gaps are reported once more, nothing is lost.
                _logger.LogDebug(ex, "[HostCheckup] state unreadable; treating as first run");
                return null;
            }
        }

        private void WriteState(CheckupState state)
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(_statePath)!);
                File.WriteAllText(_statePath, JsonSerializer.Serialize(state));
            }
            catch (Exception ex) { _logger.LogWarning(ex, "[HostCheckup] could not record checkup state"); }
        }
    }
}
