using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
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
    /// Invisible periodic host checkup. Ships <c>SecurityCheckup.ps1</c> inside the installation and runs it hidden
    /// about every four hours (jittered). The script only looks: it never changes a setting, kills, deletes or
    /// quarantines. Its findings are written to <c>sanity-findings.jsonl</c> and mapped here into detections.
    /// <para>
    /// Safety contract: every mapped finding is <see cref="ResponseAction.LogOnly"/>, and a finding without a typed
    /// <see cref="TerminalFamily"/> is demoted to Tier2. Nothing from the script is ever solo kill-grade; chain
    /// confirmation decides composite kills exactly as for any other monitor. The rule name is built from the
    /// script's fixed section name, never from free text, so a title cannot self-classify into a terminal family.
    /// </para>
    /// </summary>
    public sealed class SanityCheckupService : BackgroundService
    {
        internal const string ScriptFileName = "SecurityCheckup.ps1";
        internal const string FindingsFileName = "sanity-findings.jsonl";
        internal static readonly TimeSpan Period = TimeSpan.FromHours(4);
        private static readonly TimeSpan StartupGrace = TimeSpan.FromMinutes(5);
        private static readonly TimeSpan CheckInterval = TimeSpan.FromMinutes(10);
        private static readonly TimeSpan RunTimeout = TimeSpan.FromMinutes(15);
        private static readonly TimeSpan RepeatSuppression = TimeSpan.FromHours(24);
        private const int MaxFindingsPerRun = 500;
        private const long MaxFindingsFileBytes = 8L * 1024 * 1024;

        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<SanityCheckupService> _logger;
        private readonly string _dataDir;
        private readonly string _scriptPath;
        private readonly Random _random = new();
        private readonly Dictionary<string, DateTime> _seen = new(StringComparer.Ordinal);

        public SanityCheckupService(DetectionEngine detectionEngine, ILogger<SanityCheckupService> logger)
        {
            _detectionEngine = detectionEngine;
            _logger = logger;
            _dataDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Gnyida");
            _scriptPath = Path.Combine(AppContext.BaseDirectory, ScriptFileName);
        }

        private string StatePath => Path.Combine(_dataDir, "sanity-checkup.json");
        private string FindingsPath => Path.Combine(_dataDir, FindingsFileName);

        internal static bool IsDue(DateTime? lastRunUtc, DateTime nowUtc, TimeSpan period)
            => lastRunUtc == null || nowUtc - lastRunUtc.Value >= period || lastRunUtc.Value > nowUtc;

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[SanityCheckup] Started (read-only checkup, about every {Hours}h)", Period.TotalHours);
            try { await Task.Delay(StartupGrace, ct).ConfigureAwait(false); } catch (OperationCanceledException) { return; }

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    // Jitter the period by up to +/-15% so the run time is not a fixed fingerprint.
                    var period = TimeSpan.FromMinutes(Period.TotalMinutes * (0.85 + _random.NextDouble() * 0.30));
                    if (IsDue(ReadLastRun(), DateTime.UtcNow, period))
                    {
                        await RunOnceAsync(ct).ConfigureAwait(false);
                        WriteLastRun(DateTime.UtcNow);
                    }
                    await Task.Delay(CheckInterval, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "[SanityCheckup] Run failed");
                    try { await Task.Delay(CheckInterval, ct).ConfigureAwait(false); } catch (OperationCanceledException) { break; }
                }
            }
        }

        internal async Task RunOnceAsync(CancellationToken ct)
        {
            if (!File.Exists(_scriptPath))
            {
                _logger.LogWarning("[SanityCheckup] {Script} not found in the installation; skipping", ScriptFileName);
                return;
            }
            if (_scriptPath.IndexOf('"') >= 0 || FindingsPath.IndexOf('"') >= 0)
            {
                _logger.LogWarning("[SanityCheckup] Unsafe path for the checkup script; skipping");
                return;
            }

            Directory.CreateDirectory(_dataDir);
            TryDelete(FindingsPath);

            // Fixed argument list. The two paths come from known folders (install dir, ProgramData), not from input.
            var args = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File \"" +
                       _scriptPath + "\" -OutFile \"" + FindingsPath + "\"";
            // Full path under the system directory: never resolved through PATH while running as SYSTEM.
            var powershell = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
            var psi = new ProcessStartInfo(powershell, args)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden,
            };

            _logger.LogInformation("[SanityCheckup] Checkup started");
            using var proc = Process.Start(psi);
            if (proc == null) { _logger.LogWarning("[SanityCheckup] Could not start the checkup process"); return; }
            try { proc.PriorityClass = ProcessPriorityClass.BelowNormal; }
            catch (Exception ex) { BestEffort.Debug(ex, "SanityCheckupService.Priority"); }

            var exited = await Task.Run(() => proc.WaitForExit((int)RunTimeout.TotalMilliseconds), ct).ConfigureAwait(false);
            if (!exited)
            {
                _logger.LogWarning("[SanityCheckup] Checkup exceeded {Minutes} min; stopping it", RunTimeout.TotalMinutes);
                try { proc.Kill(); } catch (Exception ex) { BestEffort.Debug(ex, "SanityCheckupService.Kill"); }
            }

            if (exited && proc.ExitCode != 0 && !File.Exists(FindingsPath))
            {
                // Typical cause: Group Policy enforces AllSigned/RemoteSigned and the script is not signed.
                // Gnyida does not work around the policy; the owner has to sign or allow the script.
                _logger.LogWarning("[SanityCheckup] Checkup produced no output (exit code {Code}). If Group Policy enforces signed scripts, sign {Script} or allow it.",
                    proc.ExitCode, ScriptFileName);
                return;
            }

            int emitted = await EmitFindingsAsync(ct).ConfigureAwait(false);
            _logger.LogInformation("[SanityCheckup] Checkup finished: {Count} finding(s) reported", emitted);
        }

        private async Task<int> EmitFindingsAsync(CancellationToken ct)
        {
            if (!File.Exists(FindingsPath)) return 0;
            if (new FileInfo(FindingsPath).Length > MaxFindingsFileBytes)
            {
                _logger.LogWarning("[SanityCheckup] Findings file exceeds {Bytes} bytes; ignored", MaxFindingsFileBytes);
                return 0;
            }

            int emitted = 0, skipped = 0, read = 0;
            PruneSeen();
            foreach (var line in File.ReadLines(FindingsPath))
            {
                ct.ThrowIfCancellationRequested();
                if (string.IsNullOrWhiteSpace(line)) continue;
                if (++read > MaxFindingsPerRun) break;
                if (!TryMapFinding(line, out var detection) || detection == null) { skipped++; continue; }

                detection.Metadata.TryGetValue("FindingId", out var findingId);
                var key = detection.RuleName + "|" + findingId + "|" + detection.Evidence;
                if (_seen.TryGetValue(key, out var last) && DateTime.UtcNow - last < RepeatSuppression) continue;
                _seen[key] = DateTime.UtcNow;

                await _detectionEngine.EmitAsync(detection).ConfigureAwait(false);
                emitted++;
            }
            if (skipped > 0) _logger.LogDebug("[SanityCheckup] Skipped {Count} malformed or informational line(s)", skipped);
            return emitted;
        }

        private void PruneSeen()
        {
            var cutoff = DateTime.UtcNow - RepeatSuppression;
            foreach (var key in _seen.Where(kv => kv.Value < cutoff).Select(kv => kv.Key).ToList()) _seen.Remove(key);
        }

        // ---- Pure mapping (unit tested) ----

        /// <summary>
        /// Maps one JSONL finding to a detection. Returns false for malformed lines and for informational findings.
        /// Fields: section, id, title, severity (info|low|medium|high|critical), evidence, family, pid, process, technique.
        /// </summary>
        internal static bool TryMapFinding(string? line, out DetectionEvent? detection)
        {
            detection = null;
            if (string.IsNullOrWhiteSpace(line)) return false;
            try
            {
                using var doc = JsonDocument.Parse(line!);
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object) return false;

                var title = Str(root, "title");
                var evidence = Str(root, "evidence");
                if (title.Length == 0 || evidence.Length == 0) return false;

                double confidence = ConfidenceFor(Str(root, "severity"));
                if (confidence <= 0) return false; // info or unknown severity: not a finding

                var section = SanitizeSection(Str(root, "section"));
                var family = TerminalFamilies.FromCanonicalString(Str(root, "family"));

                // Typed family AND high confidence is the only route to Tier1. Anything else is Tier2 context.
                bool tier1 = family.HasValue && confidence >= 0.75;
                int pid = 0;
                if (root.TryGetProperty("pid", out var pidEl) && pidEl.ValueKind == JsonValueKind.Number &&
                    pidEl.TryGetInt32(out var parsedPid) && parsedPid > 0)
                    pid = parsedPid;

                var metadata = new Dictionary<string, string>
                {
                    ["Source"] = "SecurityCheckup",
                    ["Section"] = section,
                    ["FindingId"] = Str(root, "id"),
                    ["Title"] = title,
                    ["Severity"] = Str(root, "severity").ToLowerInvariant(),
                };
                var technique = Str(root, "technique");
                if (technique.Length > 0) metadata["Technique"] = technique;
                // Untyped / low-severity findings are context only: they can never classify as a terminal
                // outcome through rule-name inference or fill a kill chain.
                if (!tier1) metadata["WeakObserveSeed"] = "true";

                detection = new DetectionEvent
                {
                    RuleName = "Sanity Checkup: " + section,
                    Evidence = title + ": " + evidence,
                    Reasoning = "Reported by the periodic read-only host checkup. The checkup only observes; it takes no action and its findings are never solo kill authority.",
                    Confidence = confidence,
                    Tier = tier1 ? DetectionTier.Tier1Behavioral : DetectionTier.Tier2Indicator,
                    AuthorizedResponse = ResponseAction.LogOnly,
                    ProcessName = Str(root, "process"),
                    ProcessId = pid,
                    Family = tier1 ? family : null,
                    Metadata = metadata,
                };
                return true;
            }
            catch (JsonException) { return false; }
            catch (InvalidOperationException) { return false; }
        }

        private static string Str(JsonElement root, string name)
        {
            if (!root.TryGetProperty(name, out var el) || el.ValueKind != JsonValueKind.String) return string.Empty;
            var s = el.GetString() ?? string.Empty;
            return s.Length > 2000 ? s.Substring(0, 2000) : s.Trim();
        }

        private static double ConfidenceFor(string severity) => severity.Trim().ToLowerInvariant() switch
        {
            "critical" => 0.85,
            "high" => 0.75,
            "medium" => 0.55,
            "low" => 0.40,
            _ => 0.0,
        };

        /// <summary>Letters, digits, spaces and a few separators only, so a section can never inject rule-name text.</summary>
        internal static string SanitizeSection(string section)
        {
            var chars = section.Where(c => char.IsLetterOrDigit(c) || c == ' ' || c == '-' || c == '/').Take(48).ToArray();
            var clean = new string(chars).Trim();
            return clean.Length == 0 ? "General" : clean;
        }

        // ---- State ----

        private DateTime? ReadLastRun()
        {
            try
            {
                if (!File.Exists(StatePath)) return null;
                using var doc = JsonDocument.Parse(File.ReadAllText(StatePath));
                return doc.RootElement.TryGetProperty("LastRunUtc", out var el) && el.TryGetDateTime(out var dt) ? dt.ToUniversalTime() : (DateTime?)null;
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[SanityCheckup] state unreadable; treating as never run"); return null; }
        }

        private void WriteLastRun(DateTime utc)
        {
            try
            {
                Directory.CreateDirectory(_dataDir);
                File.WriteAllText(StatePath, JsonSerializer.Serialize(new Dictionary<string, string>
                {
                    ["LastRunUtc"] = utc.ToString("o", CultureInfo.InvariantCulture),
                }));
            }
            catch (Exception ex) { _logger.LogWarning(ex, "[SanityCheckup] could not record last run"); }
        }

        private void TryDelete(string path)
        {
            try { if (File.Exists(path)) File.Delete(path); }
            catch (Exception ex) { _logger.LogDebug(ex, "[SanityCheckup] could not remove {Path}", path); }
        }
    }
}
