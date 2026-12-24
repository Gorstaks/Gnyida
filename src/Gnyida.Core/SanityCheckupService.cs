using System;
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core
{
    /// <summary>
    /// Owns the invisible host self-checkup. Ships SecurityCheckup.ps1 inside the Gnyida
    /// installation ({app}\tools\) and runs it hidden every ~4 hours (jittered so an
    /// observer cannot time it). The script only looks - it uses Windows' built-in tools
    /// with fallbacks for stripped systems and never touches the user: no window, no toast.
    ///
    /// After each run the service ingests the script's machine feed
    /// (ProgramData\Gnyida\sanity-findings.jsonl) and re-emits every finding as a standard
    /// DetectionEvent. Tier2 observations feed the correlation engine; findings that arrive
    /// with a kill-grade TerminalFamily are chain-confirmed by ResponsePolicy before any
    /// composite kill, exactly like signals from any other monitor. The feed file is consumed
    /// and removed after ingestion so a later run starts clean.
    /// </summary>
    public sealed class SanityCheckupService : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<SanityCheckupService> _logger;

        private static readonly TimeSpan StartupDelay = TimeSpan.FromMinutes(3);
        private static readonly TimeSpan BaseInterval = TimeSpan.FromHours(4);
        private static readonly TimeSpan MaxJitter = TimeSpan.FromMinutes(45);
        private static readonly TimeSpan ScriptTimeout = TimeSpan.FromMinutes(12);

        public SanityCheckupService(DetectionEngine detectionEngine, ILogger<SanityCheckupService> logger)
        {
            _detectionEngine = detectionEngine;
            _logger = logger;
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[SanityCheckup] started - invisible periodic host checkup");
            try { await Task.Delay(StartupDelay, ct); } catch (OperationCanceledException) { return; }
            var rng = new Random();

            // Do not lose findings produced while the service was down.
            IngestFindings();

            while (!ct.IsCancellationRequested)
            {
                RunCheckup(ct);
                IngestFindings();
                var delay = BaseInterval + TimeSpan.FromMinutes(rng.NextDouble() * MaxJitter.TotalMinutes);
                try { await Task.Delay(delay, ct); } catch (OperationCanceledException) { break; }
            }
        }

        private void RunCheckup(CancellationToken ct)
        {
            try
            {
                var script = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "tools", "SecurityCheckup.ps1");
                if (!File.Exists(script))
                {
                    _logger.LogDebug("[SanityCheckup] script not found at {Path}; skipping run", script);
                    return;
                }

                var powershell = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.System),
                    "WindowsPowerShell", "v1.0", "powershell.exe");

                var psi = new ProcessStartInfo
                {
                    FileName = powershell,
                    Arguments = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File \"" + script + "\" -Quiet",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                };

                using var proc = Process.Start(psi);
                if (proc == null) return;
                // Drain async to avoid pipe deadlocks; the script is quiet anyway.
                proc.BeginOutputReadLine();
                proc.BeginErrorReadLine();
                if (!proc.WaitForExit((int)ScriptTimeout.TotalMilliseconds))
                {
                    try { proc.Kill(); } catch { }
                    _logger.LogDebug("[SanityCheckup] run timed out and was stopped");
                }
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[SanityCheckup] run failed soft");
            }
        }

        private void IngestFindings()
        {
            var feed = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Gnyida", "sanity-findings.jsonl");
            if (!File.Exists(feed)) return;

            string[] lines;
            try { lines = File.ReadAllLines(feed); }
            catch (Exception ex) { _logger.LogDebug(ex, "[SanityCheckup] feed unreadable"); return; }

            int emitted = 0;
            foreach (var line in lines)
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                try
                {
                    var ev = TryMapFinding(line);
                    if (ev == null) continue;
                    _ = _detectionEngine.EmitAsync(ev);
                    emitted++;
                }
                catch (Exception ex)
                {
                    _logger.LogDebug(ex, "[SanityCheckup] skipped malformed feed line");
                }
            }

            try { File.Delete(feed); } catch { }
            if (emitted > 0)
                _logger.LogInformation("[SanityCheckup] ingested {Count} finding(s) into correlation", emitted);
        }

        /// <summary>
        /// Pure, I/O-free mapping from one sanity-findings.jsonl line to a DetectionEvent.
        /// Side-effect-free and unit-testable (InternalsVisibleTo). Hard rules:
        ///  - anything malformed or not type=sanity_finding returns null (skipped);
        ///  - AuthorizedResponse is ALWAYS LogOnly - the script can never authorize action;
        ///  - a finding with no typed TerminalFamily is demoted to Tier2Indicator, so it can
        ///    never be solo kill-grade; chain confirmation in ResponsePolicy decides kills.
        /// </summary>
        internal static DetectionEvent? TryMapFinding(string? jsonLine)
        {
            if (string.IsNullOrWhiteSpace(jsonLine)) return null;
            try
            {
                using var doc = JsonDocument.Parse(jsonLine!);
                var root = doc.RootElement;
                if (!root.TryGetProperty("type", out var t) || t.GetString() != "sanity_finding") return null;

                var rule = root.TryGetProperty("ruleName", out var rn) ? rn.GetString() ?? "SanityCheckup" : "SanityCheckup";
                var signalText = root.TryGetProperty("signalType", out var st) ? st.GetString() : null;
                var familyText = root.TryGetProperty("family", out var fm) && fm.ValueKind == JsonValueKind.String ? fm.GetString() : null;
                var tierText = root.TryGetProperty("tier", out var ti) ? ti.GetString() : null;
                var confidence = root.TryGetProperty("confidence", out var cf) && cf.TryGetDouble(out var cfd) ? cfd : 0.5;
                var procName = root.TryGetProperty("processName", out var pn) ? pn.GetString() ?? "" : "";
                var pid = root.TryGetProperty("processId", out var pi) && pi.TryGetInt32(out var pii) ? pii : 0;
                var evidence = root.TryGetProperty("evidence", out var ev) ? ev.GetString() ?? "" : "";

                if (!Enum.TryParse<SignalType>(signalText, out var signal)) signal = SignalType.Generic;
                if (!Enum.TryParse<DetectionTier>(tierText, out var tier)) tier = DetectionTier.Tier2Indicator;
                var family = TerminalFamilies.FromCanonicalString(familyText);
                if (family == null) tier = DetectionTier.Tier2Indicator; // no typed family -> never kill-grade alone

                return new DetectionEvent
                {
                    RuleName = rule,
                    SignalType = signal,
                    Family = family,
                    Tier = tier,
                    Confidence = confidence,
                    AuthorizedResponse = ResponseAction.LogOnly,
                    ProcessName = procName,
                    ProcessId = pid,
                    Evidence = evidence,
                    Reasoning = "Periodic invisible host checkup (built-in Windows tools) reported this finding. " +
                                "Fed into correlation; chain confirmation decides any composite response.",
                    Metadata = new System.Collections.Generic.Dictionary<string, string>
                    {
                        ["Source"] = "SanityCheckup.ps1",
                        ["IngestedBy"] = "SanityCheckupService",
                    }
                };
            }
            catch (Exception)
            {
                return null;
            }
        }
    }
}
