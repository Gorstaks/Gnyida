// Script Kiddie Shield feed: tails the optional companion's shield.log and reports its actions.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core
{
    /// <summary>
    /// Feeds what the optional Script Kiddie Shield companion did (tools/Gnyida.ScriptKiddieShield) into
    /// Gnyida's pipeline, so the dashboard shows stopped scripts, log-only "would stop" entries, removed
    /// autoruns, quarantined startup files and repaired policy next to Gnyida's own detections.
    /// <para>
    /// Every event is Tier2, LogOnly and a weak observe seed with process id 0. The shield already acted (or,
    /// in log-only mode, chose not to); its log lines embed command lines chosen by whoever started the
    /// process, so they are evidence text only. Rule names are fixed strings and never contain log content,
    /// so a crafted command line cannot steer family classification, and the reported PID is metadata only.
    /// </para>
    /// <para>
    /// Trust: the log is read only when the file and its folder are not reparse points, are owned by
    /// Administrators or SYSTEM, and grant no write right to anyone else (the shield sets that ACL on its
    /// data folder). Otherwise the content is ignored and an "untrusted" event is raised (fail closed).
    /// </para>
    /// </summary>
    public sealed class ScriptKiddieShieldLogMonitor : BackgroundService
    {
        public const string DirectoryName = "ScriptKiddieShield";
        public const string LogName = "shield.log";
        internal const int MaxReadBytes = 256 * 1024;
        internal const int MaxEventsPerPoll = 50;
        internal const int MaxEvidenceChars = 600;
        private static readonly TimeSpan StartupDelay = TimeSpan.FromMinutes(1);
        private static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(60);
        private static readonly TimeSpan UntrustedRealertAfter = TimeSpan.FromHours(12);

        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<ScriptKiddieShieldLogMonitor> _logger;
        private readonly string _directory;
        private long _offset = -1; // -1: not positioned yet; the first poll starts at the current end.
        private DateTimeOffset _lastUntrustedAlert = DateTimeOffset.MinValue;

        public ScriptKiddieShieldLogMonitor(DetectionEngine detectionEngine, ILogger<ScriptKiddieShieldLogMonitor> logger)
        {
            _detectionEngine = detectionEngine;
            _logger = logger;
            _directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), DirectoryName);
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[ScriptKiddieShieldLogMonitor] Started - Script Kiddie Shield activity feed");
            try { await Task.Delay(StartupDelay, ct).ConfigureAwait(false); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
            while (!ct.IsCancellationRequested)
            {
                try { await PollAsync(ct).ConfigureAwait(false); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
                catch (Exception ex) { _logger.LogWarning(ex, "[ScriptKiddieShieldLogMonitor] poll failed"); }
                try { await Task.Delay(PollInterval, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            }
        }

        private async Task PollAsync(CancellationToken ct)
        {
            // No folder: the shield is not installed. Nothing to report.
            if (!Directory.Exists(_directory)) return;
            var path = Path.Combine(_directory, LogName);
            if (!File.Exists(path)) return;

            var events = new List<DetectionEvent>();
            if (!IsProtected(_directory, isDirectory: true, out var problem) || !IsProtected(path, isDirectory: false, out problem))
            {
                var now = DateTimeOffset.UtcNow;
                if (now - _lastUntrustedAlert > UntrustedRealertAfter)
                {
                    _lastUntrustedAlert = now;
                    events.Add(Build("Script Kiddie Shield: Log Untrusted", problem ?? "rejected", 0.6,
                        "Gnyida ignored the Script Kiddie Shield log because it failed the owner/ACL/reparse check. " +
                        "Its activity is not shown until the log is back in its protected folder.", null));
                }
            }
            else
            {
                var text = ReadNew(path, ref _offset);
                if (text.Length > 0) events.AddRange(BuildEvents(SplitLines(text)));
            }

            foreach (var e in events)
            {
                ct.ThrowIfCancellationRequested();
                await _detectionEngine.EmitAsync(e).ConfigureAwait(false);
            }
        }

        /// <summary>
        /// Text appended since <paramref name="offset"/>. On the first call (offset -1) the position is set to
        /// the current end, so history from before this Service start is not replayed. A shorter file means the
        /// shield rotated it (shield.log -> shield.log.old); reading restarts at 0. At most
        /// <see cref="MaxReadBytes"/> per call; a partial last line is left for the next call.
        /// </summary>
        internal static string ReadNew(string path, ref long offset)
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            long length = fs.Length;
            if (offset < 0) { offset = length; return ""; }
            if (length < offset) offset = 0;
            if (length == offset) return "";
            int count = (int)Math.Min(MaxReadBytes, length - offset);
            var buffer = new byte[count];
            fs.Seek(offset, SeekOrigin.Begin);
            int read = 0;
            while (read < count)
            {
                int n = fs.Read(buffer, read, count - read);
                if (n <= 0) break;
                read += n;
            }
            int lastNewline = Array.LastIndexOf(buffer, (byte)'\n', Math.Max(0, read - 1));
            // No complete line in a full buffer: skip it rather than stall on one oversized line.
            if (lastNewline < 0) { if (read == MaxReadBytes) offset += read; return ""; }
            offset += lastNewline + 1;
            return Encoding.UTF8.GetString(buffer, 0, lastNewline + 1);
        }

        internal static IEnumerable<string> SplitLines(string text)
        {
            foreach (var raw in text.Split('\n'))
            {
                var line = raw.TrimEnd('\r');
                if (line.Length > 0) yield return line;
            }
        }

        /// <summary>Classification of one shield.log line, or null for lines that are not activity.</summary>
        internal sealed class ShieldEntry
        {
            public string Rule { get; set; } = "";
            public double Confidence { get; set; }
            public string Reasoning { get; set; } = "";
            public bool Audit { get; set; }
            public string Message { get; set; } = "";
        }

        // Prefixes written by tools/Gnyida.ScriptKiddieShield (Shield.cs). Order matters: longer prefixes first.
        private static readonly (string Prefix, string Rule, double Confidence, bool Audit, string Reasoning)[] Kinds =
        {
            ("AUDIT  would block: ", "Script Kiddie Shield: Would Stop Script (Log-Only)", 0.4, true,
                "Script Kiddie Shield is in log-only mode and would have stopped this process. Nothing was stopped. " +
                "Review these entries before switching the shield to blocking."),
            ("AUDIT  autorun would be removed: ", "Script Kiddie Shield: Would Remove Autorun (Log-Only)", 0.4, true,
                "A Run/RunOnce value matched the shield's script-launcher patterns. Log-only mode left it in place."),
            ("AUDIT  startup script would be quarantined: ", "Script Kiddie Shield: Would Quarantine Startup File (Log-Only)", 0.4, true,
                "A script file in a Startup folder matched the shield's rules. Log-only mode left it in place."),
            ("AUDIT  Defender policy disabled: ", "Script Kiddie Shield: Defender Policy Disabled (Log-Only)", 0.5, true,
                "A policy value that turns off Microsoft Defender protection is set. Log-only mode left it in place."),
            ("BLOCKED ", "Script Kiddie Shield: Script Stopped", 0.6, false,
                "Script Kiddie Shield stopped this process before it ran: a script host, a script run from outside " +
                "Windows/Program Files, or a script-based attack pattern. The process was terminated by the shield, not by Gnyida."),
            ("FAILED to terminate ", "Script Kiddie Shield: Stop Failed", 0.5, false,
                "The shield matched this process but could not terminate it (protected process or access denied). " +
                "The process may have run."),
            ("REMOVED autorun ", "Script Kiddie Shield: Autorun Removed", 0.5, false,
                "The shield deleted a Run/RunOnce value that launched a script or script host."),
            ("QUARANTINED startup script ", "Script Kiddie Shield: Startup File Quarantined", 0.5, false,
                "The shield moved a script file out of a Startup folder into its quarantine folder."),
            ("RESTORED Defender policy: ", "Script Kiddie Shield: Defender Policy Restored", 0.5, false,
                "The shield removed a policy value that turned off Microsoft Defender protection."),
            ("Policy drift repaired ", "Script Kiddie Shield: Policy Drift Repaired", 0.3, false,
                "Script policy values (Safer rules, Windows Script Host, PowerShell, Office macros) had been changed " +
                "and the shield wrote them back."),
        };

        /// <summary>Parses "yyyy-MM-dd HH:mm:ss  message" written by the shield's Logger.</summary>
        internal static ShieldEntry? Classify(string line)
        {
            if (line == null || line.Length < 21) return null;
            if (!DateTime.TryParseExact(line.Substring(0, 19), "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
                return null;
            var message = line.Substring(19).TrimStart(' ');
            foreach (var k in Kinds)
            {
                if (message.StartsWith(k.Prefix, StringComparison.Ordinal))
                    return new ShieldEntry
                    {
                        Rule = k.Rule, Confidence = k.Confidence, Reasoning = k.Reasoning, Audit = k.Audit,
                        Message = message,
                    };
            }
            return null;
        }

        internal static List<DetectionEvent> BuildEvents(IEnumerable<string> lines)
        {
            var events = new List<DetectionEvent>();
            int suppressed = 0;
            foreach (var line in lines)
            {
                var entry = Classify(line);
                if (entry == null) continue;
                if (events.Count >= MaxEventsPerPoll) { suppressed++; continue; }
                events.Add(Build(entry.Rule, Truncate(entry.Message), entry.Confidence, entry.Reasoning, entry.Audit));
            }
            if (suppressed > 0)
                events.Add(Build("Script Kiddie Shield: Activity Summarized",
                    suppressed.ToString(CultureInfo.InvariantCulture) + " more shield log entries in this interval were not shown individually",
                    0.3,
                    "The shield logged more activity than Gnyida reports per minute. The full list is in " +
                    "%ProgramData%\\ScriptKiddieShield\\shield.log.", null));
            return events;
        }

        private static string Truncate(string s) => s.Length <= MaxEvidenceChars ? s : s.Substring(0, MaxEvidenceChars) + "...";

        private static DetectionEvent Build(string rule, string evidence, double confidence, string reasoning, bool? audit)
        {
            var meta = new Dictionary<string, string>
            {
                ["Source"] = "ScriptKiddieShield",
                ["Attribution"] = "None; companion log text, not verified process telemetry",
                ["WeakObserveSeed"] = "true",
            };
            if (audit.HasValue) meta["ShieldMode"] = audit.Value ? "LogOnly" : "Block";
            return new DetectionEvent
            {
                RuleName = rule,
                Evidence = evidence,
                Reasoning = reasoning,
                Confidence = confidence,
                Tier = DetectionTier.Tier2Indicator,
                AuthorizedResponse = ResponseAction.LogOnly,
                ProcessName = "SYSTEM",
                ProcessId = 0,
                SignalType = SignalType.Generic,
                Metadata = meta,
            };
        }

        private static bool IsProtected(string path, bool isDirectory, out string? problem)
        {
            problem = null;
            try
            {
                if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) { problem = "Reparse point: " + path; return false; }
                FileSystemSecurity security = isDirectory ? Directory.GetAccessControl(path) : File.GetAccessControl(path);
                if (!ExploitShieldPostureMonitor.IsTrustedOwner(security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier))
                { problem = "Owner is not Administrators or SYSTEM: " + path; return false; }
                if (WritableLocationAcl.GrantsNonAdminWrite(security, out var sid))
                { problem = "Writable by " + sid + ": " + path; return false; }
                return true;
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is InvalidOperationException)
            {
                problem = "ACL unreadable (" + ex.GetType().Name + "): " + path;
                return false;
            }
        }
    }
}
