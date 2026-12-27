using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.RegularExpressions;
namespace Gnyida.Core
{
    /// <summary>
    /// Detects the Kali Linux tool families that are used against or from a Windows PC, driven by data in
    /// <c>[offensiveTools.entries]</c> of indicators.txt. One line per tool: <c>stem => tier~family~technique~label~regex</c>.
    ///
    /// Matching is on the executable stem, never on a substring, so "iodine" does not match "radiodine" and a folder
    /// called "hashcat" passed to an editor does not count. The stem comes from the image path and from the first few
    /// command-line tokens, which covers launchers such as "wsl tool", "python tool.py" and "cmd /c tool".
    ///
    /// Tiers:
    ///   - T1: the stem matches AND the regex finds the tool's attack shape on the command line (a tunnel's domain flag,
    ///     a poisoner's interface flag, a pass-the-hash user%hash). Tier1 / KillProcessTree with the declared family.
    ///     A tier-1 entry must name a kill-grade family; loading fails loudly otherwise.
    ///   - T2: observation only (Tier2 / LogOnly). Used for tools that have honest uses (nmap, mitmproxy, hashcat),
    ///     tools that only matter when run elsewhere, and name-only matches.
    ///   - The "*" stem applies to every process and is for shapes that do not depend on a tool name.
    ///
    /// The command line is never copied into evidence or metadata: it can hold passwords and hashes.
    /// </summary>
    [RuleCategory(DetectionCategory.CredentialDump)]
    public class OffensiveToolkitRule : IDetectionRule
    {
        public string Name => "OffensiveToolkitRule";
        private const int MaxCommandLength = 8192;
        private const int StemTokens = 6;
        private static readonly char[] FieldSeparator = { '~' };
        private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);
        private static readonly string[] ScriptExtensions = { ".exe", ".py", ".ps1", ".sh", ".rb", ".pl", ".bat", ".cmd", ".jar" };
        internal sealed class Entry
        {
            public string Stem = "";
            public bool Kill;
            public TerminalFamily? Family;
            public string Technique = "";
            public string Label = "";
            public Regex? Marker;
        }
        private static readonly Dictionary<string, List<Entry>> ByStem;
        private static readonly List<Entry> WildcardEntries;
        static OffensiveToolkitRule()
        {
            var wildcard = new List<Entry>();
            ByStem = Load(wildcard);
            WildcardEntries = wildcard;
        }
        internal static int EntryCount => ByStem.Count;
        private static Dictionary<string, List<Entry>> Load(List<Entry> wildcard)
        {
            var map = new Dictionary<string, List<Entry>>(StringComparer.Ordinal);
            foreach (var (key, value) in IndicatorCatalog.Pairs("offensiveTools.entries"))
            {
                var parts = value.Split(FieldSeparator, 5);
                if (parts.Length != 5) throw new InvalidOperationException("offensiveTools.entries: expected tier~family~technique~label~regex for '" + key + "'");
                bool kill = parts[0] == "T1";
                if (!kill && parts[0] != "T2") throw new InvalidOperationException("offensiveTools.entries: tier must be T1 or T2 for '" + key + "'");
                TerminalFamily? family = parts[1] switch
                {
                    "C2" => TerminalFamily.C2Beacon,
                    "CRED" => TerminalFamily.CredentialDump,
                    "REV" => TerminalFamily.ReverseShell,
                    "NONE" => null,
                    _ => throw new InvalidOperationException("offensiveTools.entries: unknown family '" + parts[1] + "' for '" + key + "'")
                };
                bool hasMarker = parts[4] != "-";
                if (kill && (family == null || !hasMarker))
                    throw new InvalidOperationException("offensiveTools.entries: a T1 entry needs a kill-grade family and a command-line shape: '" + key + "'");
                var entry = new Entry
                {
                    Stem = key.ToLowerInvariant(),
                    Kill = kill,
                    Family = family,
                    Technique = parts[2],
                    Label = parts[3],
                    Marker = hasMarker
                        ? new Regex(parts[4], RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline, RegexTimeout)
                        : null
                };
                if (entry.Stem == "*")
                {
                    wildcard.Add(entry);
                    continue;
                }
                if (!map.TryGetValue(entry.Stem, out var list)) map[entry.Stem] = list = new List<Entry>();
                list.Add(entry);
            }
            return map;
        }
        internal static string StemOf(string token)
        {
            if (string.IsNullOrEmpty(token)) return "";
            var t = token.Replace('/', '\\');
            int slash = t.LastIndexOf('\\');
            if (slash >= 0) t = t.Substring(slash + 1);
            t = t.ToLowerInvariant();
            foreach (var ext in ScriptExtensions)
                if (t.EndsWith(ext, StringComparison.Ordinal)) { t = t.Substring(0, t.Length - ext.Length); break; }
            return t;
        }
        private static bool Matches(Entry entry, string command)
        {
            if (entry.Marker == null) return true;
            try { return entry.Marker.IsMatch(command); }
            catch (RegexMatchTimeoutException) { return false; }
        }
        /// <summary>The best entry for this process: a matching kill entry first, then an observation entry, then the wildcard.</summary>
        internal static Entry? Classify(string? imagePath, string? processName, string? commandLine)
        {
            var command = commandLine ?? "";
            if (command.Length > MaxCommandLength) command = command.Substring(0, MaxCommandLength);
            var stems = new List<string>();
            var image = StemOf(imagePath ?? "");
            if (image.Length == 0) image = StemOf(processName ?? "");
            if (image.Length > 0) stems.Add(image);
            var tokens = LoginCrackerRule.Tokenize(command);
            for (int i = 0; i < tokens.Count && i < StemTokens; i++)
            {
                var s = StemOf(tokens[i]);
                if (s.Length > 0 && !stems.Contains(s)) stems.Add(s);
            }
            Entry? observe = null;
            foreach (var stem in stems)
            {
                if (!ByStem.TryGetValue(stem, out var list)) continue;
                foreach (var entry in list)
                {
                    if (!Matches(entry, command)) continue;
                    if (entry.Kill) return entry;
                    observe ??= entry;
                }
            }
            if (observe != null) return observe;
            foreach (var entry in WildcardEntries)
                if (Matches(entry, command)) return entry;
            return null;
        }
        public DetectionEvent? Evaluate(FusedTelemetryContext context)
        {
            if (context.TriggeringEvent is not ProcessTelemetry pt) return null;
            if (pt.IsScriptBlockText) return null; // script text that mentions a tool is not a run of it
            var entry = Classify(pt.ImagePath, pt.ProcessName, pt.CommandLine);
            if (entry == null) return null;
            var metadata = new Dictionary<string, string>
            {
                ["Tool"] = entry.Stem == "*" ? "command-line shape" : entry.Stem,
                ["Class"] = entry.Label,
                ["Technique"] = entry.Technique,
                ["ParentProcess"] = pt.ParentProcessName ?? "",
                ["ParentPid"] = pt.ParentProcessId.ToString(CultureInfo.InvariantCulture)
            };
            if (entry.Kill)
            {
                return new DetectionEvent
                {
                    RuleName = "Attack Toolkit: " + entry.Label + " Run",
                    ProcessName = pt.ProcessName,
                    ProcessId = pt.ProcessId,
                    SignalType = SignalType.SuspiciousProcess,
                    Family = entry.Family,
                    Confidence = 0.93,
                    Tier = DetectionTier.Tier1Behavioral,
                    AuthorizedResponse = ResponseAction.KillProcessTree,
                    Evidence = $"Process {pt.ProcessName} (PID {pt.ProcessId}) was started as '{entry.Stem}' with the command-line shape of a {entry.Label.ToLowerInvariant()} " +
                               $"(MITRE {entry.Technique}). The command line is withheld because it can hold passwords and hashes.",
                    Reasoning = "The program name and its arguments together match a known offensive tool being used, not just mentioned. Stopping the process stops the activity.",
                    Metadata = metadata
                };
            }
            return new DetectionEvent
            {
                RuleName = "Attack Toolkit: " + entry.Label + " Observed",
                ProcessName = pt.ProcessName,
                ProcessId = pt.ProcessId,
                SignalType = SignalType.Generic, // an observation must never classify as a terminal outcome
                Confidence = 0.55,
                Tier = DetectionTier.Tier2Indicator,
                AuthorizedResponse = ResponseAction.LogOnly,
                Evidence = $"Process {pt.ProcessName} (PID {pt.ProcessId}) matches '{entry.Stem}' ({entry.Label}, MITRE {entry.Technique}). The command line is withheld.",
                Reasoning = "This tool has honest uses or only matters when run elsewhere, so it is observation only. A name alone never authorizes a response.",
                Metadata = metadata
            };
        }
    }
}
