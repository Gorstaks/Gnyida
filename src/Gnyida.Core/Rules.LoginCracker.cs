using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
namespace Gnyida.Core
{
    /// <summary>
    /// Detects an online login cracker (THC Hydra and its renamed or wrapped copies) by the shape of what
    /// it is asked to do, not by a bare name. A login cracker run needs three things on its command line:
    /// a login source (-l / -L), a password source (-p / -P / -C / -x) and a service target
    /// ("ssh://host", or a trailing service word, or -M targets). Substring matching on the tool name is
    /// not safe: unrelated software ships a "hydra" executable, and the existing attack-tool rule kills on
    /// a match.
    ///
    /// Tiers:
    ///   - Tier1 / KillProcessTree: the tool is named (image, argument or wrapper such as wsl/bash) AND the
    ///     full login+password+target shape is present. Confidence 0.95.
    ///   - Tier1 / KillProcessTree: any image, but BOTH list flags (-L file, -P file) AND a "service://" URL.
    ///     This is the renamed-binary path. Confidence 0.90. The single-credential form (-l/-p) is not
    ///     accepted without the name because curl and ssh use the same letters.
    ///   - Tier2 / LogOnly: a distinctive name alone (GUI, wizard, default-credential list builder).
    ///
    /// Secrets: the command line of a cracker contains the passwords it is trying. Evidence and metadata
    /// carry only the service word, the target host and the shape flags, never the command line.
    /// </summary>
    [RuleCategory(DetectionCategory.CredentialDump)]
    public class LoginCrackerRule : IDetectionRule
    {
        public string Name => "LoginCrackerRule";
        private const int MaxCommandLength = 8192;
        private const int MaxTokens = 256;
        private static readonly char[] UrlAuthorityEnd = { '/', '?', '#' };
        private static readonly HashSet<string> Tools = new(IndicatorCatalog.Lower("loginCracker.tools"), StringComparer.Ordinal);
        private static readonly HashSet<string> AmbiguousTools = new(IndicatorCatalog.Lower("loginCracker.ambiguousTools"), StringComparer.Ordinal);
        private static readonly HashSet<string> HelperTools = new(IndicatorCatalog.Lower("loginCracker.helperTools"), StringComparer.Ordinal);
        private static readonly HashSet<string> Services = new(IndicatorCatalog.Lower("loginCracker.services"), StringComparer.Ordinal);
        /// <summary>What the command line asks the process to do. Contains no secret values.</summary>
        internal readonly struct Shape
        {
            public Shape(bool named, bool distinctiveName, bool helperName, bool login, bool password, bool colonFile,
                bool upperLists, string service, string target, bool targetList)
            {
                Named = named; DistinctiveName = distinctiveName; HelperName = helperName; Login = login;
                Password = password; ColonFile = colonFile; UpperLists = upperLists; Service = service; Target = target; TargetList = targetList;
            }
            public bool Named { get; }
            public bool DistinctiveName { get; }
            public bool HelperName { get; }
            public bool Login { get; }
            public bool Password { get; }
            /// <summary>-C: a file of ready-made login:password pairs, which needs no separate login source.</summary>
            public bool ColonFile { get; }
            /// <summary>Both -L and -P are present and each is followed by a value.</summary>
            public bool UpperLists { get; }
            public string Service { get; }
            public string Target { get; }
            public bool TargetList { get; }
            public bool HasCredentialSource => (Login && Password) || ColonFile;
            public bool HasTarget => Service.Length > 0 && (Target.Length > 0 || TargetList);
        }
        internal static List<string> Tokenize(string commandLine)
        {
            var tokens = new List<string>();
            if (string.IsNullOrEmpty(commandLine)) return tokens;
            var text = commandLine.Length > MaxCommandLength ? commandLine.Substring(0, MaxCommandLength) : commandLine;
            var current = new System.Text.StringBuilder();
            char quote = '\0';
            bool any = false;
            foreach (char c in text)
            {
                if (quote != '\0')
                {
                    if (c == quote) quote = '\0'; else current.Append(c);
                    continue;
                }
                if (c == '"' || c == '\'') { quote = c; any = true; continue; }
                if (char.IsWhiteSpace(c))
                {
                    if (any || current.Length > 0) { tokens.Add(current.ToString()); current.Clear(); any = false; }
                    if (tokens.Count >= MaxTokens) return tokens;
                    continue;
                }
                current.Append(c);
                any = true;
            }
            if (any || current.Length > 0) tokens.Add(current.ToString());
            return tokens;
        }
        private static string Stem(string token)
        {
            if (string.IsNullOrEmpty(token)) return "";
            var t = token.Replace('/', '\\');
            int slash = t.LastIndexOf('\\');
            if (slash >= 0) t = t.Substring(slash + 1);
            if (t.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) t = t.Substring(0, t.Length - 4);
            return t.ToLowerInvariant();
        }
        /// <summary>Splits a token that holds an embedded command ("bash -c 'cracker -l x ...'") into more tokens.</summary>
        private static IEnumerable<string> Flatten(List<string> tokens)
        {
            foreach (var token in tokens)
            {
                yield return token;
                if (token.IndexOf(' ') > 0 && token.Length > 8)
                    foreach (var inner in Tokenize(token)) yield return inner;
            }
        }
        private static bool IsFlag(string token, char letter, bool allowGlued)
        {
            if (token.Length < 2 || token[0] != '-' || token[1] != letter) return false;
            return token.Length == 2 || allowGlued;
        }
        internal static Shape Analyze(string? imagePath, string? processName, string? commandLine)
        {
            var tokens = Flatten(Tokenize(commandLine ?? "")).Take(MaxTokens * 2).ToList();
            string imageStem = Stem(imagePath ?? "");
            if (imageStem.Length == 0) imageStem = Stem(processName ?? "");
            var stems = new List<string> { imageStem };
            stems.AddRange(tokens.Select(Stem));
            bool toolName = stems.Any(s => Tools.Contains(s));
            bool distinctive = stems.Any(s => Tools.Contains(s) && !AmbiguousTools.Contains(s));
            bool helper = stems.Any(s => HelperTools.Contains(s));
            // A named cracker may glue the value to the flag (-lroot). An unnamed process may not, because
            // other programs use the same letters for unrelated options.
            bool glued = toolName;
            bool login = false, password = false, colonFile = false, upperL = false, upperP = false;
            string service = "", target = "";
            bool targetList = false;
            for (int i = 0; i < tokens.Count; i++)
            {
                var t = tokens[i];
                bool hasValue = i + 1 < tokens.Count && tokens[i + 1].Length > 0 && tokens[i + 1][0] != '-';
                if (IsFlag(t, 'l', glued)) login = true;
                else if (IsFlag(t, 'L', glued)) { login = true; upperL = hasValue || t.Length > 2; }
                else if (IsFlag(t, 'C', glued)) { password = true; colonFile = true; }
                else if (IsFlag(t, 'p', glued) || IsFlag(t, 'x', glued)) password = true;
                else if (IsFlag(t, 'P', glued)) { password = true; upperP = hasValue || t.Length > 2; }
                else if (IsFlag(t, 'M', glued)) targetList = hasValue || t.Length > 2;
                int sep = t.IndexOf("://", StringComparison.Ordinal);
                if (sep > 0 && service.Length == 0)
                {
                    var svc = t.Substring(0, sep).ToLowerInvariant();
                    if (Services.Contains(svc))
                    {
                        service = svc;
                        target = HostOf(t.Substring(sep + 3));
                    }
                }
            }
            if (service.Length == 0 && toolName)
            {
                // "tool -l x -P y 10.0.0.5 ssh": the service word is a bare argument after the target.
                for (int i = 1; i < tokens.Count; i++)
                {
                    var word = tokens[i].ToLowerInvariant();
                    if (!Services.Contains(word)) continue;
                    if (tokens[i - 1].StartsWith("-", StringComparison.Ordinal) && tokens[i - 1].Length == 2) continue; // a flag value
                    service = word;
                    target = tokens[i - 1].StartsWith("-", StringComparison.Ordinal) ? "" : HostOf(tokens[i - 1]);
                    break;
                }
            }
            if (targetList) target = ""; // the value after -M is a file name, not a host
            return new Shape(toolName, distinctive, helper, login, password, colonFile, upperL && upperP, service, target, targetList);
        }
        /// <summary>Host part of "host:port/path" or "[v6]:port"; never userinfo, so no credential can leak.</summary>
        internal static string HostOf(string hostAndRest)
        {
            if (string.IsNullOrEmpty(hostAndRest)) return "";
            int end = hostAndRest.IndexOfAny(UrlAuthorityEnd);
            var authority = end >= 0 ? hostAndRest.Substring(0, end) : hostAndRest;
            int at = authority.LastIndexOf('@');
            if (at >= 0) authority = authority.Substring(at + 1);
            if (authority.StartsWith("[", StringComparison.Ordinal))
            {
                int close = authority.IndexOf(']');
                return close > 0 ? authority.Substring(0, close + 1) : "";
            }
            int colon = authority.IndexOf(':');
            if (colon >= 0) authority = authority.Substring(0, colon);
            if (authority.Length > 255) authority = authority.Substring(0, 255);
            return authority;
        }
        public DetectionEvent? Evaluate(FusedTelemetryContext context)
        {
            if (context.TriggeringEvent is not ProcessTelemetry pt) return null;
            if (pt.IsScriptBlockText) return null; // script text that mentions the tool is not a run of it
            var shape = Analyze(pt.ImagePath, pt.ProcessName, pt.CommandLine);
            bool fullNamed = shape.Named && shape.HasCredentialSource && shape.HasTarget;
            bool renamed = !shape.Named && shape.UpperLists && shape.Service.Length > 0 && shape.Target.Length > 0;
            if (fullNamed || renamed)
            {
                return new DetectionEvent
                {
                    RuleName = "Credential Attack: Online Login Cracker Run",
                    ProcessName = pt.ProcessName,
                    ProcessId = pt.ProcessId,
                    SignalType = SignalType.SuspiciousProcess,
                    Family = TerminalFamily.CredentialDump,
                    Confidence = fullNamed ? 0.95 : 0.90,
                    Tier = DetectionTier.Tier1Behavioral,
                    AuthorizedResponse = ResponseAction.KillProcessTree,
                    Evidence = $"Process {pt.ProcessName} (PID {pt.ProcessId}) was started with login and password sources against a " +
                               $"'{shape.Service}' service" + (shape.Target.Length > 0 ? $" at '{shape.Target}'" : " from a target list") +
                               (shape.Named ? " and is named as a login cracker." : " using list-file options under a name that is not a known tool.") +
                               " The command line is withheld because it holds the guessed passwords.",
                    Reasoning = "This command line has the shape of an online password-guessing run (MITRE T1110): login source, password source " +
                                "and a remote service target. Each guess is a logon attempt against the target service, so stopping the process " +
                                "stops the attack.",
                    Metadata = new Dictionary<string, string>
                    {
                        ["Service"] = shape.Service,
                        ["Target"] = shape.Target,
                        ["NamedTool"] = shape.Named ? "true" : "false",
                        ["Technique"] = "T1110",
                        ["ParentProcess"] = pt.ParentProcessName ?? "",
                        ["ParentPid"] = pt.ParentProcessId.ToString(CultureInfo.InvariantCulture)
                    }
                };
            }
            if (shape.DistinctiveName || shape.HelperName)
            {
                return new DetectionEvent
                {
                    RuleName = "Credential Attack: Login Cracker Companion Started",
                    ProcessName = pt.ProcessName,
                    ProcessId = pt.ProcessId,
                    SignalType = SignalType.SuspiciousProcess,
                    Confidence = 0.60,
                    Tier = DetectionTier.Tier2Indicator,
                    AuthorizedResponse = ResponseAction.LogOnly,
                    Evidence = $"Process {pt.ProcessName} (PID {pt.ProcessId}) carries the name of a login-cracker front end or helper, without a complete attack command line.",
                    Reasoning = "A name alone never authorizes a response. Observation only.",
                    Metadata = new Dictionary<string, string>
                    {
                        ["NamedTool"] = "true",
                        ["Technique"] = "T1110"
                    }
                };
            }
            return null;
        }
    }
}
