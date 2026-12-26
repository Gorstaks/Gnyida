using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace Gnyida.Core
{
    [RuleCategory(DetectionCategory.CredentialDump)]
    public sealed class SensitiveStoreReadRule : IDetectionRule
    {
        public string Name => "SensitiveStoreReadRule";
        private const int MaxCachedSignatures = 256;
        private readonly Func<int, long> _creationTime;
        private readonly Func<int, string?> _imagePath;
        private readonly Func<string, bool> _isSigned;
        private readonly string[] _trustedRoots;
        private readonly System.Collections.Concurrent.ConcurrentDictionary<string, bool> _signatures =
            new(StringComparer.OrdinalIgnoreCase);

        public SensitiveStoreReadRule() : this(WindowsProcessTreeOperations.GetCreationTime) { }

        internal SensitiveStoreReadRule(Func<int, long> creationTime)
            : this(creationTime, SecurityValidation.GetProcessImagePath,
                path => SecurityValidation.VerifyAuthenticodeSignature(path), CredentialStoreOwners.MachineTrustedRoots()) { }

        internal SensitiveStoreReadRule(Func<int, long> creationTime, Func<int, string?> imagePath,
            Func<string, bool> isSigned, string[] trustedRoots)
        {
            _creationTime = creationTime ?? throw new ArgumentNullException(nameof(creationTime));
            _imagePath = imagePath ?? throw new ArgumentNullException(nameof(imagePath));
            _isSigned = isSigned ?? throw new ArgumentNullException(nameof(isSigned));
            _trustedRoots = trustedRoots ?? throw new ArgumentNullException(nameof(trustedRoots));
        }

        public DetectionEvent? Evaluate(FusedTelemetryContext context)
        {
            if (context.TriggeringEvent is not FileActivityTelemetry file ||
                file.ProcessId <= 4 || file.OperationType != "READ") return null;
            bool sessionStore = !CredentialReadTracker.IsSensitivePath(file.FilePath) &&
                                CredentialReadTracker.IsBrowserSessionStore(file.FilePath);
            if (!sessionStore && !CredentialReadTracker.IsSensitivePath(file.FilePath)) return null;

            // Pin the lifetime when available. A delayed read from a previous PID occupant
            // must not corroborate a payload in a replacement process.
            string creationTime = "";
            try
            {
                long created = _creationTime(file.ProcessId);
                if (created > 0 && DateTime.FromFileTimeUtc(created) <= file.Timestamp)
                    creationTime = created.ToString(System.Globalization.CultureInfo.InvariantCulture);
            }
            catch (Exception ex) { /* Unavailable identity retains the existing observe-only read path. */ BestEffort.Debug(ex, "SensitiveStoreReadRule.Evaluate()"); }

            // Credential Store Guard: who read the store, relative to the browser that owns it. Attribution
            // only. Ownership never changes tier, response or the correlation markers below; the infostealer
            // chains keep deciding containment.
            var owner = CredentialStoreOwners.FindOwner(file.FilePath);
            var ownership = CredentialStoreOwnership.Unknown;
            string? image = null;
            if (owner != null && creationTime.Length > 0) // the image must belong to the pinned lifetime
            {
                try { image = _imagePath(file.ProcessId); }
                catch (Exception ex) { BestEffort.Debug(ex, "SensitiveStoreReadRule.ImagePath"); }
                // Re-pin after the image lookup: a PID reused in between must not be classified.
                if (image != null && SameLifetime(file.ProcessId, creationTime))
                    ownership = CredentialStoreOwners.Classify(owner, image, IsSignedCached, _trustedRoots);
                else
                    image = null;
            }

            // The owning browser reads its own web-app storage constantly; only another reader is evidence.
            if (sessionStore && ownership == CredentialStoreOwnership.Owner) return null;

            var metadata = new Dictionary<string, string>
            {
                ["SensitiveFileAccess"] = "true", ["FilePath"] = file.FilePath,
                ["AccessSource"] = "KernelFileRead", ["Ownership"] = ownership.ToString(),
                ["ProcessCreationTime"] = creationTime
            };
            if (owner != null) metadata["StoreOwner"] = owner.Name;
            if (sessionStore) metadata["StoreKind"] = "BrowserSessionStorage";
            if (image != null) metadata["ImagePath"] = image;

            return new DetectionEvent
            {
                RuleName = "Sensitive File Access: ETW Credential Store Read",
                ProcessId = file.ProcessId, ProcessName = file.ProcessName,
                Timestamp = file.Timestamp, Confidence = 0.60,
                Tier = DetectionTier.Tier2Indicator, AuthorizedResponse = ResponseAction.LogOnly,
                SignalType = SignalType.Generic,
                Evidence = BuildEvidence(file.ProcessId, ownership, owner, image),
                Reasoning = "A credential/session store read was observed. Legitimate browsers and backup tools " +
                    "also read these files. This alone never authorizes containment; independent C2 or memory-inspected PE payload evidence is required.",
                Metadata = metadata
            };
        }

        private bool SameLifetime(int pid, string creationTime)
        {
            try
            {
                return _creationTime(pid).ToString(System.Globalization.CultureInfo.InvariantCulture) == creationTime;
            }
            catch (Exception ex) { BestEffort.Debug(ex, "SensitiveStoreReadRule.SameLifetime"); return false; }
        }

        private bool IsSignedCached(string path)
        {
            if (_signatures.TryGetValue(path, out var cached)) return cached;
            bool signed = _isSigned(path);
            if (_signatures.Count >= MaxCachedSignatures) _signatures.Clear();
            _signatures[path] = signed;
            return signed;
        }

        internal static string BuildEvidence(int pid, CredentialStoreOwnership ownership,
            CredentialStoreOwners.StoreOwner? owner, string? image)
        {
            const string Prefix = "Kernel-File Read event attributed to PID ";
            switch (ownership)
            {
                case CredentialStoreOwnership.Owner:
                    return $"{Prefix}{pid}: {owner!.Name} read its own store ('{image}'); target path is in FilePath metadata.";
                case CredentialStoreOwnership.Foreign:
                    return $"{Prefix}{pid}: '{image}' read a {owner!.Name} store it does not own (foreign reader); target path is in FilePath metadata.";
                default:
                    return $"{Prefix}{pid}; target path is in FilePath metadata.";
            }
        }
    }

    [RuleCategory(DetectionCategory.CredentialDump)]
    public class LsassAccessRule : IDetectionRule
    {
        public string Name => "LsassAccessRule";

        // Named dump tools live in the compressed indicator resource (see IndicatorCatalog). Same ordinal matching.
        private static readonly string[] DumpToolTokens = IndicatorCatalog.List("credAccess.dumpTools");

        public DetectionEvent? Evaluate(FusedTelemetryContext context)
        {
            if (context.TriggeringEvent is ProcessTelemetry pt)
            {
                var cmd = (pt.CommandLine ?? "").ToLowerInvariant();
                if (cmd.Contains("lsass") && 
                    (cmd.Contains("dumptool") || 
                     cmd.Contains("minidump") || 
                     DumpToolTokens.Any(cmd.Contains)))
                {
                    // Script-block text is content, not an action: a defensive script whose rules
                    // mention "lsass" and "minidump" was killed at every logon. Observe only. A script
                    // that really dumps LSASS still trips Tier1 elsewhere: the rundll32/procdump child
                    // it spawns has a real command line, and LSASS handle access is watched directly.
                    if (pt.IsScriptBlockText)
                        return BuildScriptTextObservation(pt);

                    return new DetectionEvent
                    {
                        RuleName = Name,
                        ProcessName = pt.ProcessName,
                        ProcessId = pt.ProcessId,
                        SignalType = SignalType.LsassAccess,
                        Family = TerminalFamily.CredentialDump,
                        Confidence = 0.90,
                        Tier = DetectionTier.Tier1Behavioral,
                        AuthorizedResponse = ResponseAction.KillProcessTree,
                        Evidence = $"LSASS dumping command pattern: {cmd}",
                        Reasoning = "Process invoked utility targeting the Local Security Authority Subsystem Service (LSASS) memory space."
                    };
                }
            }
            return null;
        }

        private const int ScriptExcerptLength = 300;

        /// <summary>
        /// Observe-only event for dump keywords inside script-block text. The rule name, signal type and
        /// family are chosen so tier law cannot promote it (no credential-dump name fragments, no
        /// LsassAccess signal, no family).
        /// </summary>
        internal static DetectionEvent BuildScriptTextObservation(ProcessTelemetry pt)
        {
            var text = pt.CommandLine ?? "";
            var excerpt = text.Length > ScriptExcerptLength ? text.Substring(0, ScriptExcerptLength) + "..." : text;
            return new DetectionEvent
            {
                RuleName = "PowerShell Script Text: Memory Dump Keywords",
                ProcessName = pt.ProcessName,
                ProcessId = pt.ProcessId,
                SignalType = SignalType.Generic,
                Confidence = 0.50,
                Tier = DetectionTier.Tier2Indicator,
                AuthorizedResponse = ResponseAction.LogOnly,
                Evidence = $"Script block ({text.Length} chars) names the LSA process together with a dump technique. Excerpt: {excerpt}",
                Reasoning = "Keywords in script text are not an action. Security tools, detection rules and documentation " +
                            "contain these words. A real dump is detected from the process it spawns or from its handle " +
                            "access to the LSA process, not from this text.",
                Metadata = new Dictionary<string, string>
                {
                    ["Source"] = "ScriptBlockText",
                    ["ScriptLength"] = text.Length.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    ["Action"] = "LogOnly"
                }
            };
        }
    }


    [RuleCategory(DetectionCategory.CredentialDump)]
    public class ChromeRemoteDebuggingRule : IDetectionRule
    {
        public string Name => "ChromeRemoteDebuggingRule";

        private static readonly HashSet<string> BrowserProcesses = new(StringComparer.OrdinalIgnoreCase)
        {
            "chrome", "msedge", "brave", "vivaldi", "opera", "chromium"
        };

        public DetectionEvent? Evaluate(FusedTelemetryContext context)
        {
            if (context.TriggeringEvent is ProcessTelemetry pt)
            {
                // Detect browser launched with --remote-debugging-port which enables
                // full session/cookie access via Chrome DevTools Protocol (CDP)
                var procName = Gnyida.Core.StringNet48.ReplaceIgnoreCase(pt.ProcessName, ".exe", "");
                if (!BrowserProcesses.Contains(procName)) return null;

                var cmd = (pt.CommandLine ?? "").ToLowerInvariant();
                if (cmd.Contains("--remote-debugging-port"))
                {
                    // Check who launched it - if parent is a known browser (self-spawn), skip
                    if (!string.IsNullOrEmpty(pt.ParentProcessName))
                    {
                        var parentName = Gnyida.Core.StringNet48.ReplaceIgnoreCase(pt.ParentProcessName, ".exe", "");
                        if (BrowserProcesses.Contains(parentName))
                            return null; // Browser spawning its own subprocess with debug port - normal
                    }

                    return new DetectionEvent
                    {
                        RuleName = Name,
                        ProcessName = pt.ProcessName,
                        ProcessId = pt.ProcessId,
                        SignalType = SignalType.CredentialTheft,
                        Family = TerminalFamily.CredentialDump,
                        Confidence = 0.90,
                        Tier = DetectionTier.Tier1Behavioral,
                        AuthorizedResponse = ResponseAction.KillProcessTree,
                        Evidence = $"Browser '{pt.ProcessName}' (PID {pt.ProcessId}) launched with --remote-debugging-port: {cmd}",
                        Reasoning = "A browser was launched with the Chrome DevTools Protocol remote debugging port enabled by a non-browser parent process. " +
                                    "This allows full programmatic access to all open tabs, cookies, session tokens, and saved passwords " +
                                    "without touching any credential file on disk. Common technique in session hijacking attacks."
                    };
                }
            }
            return null;
        }
    }

    /// <summary>
    /// v2.7.1: Detects browser / browser-like apps launched with dangerous control or
    /// origin-isolation-defeating flags (--load-extension, --disable-web-security,
    /// --remote-debugging-*, site-isolation disable, or app-mode + persistent profile).
    /// Complements ChromeRemoteDebuggingRule (which is CDP-port-only and browser-only) by
    /// covering the wider flag set and any process, not just the mainstream browser names.
    ///
    /// Strong control/evasion flag launched by a NON-browser parent -> Tier1 KillProcessTree
    /// (that is the site->app hijack launch shape). A strong flag from a browser parent, or
    /// only weak flags, is Tier2 LogOnly (legitimate automation / kiosk / packaged web app).
    /// </summary>

    [RuleCategory(DetectionCategory.CredentialDump)]
    public class DangerousBrowserFlagRule : IDetectionRule
    {
        public string Name => "DangerousBrowserFlagRule";

        private static readonly HashSet<string> BrowserProcesses = new(StringComparer.OrdinalIgnoreCase)
        {
            "chrome", "msedge", "msedgewebview2", "brave", "vivaldi", "opera", "chromium", "firefox"
        };

        public DetectionEvent? Evaluate(FusedTelemetryContext context)
        {
            if (!(context.TriggeringEvent is ProcessTelemetry pt)) return null;

            var (risk, flags) = Gnyida.Core.DangerousLaunchFlagHeuristics.Classify(pt.CommandLine);
            if (risk == Gnyida.Core.DangerousLaunchFlagHeuristics.FlagRisk.None) return null;

            // The Chrome debug port alone is already owned by ChromeRemoteDebuggingRule for
            // known browsers - don't double-fire when that is the ONLY flag on a browser.
            bool parentIsBrowser = false;
            if (!string.IsNullOrEmpty(pt.ParentProcessName))
            {
                var parentName = Gnyida.Core.StringNet48.ReplaceIgnoreCase(pt.ParentProcessName, ".exe", "");
                parentIsBrowser = BrowserProcesses.Contains(parentName);
            }

            bool strong = risk == Gnyida.Core.DangerousLaunchFlagHeuristics.FlagRisk.Strong;
            bool killShape = strong && !parentIsBrowser;

            var matched = string.Join(" ", flags);

            return new DetectionEvent
            {
                RuleName = Name,
                ProcessName = pt.ProcessName,
                ProcessId = pt.ProcessId,
                SignalType = killShape ? SignalType.CredentialTheft : SignalType.SuspiciousProcess,
                Family = killShape ? TerminalFamily.CredentialDump : (TerminalFamily?)null,
                Confidence = killShape ? 0.85 : 0.55,
                Tier = killShape ? DetectionTier.Tier1Behavioral : DetectionTier.Tier2Indicator,
                AuthorizedResponse = killShape ? ResponseAction.KillProcessTree : ResponseAction.LogOnly,
                Evidence = $"'{pt.ProcessName}' (PID {pt.ProcessId}) launched with dangerous flag(s) [{matched}] " +
                           $"by parent '{pt.ParentProcessName ?? "?"}'. CommandLine: {pt.CommandLine}",
                Reasoning = "The process was launched with browser control/automation or origin-isolation-defeating flags. " +
                            "--load-extension side-loads an unpacked extension (full page access), --disable-web-security / " +
                            "site-isolation disable removes cross-origin protections, and remote-debugging exposes the whole " +
                            "session to a local controller. Launched by a non-browser parent, this is the launch shape of a " +
                            "site-to-local-app hijack / relay. " +
                            (killShape
                                ? "Non-browser parent + strong control flag - kill-grade."
                                : "Browser-parent or weak flags only - observe/log (legitimate automation, kiosk, or packaged web app can look like this)."),
                Metadata = new Dictionary<string, string>
                {
                    ["Flags"] = matched,
                    ["ParentProcess"] = pt.ParentProcessName ?? "",
                    ["ParentIsBrowser"] = parentIsBrowser.ToString(),
                    ["WeakObserveSeed"] = killShape ? "false" : "true",
                }
            };
        }
    }

}
