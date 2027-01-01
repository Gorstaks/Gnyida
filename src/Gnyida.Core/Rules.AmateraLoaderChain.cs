using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
namespace Gnyida.Core
{
    /// <summary>
    /// Amatera (rebranded ACR Stealer) delivered by ClearFake, and the implants its buyer installs
    /// afterwards (Deception.Pro operation report, December 2026). The stealer itself finishes in under
    /// a minute, so the rule targets what the chain DOES that ordinary software does not:
    /// <list type="bullet">
    /// <item>An AutoIt interpreter starts MSBuild (the AutoIt-to-MSBuild inline-task implant). Tier1.</item>
    /// <item>A non-browser host starts Chrome/Edge with the hidden-desktop (hVNC) argument set: no sandbox,
    /// <c>--allow-no-sandbox-job</c>, a fresh profile under Temp and no automation channel. Tier1 from a
    /// known loader host (MSBuild, AutoIt, unregmp2, .NET LOLBins), Tier2 from anything else.</item>
    /// <item>A NetSupport client started from a user-writable folder whose <c>client32.ini</c> hides it
    /// (silent / HideWhenIdle / no tray icon) and dials a gateway. The renamed <c>iron.exe</c> is caught by
    /// its configuration, not its name. Tier1.</item>
    /// <item>unregmp2.exe started by an unexpected parent (shellcode host for the Needle installer). Tier2.</item>
    /// </list>
    /// Kill-grade detections use KillProcessTree, so the chain tracer stops the loader ancestry and
    /// quarantines the user-writable attack-root images. Contact with this chain's infrastructure is
    /// <see cref="ChainIocContactRule"/>; its registry persistence is cleaned by
    /// <see cref="LoaderChainPersistenceMonitor"/>.
    /// </summary>
    [RuleCategory(DetectionCategory.CampaignIoC)]
    public sealed class AmateraLoaderChainRule : IDetectionRule
    {
        internal const string AutoItMsBuildTitle = "Amatera Chain: AutoIt-Driven MSBuild Implant";
        internal const string HiddenBrowserTitle = "Amatera Chain: Hidden-Desktop Browser Launch";
        internal const string NetSupportTitle = "Amatera Chain: Covert NetSupport Client";
        internal const string Unregmp2Title = "Amatera Chain: Unexpected unregmp2 Host";
        internal static readonly string Campaign = ChainIntel.Label("amatera");
        private const int MaxConfigBytes = 64 * 1024;
        // Hosts this chain runs the hidden browser from. Legitimate browser automation uses a driver
        // (node, python, chromedriver, msedgedriver) and a debugging channel, not these.
        private static readonly HashSet<string> LoaderHosts = new(StringComparer.OrdinalIgnoreCase)
        {
            "msbuild", "autoit3", "autoit3_x64", "unregmp2", "regasm", "regsvcs", "installutil", "aspnet_compiler",
        };
        // Windows components that start unregmp2.exe during per-user Media Player setup.
        private static readonly HashSet<string> Unregmp2Parents = new(StringComparer.OrdinalIgnoreCase)
        {
            "runonce", "explorer", "svchost", "ie4uinit", "msiexec", "setup", "unregmp2", "dism", "tiworker",
            "trustedinstaller", "userinit", "wmplayer", "setuphost",
        };
        private readonly Func<string, string?> _readConfig;
        public AmateraLoaderChainRule() : this(ReadSmallFile) { }
        internal AmateraLoaderChainRule(Func<string, string?> readConfig)
        {
            _readConfig = readConfig ?? throw new ArgumentNullException(nameof(readConfig));
        }
        public string Name => "AmateraLoaderChainRule";
        public DetectionEvent? Evaluate(FusedTelemetryContext context)
        {
            return context?.TriggeringEvent is ProcessTelemetry p && p.ProcessId > 4 && !p.IsScriptBlockText ? EvaluateProcess(p) : null;
        }
        private DetectionEvent? EvaluateProcess(ProcessTelemetry p)
        {
            var image = Stem(p.ImagePath, p.ProcessName);
            var parent = Stem(null, p.ParentProcessName);
            if (image == "msbuild" && parent.StartsWith("autoit3", StringComparison.Ordinal))
                return Build(p, AutoItMsBuildTitle, TerminalFamily.Evasion, 0.92, "T1127.001",
                    $"AutoIt interpreter '{p.ParentProcessName}' (PID {p.ParentProcessId}) started MSBuild",
                    "AutoIt scripts have no reason to run MSBuild. The Amatera chain uses an AutoIt loader to start MSBuild on a " +
                    "dropped project whose inline task is the implant, so the code runs inside a signed Microsoft binary.");
            if (ChainIntel.Browsers.Contains(image) && IsHiddenDesktopLaunch(p.CommandLine) && !ChainIntel.Browsers.Contains(parent))
            {
                bool loaderHost = LoaderHosts.Contains(parent);
                return Build(p, HiddenBrowserTitle, loaderHost ? TerminalFamily.CredentialDump : (TerminalFamily?)null,
                    loaderHost ? 0.90 : 0.60, "T1185",
                    $"'{p.ProcessName}' started by '{p.ParentProcessName}' (PID {p.ParentProcessId}) with no sandbox, no sandbox job and a Temp profile",
                    "This argument set starts a browser the signed-in user cannot see, the way hidden-desktop (hVNC) modules drive " +
                    "a victim's session from their own machine. " +
                    (loaderHost ? "The parent is a loader host, not a user or an automation driver." : "The parent is not a known loader host, so this is reported for review."));
            }
            if (image == "unregmp2" && !Unregmp2Parents.Contains(parent))
                return Build(p, Unregmp2Title, null, 0.55, "T1055",
                    $"unregmp2.exe started by '{p.ParentProcessName}' (PID {p.ParentProcessId})",
                    "The Amatera loader injected its Needle extension installer into a 32-bit unregmp2.exe. Windows starts this " +
                    "binary only during Media Player setup. Reported for review; the injection itself is a separate detection.");
            var iniPath = NetSupportConfigPath(p.ImagePath);
            if (iniPath != null)
            {
                var config = ParseNetSupportConfig(_readConfig(iniPath));
                if (config.IsCovert)
                    return Build(p, NetSupportTitle, TerminalFamily.C2Beacon, 0.92, "T1219",
                        $"'{p.ImagePath}' runs with '{iniPath}': gateway '{config.Gateway}', {config.HidingFlags}",
                        "A NetSupport client in a user-writable folder, configured to hide from the user and call out to a gateway, " +
                        "is a remote-access trojan regardless of its file name. The Amatera chain installs it as iron.exe.",
                    extra: new Dictionary<string, string> { ["Gateway"] = config.Gateway, ["ConfigPath"] = iniPath });
            }
            return null;
        }
        private static DetectionEvent Build(ProcessTelemetry p, string title, TerminalFamily? family, double confidence,
            string technique, string evidence, string reasoning, Dictionary<string, string>? extra = null)
        {
            bool tier1 = family.HasValue;
            var cmd = p.CommandLine ?? "";
            var metadata = new Dictionary<string, string>
            {
                ["Campaign"] = Campaign,
                ["Technique"] = technique,
                ["ParentProcessId"] = p.ParentProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture),
                ["ParentProcess"] = p.ParentProcessName ?? "",
                ["WeakObserveSeed"] = tier1 ? "false" : "true",
            };
            if (extra != null) foreach (var kv in extra) metadata[kv.Key] = kv.Value;
            return new DetectionEvent
            {
                RuleName = title,
                ProcessId = p.ProcessId,
                ProcessName = p.ProcessName,
                SignalType = SignalType.SuspiciousProcess,
                Family = family,
                Confidence = confidence,
                Tier = tier1 ? DetectionTier.Tier1Behavioral : DetectionTier.Tier2Indicator,
                AuthorizedResponse = tier1 ? ResponseAction.KillProcessTree : ResponseAction.LogOnly,
                Evidence = $"{evidence}. Command: '{cmd.Substring(0, Math.Min(400, cmd.Length))}'",
                Reasoning = reasoning,
                Metadata = metadata,
            };
        }
        /// <summary>
        /// Hidden-desktop browser shape: no sandbox, no sandbox job object, a profile under Temp, and no
        /// headless mode or debugging channel (automation uses those; a hidden desktop needs neither).
        /// </summary>
        internal static bool IsHiddenDesktopLaunch(string? commandLine)
        {
            if (string.IsNullOrWhiteSpace(commandLine)) return false;
            var cmd = commandLine!.ToLowerInvariant();
            if (!cmd.Contains("--no-sandbox") || !cmd.Contains("--allow-no-sandbox-job")) return false;
            if (cmd.Contains("--headless") || cmd.Contains("--remote-debugging")) return false;
            var m = Regex.Match(cmd, @"--user-data-dir=(""[^""]*""|\S+)", RegexOptions.CultureInvariant);
            if (!m.Success) return false;
            var dir = m.Groups[1].Value.Trim('"');
            return dir.Contains(@"\temp\") || dir.Contains("%temp%") || dir.Contains(@"\tmp\");
        }
        /// <summary>Path of client32.ini next to a user-writable image, or null.</summary>
        internal static string? NetSupportConfigPath(string? imagePath)
        {
            if (string.IsNullOrWhiteSpace(imagePath) || imagePath!.IndexOfAny(Path.GetInvalidPathChars()) >= 0) return null;
            if (!RegistryRemovalPolicy.IsUserWritableLocation(imagePath)) return null;
            var dir = Path.GetDirectoryName(imagePath);
            return string.IsNullOrEmpty(dir) ? null : Path.Combine(dir, "client32.ini");
        }
        internal readonly struct NetSupportConfig
        {
            public NetSupportConfig(string gateway, string hidingFlags) { Gateway = gateway; HidingFlags = hidingFlags; }
            public string Gateway { get; }
            public string HidingFlags { get; }
            public bool IsCovert => Gateway.Length > 0 && HidingFlags.Length > 0;
        }
        /// <summary>Reads the gateway and hiding options from client32.ini text. Pure (tests).</summary>
        internal static NetSupportConfig ParseNetSupportConfig(string? text)
        {
            if (string.IsNullOrEmpty(text)) return new NetSupportConfig("", "");
            string gateway = "";
            var hiding = new List<string>();
            foreach (var raw in text!.Split('\n'))
            {
                var line = raw.Trim();
                int eq = line.IndexOf('=');
                if (eq <= 0 || line[0] == ';') continue;
                var key = line.Substring(0, eq).Trim();
                var value = line.Substring(eq + 1).Trim();
                if (key.Equals("GatewayAddress", StringComparison.OrdinalIgnoreCase) && gateway.Length == 0) gateway = value;
                else if (key.Equals("silent", StringComparison.OrdinalIgnoreCase) && value == "1") hiding.Add("silent=1");
                else if (key.Equals("HideWhenIdle", StringComparison.OrdinalIgnoreCase) && value == "1") hiding.Add("HideWhenIdle=1");
                else if (key.Equals("SysTray", StringComparison.OrdinalIgnoreCase) && value == "0") hiding.Add("SysTray=0");
            }
            return new NetSupportConfig(gateway, string.Join(", ", hiding));
        }
        private static string? ReadSmallFile(string path)
        {
            try
            {
                var info = new FileInfo(path);
                if (!info.Exists || info.Length > MaxConfigBytes || (info.Attributes & FileAttributes.ReparsePoint) != 0) return null;
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(stream);
                return reader.ReadToEnd();
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is ArgumentException || ex is NotSupportedException)
            {
                BestEffort.Debug(ex, "AmateraLoaderChainRule.ReadConfig");
                return null;
            }
        }
        private static string Stem(string? imagePath, string? processName) => ChainIntel.Stem(imagePath, processName);
    }
}
