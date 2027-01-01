using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
namespace Gnyida.Core
{
    /// <summary>
    /// Behaviors shared by recent Windows infection chains after the first paste-and-run step (which
    /// <see cref="ClickFixDetectionRule"/> already covers):
    /// <list type="bullet">
    /// <item><b>Remote mshta</b> (fake Claude Code installer, MP3/HTA polyglot): mshta.exe given a URL or
    /// inline script. Tier1.</item>
    /// <item><b>Defender exclusion from a command line</b> (AmcaStealer, Needle kit): a non-interactive
    /// process adds a path, extension or process exclusion covering a user-writable location. Tier1; from
    /// an interactive shell or for another location, Tier2.</item>
    /// <item><b>Sideload host</b> (TerminalFix LockScreenContentServer + dui70.dll, Yoba signed AI app /
    /// WMPDMC + winmm.dll / wmpdui.dll, SUOMIRAT plugin-container + mozglue.dll): a signed program runs
    /// from a user-writable folder that also holds an UNSIGNED DLL with a name signed programs load from
    /// their own folder. Tier1. A Microsoft-signed Windows binary relocated out of the Windows tree
    /// without such a DLL is Tier2.</item>
    /// <item><b>Bring-your-own Python</b> (TerminalFix reverse tunnel, StormStealer): an embeddable Python
    /// runtime in a user-writable folder started by a script host. Tier2.</item>
    /// <item><b>WMI-spawned hidden PowerShell</b> (Lunex JScript chain): PowerShell with a hidden window and
    /// execution-policy bypass whose parent is the WMI provider host. Tier2.</item>
    /// <item><b>32-bit PowerShell from a script host</b> (fake Claude Code chain): SysWOW64 PowerShell with
    /// an encoded or bypass command started by cmd/mshta/WSH on 64-bit Windows. Tier2.</item>
    /// </list>
    /// File-system and signature checks go through injectable delegates (unit tests) and run only for
    /// images in user-writable locations.
    /// </summary>
    [RuleCategory(DetectionCategory.SecurityEvasion)]
    public sealed class LoaderTradecraftRule : IDetectionRule
    {
        internal const string RemoteMshtaTitle = "Loader Tradecraft: Remote MSHTA Execution";
        internal const string DefenderExclusionTitle = "Loader Tradecraft: Defender Exclusion Added From Command Line";
        internal const string SideloadHostTitle = "Loader Tradecraft: Signed Host With Planted Sideload DLL";
        internal const string RelocatedWindowsBinaryTitle = "Loader Tradecraft: Windows Binary Relocated To User Folder";
        internal const string BringYourOwnPythonTitle = "Loader Tradecraft: Embedded Python Started By Script Host";
        internal const string WmiHiddenPowerShellTitle = "Loader Tradecraft: Hidden PowerShell Spawned Through WMI";
        internal const string Wow64PowerShellTitle = "Loader Tradecraft: 32-bit PowerShell From Script Host";
        internal const string RenamedHostTitle = "Loader Tradecraft: Renamed Microsoft Build Or Script Host";
        internal const string NumericAddressTitle = "Loader Tradecraft: Download From Numeric-Encoded Address";
        internal const string InstallerScriptTitle = "Loader Tradecraft: Installer Runs PowerShell Script From Temp";
        private static readonly string[] SideloadDlls = IndicatorCatalog.Lower("chainTradecraft.sideloadDlls");
        private static readonly string[] ExclusionMarkers = IndicatorCatalog.Lower("chainTradecraft.defenderExclusionMarkers");
        private static readonly HashSet<string> ScriptHosts = new(StringComparer.OrdinalIgnoreCase)
        {
            "powershell", "pwsh", "cmd", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
        };
        // Parents that mean a person typed the command in a console they opened.
        private static readonly HashSet<string> InteractiveParents = new(StringComparer.OrdinalIgnoreCase)
        {
            "explorer", "windowsterminal", "openconsole", "wt",
        };
        private static readonly string[] UserWritableFragments =
        {
            @"\users\", @"\appdata\", @"\temp\", @"\programdata\", @"\downloads\", "%appdata%", "%localappdata%",
            "%temp%", "%tmp%", "%programdata%", "%userprofile%", "$env:appdata", "$env:localappdata", "$env:temp",
            "$env:tmp", "$env:programdata", "$env:userprofile", "-exclusionextension", "-exclusionprocess",
        };
        internal sealed class FileProbe
        {
            public Func<string, bool> IsSigned { get; set; } = p => SecurityValidation.VerifyAuthenticodeSignature(p);
            public Func<string, bool> IsMicrosoftSigned { get; set; } = p => WindowsServicingTrust.IsMicrosoftSigned(p);
            public Func<string, bool> FileExists { get; set; } = File.Exists;
            public Func<string, string, string[]> ListFiles { get; set; } = SafeList;
            public string SystemDirectory { get; set; } = Environment.SystemDirectory;
            public bool Is64BitOs { get; set; } = Environment.Is64BitOperatingSystem;
            public Func<string, string?> OriginalFileName { get; set; } = ReadOriginalFileName;
        }
        private readonly FileProbe _probe;
        public LoaderTradecraftRule() : this(new FileProbe()) { }
        internal LoaderTradecraftRule(FileProbe probe) => _probe = probe ?? throw new ArgumentNullException(nameof(probe));
        public string Name => "LoaderTradecraftRule";
        public DetectionEvent? Evaluate(FusedTelemetryContext context)
        {
            if (!(context?.TriggeringEvent is ProcessTelemetry p) || p.ProcessId <= 4 || p.IsScriptBlockText) return null;
            var image = ChainIntel.Stem(p.ImagePath, p.ProcessName);
            var parent = ChainIntel.Stem(null, p.ParentProcessName);
            var cmd = (p.CommandLine ?? "").ToLowerInvariant();
            if (image == "mshta" && IsRemoteMshta(cmd))
                return Build(p, RemoteMshtaTitle, TerminalFamily.Evasion, 0.92, "T1218.005",
                    "mshta.exe was given a URL or inline script",
                    "mshta runs HTML Application script with full user rights. Fetching it from the web or passing script inline is how " +
                    "fake-installer and fake-CAPTCHA pages start their loaders (the 2026 fake Claude Code page hid the script in an MP3).");
            if (AddsDefenderExclusion(cmd))
            {
                bool hostile = ExclusionCoversUserWritable(cmd) && !InteractiveParents.Contains(parent);
                return Build(p, DefenderExclusionTitle, hostile ? TerminalFamily.Evasion : (TerminalFamily?)null, hostile ? 0.90 : 0.60, "T1562.001",
                    $"'{p.ProcessName}' started by '{p.ParentProcessName}' adds a Microsoft Defender exclusion",
                    "Loaders exclude their own folder from Defender before unpacking the payload. " +
                    (hostile ? "The exclusion covers a user-writable location and the command did not come from an interactive console."
                             : "The target or the interactive parent makes this ambiguous, so it is reported for review. Review the exclusion list in Windows Security."));
            }
            if ((image == "python" || image == "pythonw") && ScriptHosts.Contains(parent) && IsEmbeddedPython(p.ImagePath))
                return Build(p, BringYourOwnPythonTitle, null, 0.60, "T1059.006",
                    $"'{p.ImagePath}' (embeddable Python runtime) started by '{p.ParentProcessName}'",
                    "TerminalFix and the MP4-carrier chain download the official embeddable Python into a user folder and run their implant with it. " +
                    "Developers rarely start the embeddable build from a script host. Reported for review.");
            bool isPowerShell = image == "powershell" || image == "pwsh";
            if (isPowerShell && parent == "wmiprvse" && HasHiddenWindow(cmd) && HasPolicyBypass(cmd))
                return Build(p, WmiHiddenPowerShellTitle, null, 0.65, "T1047",
                    "PowerShell with a hidden window and execution-policy bypass was started through WMI",
                    "Script droppers start PowerShell through WMI so it is not a child of the script. Management agents also use WMI, so this is reported for review.");
            if (image == "powershell" && _probe.Is64BitOs && IsWow64PowerShell(p.ImagePath) &&
                (parent == "cmd" || parent == "mshta" || parent == "wscript" || parent == "cscript") &&
                (HasPolicyBypass(cmd) || HasEncodedCommand(cmd)))
                return Build(p, Wow64PowerShellTitle, null, 0.60, "T1059.001",
                    $"32-bit PowerShell started by '{p.ParentProcessName}' with an encoded or bypass command",
                    "The fake Claude Code loader deliberately ran the 32-bit PowerShell from a scheduled cmd.exe. Some 32-bit installers do this too, so it is reported for review.");
            if (!ChainIntel.Browsers.Contains(image) && IsNumericAddressUrl(cmd))
                return Build(p, NumericAddressTitle, TerminalFamily.Evasion, 0.90, "T1027",
                    "the command line fetches from a URL whose host is a decimal or hexadecimal number",
                    "http://392101017/ is 23.94.252.153 written as one number. Nothing legitimate writes addresses that way; ROMULUS " +
                    "ClickFix commands use it so the address slips past filters that look for dotted IPs or domain names.");
            if (isPowerShell && parent == "msiexec" && (cmd.Contains(@"\temp\") || cmd.Contains("%temp%")) && cmd.Contains(".ps1"))
                return Build(p, InstallerScriptTitle, null, 0.60, "T1218.007",
                    "Windows Installer started PowerShell on a script in Temp",
                    "ROMULUS MSI packages run a VBScript custom action that writes a PowerShell script to Temp and runs it. Some " +
                    "installers run setup scripts the same way, so this is reported for review.");
            var renamed = EvaluateRenamedHost(p);
            if (renamed != null) return renamed;
            return EvaluateSideload(p);
        }
        // Microsoft build and script hosts that loaders copy under another name (PavinLoader: MSBuild as NovosUpdater.exe).
        private static readonly HashSet<string> RenamedHostOriginals = new(StringComparer.OrdinalIgnoreCase)
        {
            "msbuild.exe", "powershell.exe", "pwsh.dll", "cmd.exe", "mshta.exe", "wscript.exe", "cscript.exe", "rundll32.exe",
            "regsvr32.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "certutil.exe", "bitsadmin.exe", "msiexec.exe",
        };
        private DetectionEvent? EvaluateRenamedHost(ProcessTelemetry p)
        {
            var path = p.ImagePath;
            if (string.IsNullOrWhiteSpace(path) || path.IndexOfAny(Path.GetInvalidPathChars()) >= 0) return null;
            if (!RegistryRemovalPolicy.IsUserWritableLocation(path)) return null;
            string file;
            try { file = Path.GetFileName(path); } catch (ArgumentException) { return null; }
            var original = _probe.OriginalFileName(path);
            if (string.IsNullOrEmpty(original) || !RenamedHostOriginals.Contains(original!) ||
                string.Equals(original, file, StringComparison.OrdinalIgnoreCase)) return null;
            if (!_probe.IsMicrosoftSigned(path)) return null;
            return Build(p, RenamedHostTitle, TerminalFamily.Evasion, 0.90, "T1036.003",
                $"'{file}' in a user folder is Microsoft's {original} under another name",
                "A renamed copy of a Microsoft build or script host in a user folder exists to run attacker code under a trusted " +
                "signature while hiding the tool's name. PavinLoader drops MSBuild as NovosUpdater.exe with a project file that loads its DLL.",
                extra: new Dictionary<string, string> { ["OriginalFileName"] = original! });
        }
        internal static bool IsNumericAddressUrl(string cmd)
        {
            foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(cmd,
                         @"\b(?:https?|ftp)://(0x[0-9a-f]{1,8}|\d{8,10})(?=[:/\s""'?]|$)", System.Text.RegularExpressions.RegexOptions.CultureInvariant))
            {
                var host = m.Groups[1].Value;
                ulong value;
                bool ok = host.StartsWith("0x", StringComparison.Ordinal)
                    ? ulong.TryParse(host.Substring(2), System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture, out value)
                    : ulong.TryParse(host, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out value);
                if (ok && value >= 0x01000000UL && value <= 0xFFFFFFFFUL) return true;
            }
            return false;
        }
        private static string? ReadOriginalFileName(string path)
        {
            try { return System.Diagnostics.FileVersionInfo.GetVersionInfo(path).OriginalFilename?.Trim(); }
            catch (Exception ex) when (ex is FileNotFoundException || ex is IOException || ex is UnauthorizedAccessException || ex is ArgumentException)
            {
                BestEffort.Debug(ex, "LoaderTradecraftRule.OriginalFileName");
                return null;
            }
        }
        private DetectionEvent? EvaluateSideload(ProcessTelemetry p)
        {
            var path = p.ImagePath;
            if (string.IsNullOrWhiteSpace(path) || path.IndexOfAny(Path.GetInvalidPathChars()) >= 0) return null;
            if (!RegistryRemovalPolicy.IsUserWritableLocation(path) || SecurityValidation.IsGameOrAntiCheatPath(path)) return null;
            string? dir, file;
            try { dir = Path.GetDirectoryName(path); file = Path.GetFileName(path); }
            catch (ArgumentException) { return null; }
            if (string.IsNullOrEmpty(dir) || string.IsNullOrEmpty(file)) return null;
            var planted = SideloadDlls.Where(d => _probe.FileExists(Path.Combine(dir!, d))).ToList();
            bool windowsName = _probe.FileExists(Path.Combine(_probe.SystemDirectory, file!));
            if (planted.Count == 0 && !windowsName) return null;
            if (!_probe.IsSigned(path)) return null; // not a borrowed signed host; other rules judge unsigned images
            var unsigned = planted.Where(d => !_probe.IsSigned(Path.Combine(dir!, d))).ToList();
            if (unsigned.Count > 0)
                return Build(p, SideloadHostTitle, TerminalFamily.Evasion, 0.90, "T1574.002",
                    $"signed '{path}' runs beside unsigned {string.Join(", ", unsigned)}",
                    "Windows loads a DLL from the program's own folder before System32. Recent chains ship a genuine signed program " +
                    "(Windows, Mozilla, OpenAI, Anthropic, Embarcadero) next to an unsigned DLL with the name it loads, so their code runs " +
                    "under a trusted signature. Legitimate copies of these DLLs are signed or live in System32.",
                    extra: new Dictionary<string, string> { ["SideloadDlls"] = string.Join(";", unsigned), ["HostDirectory"] = dir!, ["HostImage"] = path });
            if (windowsName && _probe.IsMicrosoftSigned(path))
                return Build(p, RelocatedWindowsBinaryTitle, null, 0.60, "T1036.005",
                    $"Microsoft-signed Windows binary '{file}' runs from '{dir}'",
                    "Windows binaries run from the Windows folder. A copy in a user folder is usually a sideloading host waiting for a DLL " +
                    "(TerminalFix used LockScreenContentServer.exe, Yoba used WMPDMC.exe). No unsigned DLL was found beside it, so this is reported for review.");
            return null;
        }
        internal static bool IsRemoteMshta(string cmd) =>
            cmd.Contains("http://") || cmd.Contains("https://") || cmd.Contains("javascript:") || cmd.Contains("vbscript:") ||
            cmd.Contains("ftp://") || System.Text.RegularExpressions.Regex.IsMatch(cmd, @"(^|[\s""])\\\\[^\\\s]+\\");
        internal static bool AddsDefenderExclusion(string cmd)
        {
            foreach (var m in ExclusionMarkers)
            {
                if (!cmd.Contains(m)) continue;
                if (m.EndsWith("\\exclusions", StringComparison.Ordinal)) return cmd.Contains("reg") && (cmd.Contains(" add") || cmd.Contains("new-itemproperty") || cmd.Contains("set-itemproperty"));
                if (cmd.Contains("-exclusion")) return true;
            }
            return false;
        }
        internal static bool ExclusionCoversUserWritable(string cmd)
        {
            if (UserWritableFragments.Any(cmd.Contains)) return true;
            // A whole-drive exclusion ("C:\" or "C:") hides everything.
            return System.Text.RegularExpressions.Regex.IsMatch(cmd, @"-exclusionpath\s+['""]?[a-z]:\\?['""]?(\s|$|,)");
        }
        private bool IsEmbeddedPython(string? imagePath)
        {
            if (string.IsNullOrWhiteSpace(imagePath) || !RegistryRemovalPolicy.IsUserWritableLocation(imagePath!)) return false;
            string? dir;
            try { dir = Path.GetDirectoryName(imagePath); } catch (ArgumentException) { return false; }
            return !string.IsNullOrEmpty(dir) && _probe.ListFiles(dir!, "python3*._pth").Length > 0;
        }
        private static bool HasHiddenWindow(string cmd) =>
            System.Text.RegularExpressions.Regex.IsMatch(cmd, @"\s[-/]w(i(n(d(o(w(s(t(y(l(e)?)?)?)?)?)?)?)?)?)?\s+(h(i(d(d(e(n)?)?)?)?)?|1)\b");
        private static bool HasPolicyBypass(string cmd) =>
            System.Text.RegularExpressions.Regex.IsMatch(cmd, @"\s[-/](ep|ex|exe|exec|execution|executionpolicy)\s+(bypass|unrestricted)\b");
        private static bool HasEncodedCommand(string cmd) =>
            System.Text.RegularExpressions.Regex.IsMatch(cmd, @"\s[-/]e(n(c(o(d(e(d(c(o(m(m(a(n(d)?)?)?)?)?)?)?)?)?)?)?)?)?\s+[a-z0-9+/=]{16,}");
        private static bool IsWow64PowerShell(string? imagePath) =>
            (imagePath ?? "").IndexOf(@"\syswow64\windowspowershell\", StringComparison.OrdinalIgnoreCase) >= 0;
        private static string[] SafeList(string dir, string pattern)
        {
            try { return Directory.GetFiles(dir, pattern, SearchOption.TopDirectoryOnly); }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is ArgumentException)
            {
                BestEffort.Debug(ex, "LoaderTradecraftRule.ListFiles");
                return Array.Empty<string>();
            }
        }
        private static DetectionEvent Build(ProcessTelemetry p, string title, TerminalFamily? family, double confidence,
            string technique, string evidence, string reasoning, Dictionary<string, string>? extra = null)
        {
            bool tier1 = family.HasValue;
            var cmd = p.CommandLine ?? "";
            var metadata = new Dictionary<string, string>
            {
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
                Evidence = $"{evidence}. Image: '{p.ImagePath}'. Command: '{cmd.Substring(0, Math.Min(400, cmd.Length))}'",
                Reasoning = reasoning,
                Metadata = metadata,
            };
        }
    }
}
