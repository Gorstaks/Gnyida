using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
namespace Gnyida.Core
{
    /// <summary>
    /// Finds the per-user registry persistence of recent infection chains (Amatera/ClearFake, AmcaStealer,
    /// TerminalFix, Lunex, Needle kit) in every loaded interactive user hive (HKEY_USERS\S-1-5-21-*). The
    /// service runs as SYSTEM, so its own HKCU is not the signed-in user's hive; this monitor reads the user
    /// hives directly.
    /// <list type="bullet">
    /// <item><c>Environment\UserInitMprLogonScript</c>: pointing at a user-writable file or a script host,
    /// Tier1 <see cref="ResponseAction.RemoveRegistryEntry"/>; otherwise Tier2.</item>
    /// <item>Run / RunOnce values with a name these chains use (<c>chainPersistence.runValuePrefixes</c>),
    /// or that start a Windows binary name (present in System32) from a user-writable folder, the
    /// sideload-host autorun. Tier1 RemoveRegistryEntry when the target is user-writable; otherwise Tier2.</item>
    /// <item>Edge <c>ExtensionDeveloperModeSettings</c> policy and native messaging hosts that are named by
    /// these chains or that run a script from a user-writable folder. Tier2 reports; Gnyida does not delete
    /// browser policies or host registrations.</item>
    /// </list>
    /// The monitor never edits the registry itself. Removal goes through the response engine, which
    /// requires Tier1, ActiveResponse, <see cref="RegistryRemovalPolicy.ValueRemovalAllowed"/> and an
    /// unchanged live value. Existing entries are reported on the first sweep, so an infection that
    /// predates the service is cleaned too.
    /// </summary>
    public sealed class LoaderChainPersistenceMonitor : BackgroundService
    {
        internal const string LogonScriptTitle = "Loader Persistence: Logon Script";
        internal const string RunValueTitle = "Loader Persistence: Campaign Autorun Value";
        internal const string RelocatedHostRunTitle = "Loader Persistence: Autorun Starts Relocated Windows Binary";
        internal const string BrowserKitTitle = "Loader Persistence: Browser Extension Kit Registration";
        internal const string TaskTitle = "Loader Persistence: Scheduled Task Runs From User Folder";
        internal const string DefenderExclusionTitle = "Loader Persistence: Defender Exclusion Covers User Folder";
        private const int SlowSweepEvery = 5;           // tasks and exclusions: every 5th sweep (5 min)
        private const int MaxTaskFiles = 4000;
        private const long MaxTaskBytes = 256 * 1024;
        private static readonly (string Key, string Kind)[] DefenderExclusionKeys =
            IndicatorCatalog.Pairs("chainPersistence.defenderExclusionKeys");
        private static readonly string[] RiskyExtensions = { "exe", "dll", "ps1", "js", "jse", "vbs", "vbe", "bat", "cmd", "scr", "hta", "msi", "lnk", "wsf" };
        private static readonly string[] UserPathTokens =
        {
            "%appdata%", "%localappdata%", "%temp%", "%tmp%", "%userprofile%", "%public%", "%programdata%",
        };
        private static readonly HashSet<string> TaskScriptHosts = new(StringComparer.OrdinalIgnoreCase)
        {
            "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe", "python.exe", "pythonw.exe",
        };
        private int _sweepCount;
        private static readonly TimeSpan ScanInterval = TimeSpan.FromSeconds(60);
        private static readonly TimeSpan ReAlertWindow = TimeSpan.FromHours(6);
        private const long MaxManifestBytes = 64 * 1024;
        private static readonly (string Prefix, string Campaign)[] RunValuePrefixes =
            IndicatorCatalog.Pairs("chainPersistence.runValuePrefixes");
        private static readonly Dictionary<string, string> NativeHostNames =
            IndicatorCatalog.Pairs("chainPersistence.nativeHostNames").ToDictionary(p => p.Key, p => p.Value, StringComparer.OrdinalIgnoreCase);
        private static readonly string[] RunKeys =
        {
            @"Software\Microsoft\Windows\CurrentVersion\Run",
            @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        };
        private static readonly string[] NativeHostRoots =
        {
            @"Software\Google\Chrome\NativeMessagingHosts",
            @"Software\Microsoft\Edge\NativeMessagingHosts",
            @"Software\Chromium\NativeMessagingHosts",
            @"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts",
        };
        private const string EdgePolicyKey = @"Software\Policies\Microsoft\Edge";
        private const string EdgeDevModeValue = "ExtensionDeveloperModeSettings";
        private static readonly string[] ScriptHosts =
        {
            "powershell", "pwsh", "wscript", "cscript", "mshta", "cmd.exe", "rundll32", "regsvr32", "autoit3", "msbuild",
        };
        private static readonly string[] ScriptExtensions = { ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".cjs", ".mjs", ".py", ".hta" };
        private readonly MonitorRegistry? _registry;
        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<LoaderChainPersistenceMonitor> _logger;
        private readonly ConcurrentDictionary<string, DateTime> _alerted = new(StringComparer.OrdinalIgnoreCase);
        public LoaderChainPersistenceMonitor(DetectionEngine detectionEngine, ILogger<LoaderChainPersistenceMonitor> logger, MonitorRegistry? registry = null)
        {
            _registry = registry;
            _detectionEngine = detectionEngine;
            _logger = logger;
        }
        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            _logger.LogInformation("[LoaderChainPersistenceMonitor] Started - user-hive logon scripts, campaign autoruns and extension-kit registrations");
            try { await Task.Delay(TimeSpan.FromSeconds(45), stoppingToken).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    var cutoff = DateTime.UtcNow - ReAlertWindow;
                    foreach (var kv in _alerted)
                        if (kv.Value < cutoff) _alerted.TryRemove(kv.Key, out _);
                    var elapsed = System.Diagnostics.Stopwatch.StartNew();
                    var detections = Sweep(stoppingToken);
                    _registry?.RecordTelemetry(nameof(LoaderChainPersistenceMonitor), detections.Count, elapsed.Elapsed.TotalMilliseconds);
                    foreach (var detection in detections)
                        await _detectionEngine.EmitAsync(detection).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogWarning(ex, "[LoaderChainPersistenceMonitor] Sweep failed"); }
                try { await Task.Delay(ScanInterval, stoppingToken).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
        }
        private List<DetectionEvent> Sweep(CancellationToken ct)
        {
            var found = new List<DetectionEvent>();
            string[] sids;
            try { sids = Registry.Users.GetSubKeyNames(); }
            catch (Exception ex) when (IsRegistryReadFailure(ex)) { _logger.LogDebug(ex, "[LoaderChainPersistenceMonitor] HKEY_USERS enumeration failed"); return found; }
            foreach (var sid in sids)
            {
                ct.ThrowIfCancellationRequested();
                if (!RegistryRemovalPolicy.IsUserHiveSid(sid)) continue;
                var script = ReadString(sid + "\\" + RegistryRemovalPolicy.EnvironmentKey, RegistryRemovalPolicy.LogonScriptValue);
                if (script != null) Add(found, BuildLogonScriptDetection(sid, script));
                foreach (var run in RunKeys)
                    foreach (var (name, data) in ReadValues(sid + "\\" + run))
                    {
                        var d = BuildRunValueDetection(sid, run, name, data, File.Exists);
                        if (d != null) Add(found, d);
                    }
                var devMode = ReadString(sid + "\\" + EdgePolicyKey, EdgeDevModeValue);
                if (devMode != null)
                    Add(found, BuildBrowserKitDetection(sid, $"{EdgePolicyKey}\\{EdgeDevModeValue} = {devMode}", null));
                foreach (var root in NativeHostRoots)
                    foreach (var host in ReadSubKeys(sid + "\\" + root))
                    {
                        var manifest = ReadString(sid + "\\" + root + "\\" + host, null);
                        var target = ReadManifestTarget(manifest);
                        var d = BuildNativeHostDetection(sid, root, host, manifest ?? "", target);
                        if (d != null) Add(found, d);
                    }
            }
            if (_sweepCount++ % SlowSweepEvery == 0)
            {
                ScanScheduledTasks(found, ct);
                ScanDefenderExclusions(found);
            }
            return found;
        }
        private void ScanScheduledTasks(List<DetectionEvent> found, CancellationToken ct)
        {
            var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "Tasks");
            IEnumerable<string> files;
            try { files = Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories).Take(MaxTaskFiles).ToList(); }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is System.Security.SecurityException)
            {
                _logger.LogDebug(ex, "[LoaderChainPersistenceMonitor] Task folder enumeration failed");
                return;
            }
            foreach (var file in files)
            {
                ct.ThrowIfCancellationRequested();
                string? xml = null;
                try
                {
                    var info = new FileInfo(file);
                    if (info.Length > MaxTaskBytes || (info.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    xml = File.ReadAllText(file);
                }
                catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
                {
                    _logger.LogDebug(ex, "[LoaderChainPersistenceMonitor] Task unreadable: {File}", file);
                    continue;
                }
                var taskName = file.Length > root.Length ? file.Substring(root.Length) : file;
                foreach (var (command, arguments) in ParseTaskActions(xml))
                {
                    var d = BuildTaskDetection(taskName, command, arguments, File.Exists);
                    if (d != null) Add(found, d);
                }
            }
        }
        private void ScanDefenderExclusions(List<DetectionEvent> found)
        {
            foreach (var (key, kind) in DefenderExclusionKeys)
            {
                try
                {
                    using var k = Registry.LocalMachine.OpenSubKey(key);
                    if (k == null) continue;
                    foreach (var value in k.GetValueNames())
                    {
                        var d = BuildDefenderExclusionDetection(key, kind, value);
                        if (d != null) Add(found, d);
                    }
                }
                catch (Exception ex) when (IsRegistryReadFailure(ex))
                {
                    _logger.LogDebug(ex, "[LoaderChainPersistenceMonitor] Defender exclusions unreadable: HKLM\\{Key}", key);
                }
            }
        }
        /// <summary>Exec actions (command, arguments) of a Task Scheduler XML definition. DTDs are refused. Pure (tests).</summary>
        internal static List<(string Command, string Arguments)> ParseTaskActions(string? xml)
        {
            var actions = new List<(string, string)>();
            if (string.IsNullOrWhiteSpace(xml)) return actions;
            var settings = new System.Xml.XmlReaderSettings { DtdProcessing = System.Xml.DtdProcessing.Prohibit, XmlResolver = null, IgnoreComments = true };
            try
            {
                using var reader = System.Xml.XmlReader.Create(new StringReader(xml!), settings);
                var doc = System.Xml.Linq.XDocument.Load(reader);
                foreach (var exec in doc.Descendants().Where(e => e.Name.LocalName == "Exec"))
                {
                    var command = exec.Elements().FirstOrDefault(e => e.Name.LocalName == "Command")?.Value;
                    var arguments = exec.Elements().FirstOrDefault(e => e.Name.LocalName == "Arguments")?.Value;
                    if (!string.IsNullOrWhiteSpace(command)) actions.Add((command!.Trim(), (arguments ?? "").Trim()));
                }
            }
            catch (System.Xml.XmlException ex)
            {
                BestEffort.Debug(ex, "LoaderChainPersistenceMonitor.ParseTaskActions");
            }
            return actions;
        }
        /// <summary>True for a path in a user-writable location, including unexpanded per-user variables.</summary>
        internal static bool IsUserPathText(string? text)
        {
            if (string.IsNullOrWhiteSpace(text)) return false;
            var lower = text!.ToLowerInvariant();
            // The service expands %LOCALAPPDATA% to its own profile under Windows, so match the tokens as written.
            foreach (var token in UserPathTokens)
                if (lower.Contains(token)) return true;
            return lower.Contains(@"\users\") || lower.Contains(@"\programdata\") || lower.Contains(@"\temp\") ||
                   lower.Contains(@"\downloads\") || lower.Contains(@"\appdata\");
        }
        /// <param name="fileExists">File.Exists seam, used to test whether the command's file name is a System32 binary.</param>
        internal static DetectionEvent? BuildTaskDetection(string taskName, string command, string arguments, Func<string, bool> fileExists)
        {
            var exe = command.Trim().Trim('"');
            string file;
            try { file = Path.GetFileName(exe); } catch (ArgumentException) { return null; }
            if (string.IsNullOrEmpty(file)) return null;
            string? why = null;
            bool exeInUserFolder = IsUserPathText(exe);
            if (exeInUserFolder && !TaskScriptHosts.Contains(file) && fileExists(Path.Combine(Environment.SystemDirectory, file)))
                why = $"it starts '{file}', a Windows binary name, from a user folder (DLL-sideloading host: TerminalFix, Yoba)";
            else if (TaskScriptHosts.Contains(file))
            {
                var args = arguments.ToLowerInvariant();
                bool web = args.Contains("http://") || args.Contains("https://");
                bool userScript = IsUserPathText(args) && ScriptExtensions.Any(args.Contains);
                if (web || userScript)
                    why = $"it runs '{file}' on {(web ? "a web address" : "a script in a user folder")}";
            }
            if (why == null) return null;
            return Registration(TaskTitle, false, 0.70, "T1053.005", "", $"Task '{taskName}': {command} {arguments}".TrimEnd(),
                $"A scheduled task restarts code outside the protected program folders: {why}. Loader chains use tasks to survive " +
                "reboots. Reported for review; Gnyida does not delete tasks. A sideloaded DLL behind such a task is quarantined " +
                "when its host is caught running.", null, null, null);
        }
        internal static DetectionEvent? BuildDefenderExclusionDetection(string key, string kind, string value)
        {
            if (string.IsNullOrWhiteSpace(value)) return null;
            var v = value.Trim().TrimStart('.').ToLowerInvariant();
            bool risky = kind switch
            {
                "extension" => RiskyExtensions.Contains(v),
                "path" => IsUserPathText(value) || System.Text.RegularExpressions.Regex.IsMatch(v, @"^[a-z]:\\?$"),
                "process" => IsUserPathText(value) || value.IndexOf('\\') < 0,   // a bare name matches that name anywhere
                _ => false,
            };
            if (!risky) return null;
            return Registration(DefenderExclusionTitle, false, 0.70, "T1562.001", "", $"HKLM\\{key}: '{value}'",
                "Microsoft Defender skips files covered by this exclusion. Loaders add exclusions for their own folder, a script " +
                "type or a bare process name before unpacking. Reported for review; Gnyida does not change Defender settings. " +
                "Remove it in Windows Security if you did not add it.", null, null, null);
        }
        private void Add(List<DetectionEvent> into, DetectionEvent detection)
        {
            var key = detection.RuleName + "|" + detection.Evidence;
            if (_alerted.Count >= 4096) _alerted.Clear();
            if (_alerted.TryAdd(key, DateTime.UtcNow)) into.Add(detection);
        }
        private string? ReadString(string keyPath, string? valueName)
        {
            try
            {
                using var key = Registry.Users.OpenSubKey(keyPath);
                return key?.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames)?.ToString();
            }
            catch (Exception ex) when (IsRegistryReadFailure(ex)) { _logger.LogDebug(ex, "[LoaderChainPersistenceMonitor] Read failed for HKU\\{Key}", keyPath); return null; }
        }
        private List<(string Name, string Data)> ReadValues(string keyPath)
        {
            var values = new List<(string, string)>();
            try
            {
                using var key = Registry.Users.OpenSubKey(keyPath);
                if (key == null) return values;
                foreach (var name in key.GetValueNames())
                    values.Add((name, key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames)?.ToString() ?? ""));
            }
            catch (Exception ex) when (IsRegistryReadFailure(ex)) { _logger.LogDebug(ex, "[LoaderChainPersistenceMonitor] Enumeration failed for HKU\\{Key}", keyPath); }
            return values;
        }
        private string[] ReadSubKeys(string keyPath)
        {
            try
            {
                using var key = Registry.Users.OpenSubKey(keyPath);
                return key?.GetSubKeyNames() ?? Array.Empty<string>();
            }
            catch (Exception ex) when (IsRegistryReadFailure(ex)) { _logger.LogDebug(ex, "[LoaderChainPersistenceMonitor] Subkey enumeration failed for HKU\\{Key}", keyPath); return Array.Empty<string>(); }
        }
        private string? ReadManifestTarget(string? manifestPath)
        {
            if (string.IsNullOrWhiteSpace(manifestPath)) return null;
            try
            {
                var info = new FileInfo(manifestPath);
                if (!info.Exists || info.Length > MaxManifestBytes) return null;
                using var doc = JsonDocument.Parse(File.ReadAllText(info.FullName));
                if (!doc.RootElement.TryGetProperty("path", out var p) || p.ValueKind != JsonValueKind.String) return null;
                var target = p.GetString();
                if (string.IsNullOrEmpty(target)) return null;
                return Path.IsPathRooted(target) ? target : Path.GetFullPath(Path.Combine(info.DirectoryName ?? "", target));
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is JsonException ||
                                       ex is ArgumentException || ex is NotSupportedException)
            {
                _logger.LogDebug(ex, "[LoaderChainPersistenceMonitor] Manifest unreadable: {Path}", manifestPath);
                return null;
            }
        }
        // Registry reads of another user's hive fail with these when the hive unloads or denies access.
        private static bool IsRegistryReadFailure(Exception ex) =>
            ex is System.Security.SecurityException || ex is UnauthorizedAccessException || ex is IOException || ex is ObjectDisposedException;
        /// <summary>True when the command launches from a user-writable file or through a script host.</summary>
        internal static bool IsHostileTarget(string? data, bool allowScriptHost)
        {
            if (string.IsNullOrWhiteSpace(data)) return false;
            if (RegistryRemovalPolicy.IsUserWritableLocation(data!)) return true;
            if (!allowScriptHost) return false;
            var lower = data!.ToLowerInvariant();
            foreach (var host in ScriptHosts)
                if (lower.Contains(host)) return true;
            return false;
        }
        /// <summary>Executable path at the start of an autorun command line, or null.</summary>
        internal static string? LeadingExecutable(string? data)
        {
            if (string.IsNullOrWhiteSpace(data)) return null;
            var s = data!.Trim();
            if (s.StartsWith("\"", StringComparison.Ordinal))
            {
                int close = s.IndexOf('"', 1);
                return close > 1 ? s.Substring(1, close - 1) : null;
            }
            int exe = s.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            return exe > 0 ? s.Substring(0, exe + 4) : null;
        }
        internal static DetectionEvent BuildLogonScriptDetection(string sid, string data)
        {
            bool hostile = IsHostileTarget(data, allowScriptHost: true);
            var keyPath = sid + "\\" + RegistryRemovalPolicy.EnvironmentKey;
            return Registration(LogonScriptTitle, hostile, hostile ? 0.90 : 0.60, "T1037.001", ChainIntel.Label("amatera"),
                $"HKU\\{keyPath}\\{RegistryRemovalPolicy.LogonScriptValue} = '{data}'",
                "UserInitMprLogonScript runs a command at every logon of this user. Current Windows does not set it; the " +
                "Amatera chain uses it to restart its AutoIt loader. " +
                (hostile ? "It points at a user-writable file or a script host, so it is removed." : "The target is not user-writable, so it is reported for review."),
                keyPath, RegistryRemovalPolicy.LogonScriptValue, data);
        }
        /// <param name="fileExists">File.Exists seam, used to test whether the target's file name is a System32 binary.</param>
        internal static DetectionEvent? BuildRunValueDetection(string sid, string runKey, string valueName, string data, Func<string, bool> fileExists)
        {
            var keyPath = sid + "\\" + runKey;
            var evidence = $"HKU\\{keyPath}\\{valueName} = '{data}'";
            foreach (var (prefix, campaign) in RunValuePrefixes)
            {
                if (!valueName.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) continue;
                bool hostile = IsHostileTarget(data, allowScriptHost: false);
                return Registration(RunValueTitle, hostile, hostile ? 0.90 : 0.60, "T1547.001", ChainIntel.Label(campaign), evidence,
                    "This autorun name is one a published infection chain uses to restart its implant. " +
                    (hostile ? "It starts a file in a user-writable folder, so it is removed." : "The target is not user-writable, so it is reported for review."),
                    keyPath, valueName, data);
            }
            var exe = LeadingExecutable(data);
            if (exe == null || !RegistryRemovalPolicy.IsUserWritableLocation(exe)) return null;
            string file;
            try { file = Path.GetFileName(exe); } catch (ArgumentException) { return null; }
            if (string.IsNullOrEmpty(file) || !fileExists(Path.Combine(Environment.SystemDirectory, file))) return null;
            return Registration(RelocatedHostRunTitle, true, 0.90, "T1574.002", ChainIntel.Label("terminalfix"), evidence,
                $"The autorun starts '{file}', a Windows binary name, from a user-writable folder. Windows binaries run from the Windows " +
                "folder; a copy elsewhere is a DLL-sideloading host (TerminalFix, Yoba). The autorun is removed.",
                keyPath, valueName, data);
        }
        internal static DetectionEvent BuildBrowserKitDetection(string sid, string what, string? campaign) =>
            Registration(BrowserKitTitle, false, 0.65, "T1176", campaign == null ? "" : ChainIntel.Label(campaign), $"HKU\\{sid}\\{what}",
                "Browser-extension kits (Needle, Lunex) allow developer-mode extensions and register a native messaging host so an " +
                "extension can run programs and read files. Reported for review; Gnyida does not delete browser policies or host " +
                "registrations. Check the browser's extension list and remove anything you did not install.", null, null, null);
        internal static DetectionEvent? BuildNativeHostDetection(string sid, string root, string host, string manifest, string? target)
        {
            NativeHostNames.TryGetValue(host, out var campaign);
            bool scriptTarget = target != null && RegistryRemovalPolicy.IsUserWritableLocation(target) &&
                                ScriptExtensions.Any(e => target.EndsWith(e, StringComparison.OrdinalIgnoreCase));
            if (campaign == null && !scriptTarget) return null;
            return BuildBrowserKitDetection(sid, $"{root}\\{host} -> {manifest} (runs '{target ?? "unresolved"}')", campaign);
        }
        private static DetectionEvent Registration(string title, bool remove, double confidence, string technique, string campaign,
            string evidence, string reasoning, string? keyPath, string? valueName, string? data)
        {
            var metadata = new Dictionary<string, string>
            {
                ["Technique"] = technique,
                ["WeakObserveSeed"] = remove ? "false" : "true",
            };
            if (campaign.Length > 0) metadata["Campaign"] = campaign;
            if (keyPath != null && valueName != null)
            {
                metadata["Hive"] = "HKU";
                metadata["KeyPath"] = keyPath;
                metadata["ValueName"] = valueName;
                metadata["ValueData"] = data ?? "";
            }
            return new DetectionEvent
            {
                RuleName = title,
                ProcessId = 0,
                ProcessName = "registry",
                SignalType = SignalType.SuspiciousProcess,
                Confidence = confidence,
                Tier = remove ? DetectionTier.Tier1Behavioral : DetectionTier.Tier2Indicator,
                AuthorizedResponse = remove ? ResponseAction.RemoveRegistryEntry : ResponseAction.LogOnly,
                Evidence = evidence,
                Reasoning = reasoning,
                Metadata = metadata,
            };
        }
    }
}
