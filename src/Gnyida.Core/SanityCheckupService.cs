using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace Gnyida.Core
{
    /// <summary>
    /// Sanity checkup: a periodic sweep with Windows' own tools (tasklist, schtasks) and the registry, as a second
    /// opinion next to Gnyida's live monitors. It is meant to flush out an intruder that slipped past them. Nothing is
    /// shown to the user; findings go to the correlation engines as process-scoped signals, and a composite (another
    /// monitor's independent leg on the same process within the correlation window) decides any containment.
    /// <para>
    /// Findings, one per process per sweep (so two sweep findings can never combine into a composite on their own):
    /// <list type="bullet">
    /// <item>A Windows system binary name (svchost, lsass, csrss, ...) running from outside the Windows directory.
    /// SecurityEvasion: completes the fileless, evasion and local-payload chains with another monitor's leg.</item>
    /// <item>An unsigned process from a user-writable folder that is registered to auto-start (scheduled task, Run
    /// key, service, Startup folder). A staged local payload seed: completes the local-payload chains (encryption,
    /// credential access, defense tampering, injection) and the unsigned-binary C2 chains.</item>
    /// <item>A browser or WebView2 process with an unsigned module loaded from a user-writable folder (DLL
    /// side-loading or injection into the browser, T1574.002 / T1055.001). ProcessInjection: completes the
    /// injection chains when another monitor sees this process call out or reach for credentials.</item>
    /// <item>An unsigned program in a user-writable folder holding an established connection to a public address.
    /// NetworkC2: completes the C2 chains when another monitor sees this process inject, read credentials or
    /// tamper with defenses.</item>
    /// </list>
    /// Every finding is Tier2 / LogOnly. Paths stay in metadata, never in the evidence text, so they cannot satisfy
    /// a path-substring leg of a composite by themselves. A process only ever gets one kind of sweep finding for its
    /// lifetime, so findings from different sweeps cannot combine into a composite either. The sweep reads only; it
    /// changes nothing.
    /// </para>
    /// <para>
    /// Machine-wide cross-checks (WebView2 browser-argument overrides, a stored plaintext auto-logon password) have no
    /// process to attribute, so they never feed correlation. They are written to the service log when they change,
    /// as a sign that a live monitor may have missed the change.
    /// </para>
    /// </summary>
    public sealed class SanityCheckupService : BackgroundService
    {
        internal const string PersistedUserPathProvenance = "persisted-user-path";
        internal const string MasqueradeRuleName = "Sanity Checkup: Windows Binary Name Outside Windows Directory";
        internal const string PersistedPayloadRuleName = "Sanity Checkup: Unsigned Autostart From User Folder";
        internal const string BrowserModuleRuleName = "Sanity Checkup: Unsigned User-Folder Module In Browser";
        internal const string UserFolderCalloutRuleName = "Sanity Checkup: Unsigned User-Folder Program With Public Connection";
        internal const string WebView2ArgumentsVariable = "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS";
        internal static readonly TimeSpan Period = TimeSpan.FromMinutes(15);
        private static readonly TimeSpan StartupGrace = TimeSpan.FromMinutes(5);
        private const int ToolTimeoutMs = 60_000;

        // Names that only Windows ships, with the directories it ships them in.
        private static readonly HashSet<string> SystemDirectoryBinaries = new(StringComparer.OrdinalIgnoreCase)
        {
            "svchost.exe", "lsass.exe", "lsaiso.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe",
            "wininit.exe", "spoolsv.exe", "taskhostw.exe", "sihost.exe", "fontdrvhost.exe", "dwm.exe", "ctfmon.exe",
            "conhost.exe", "dllhost.exe", "runtimebroker.exe",
        };
        private static readonly HashSet<string> WindowsDirectoryBinaries = new(StringComparer.OrdinalIgnoreCase)
        {
            "explorer.exe",
        };

        // Browsers and browser hosts whose loaded modules are checked.
        private static readonly HashSet<string> BrowserImages = new(StringComparer.OrdinalIgnoreCase)
        {
            "chrome.exe", "msedge.exe", "msedgewebview2.exe", "brave.exe", "firefox.exe", "opera.exe", "vivaldi.exe",
            "ceprkac.exe",
        };

        private static readonly Regex TaskComment = new(@"<!--\s*(?<name>\\[^\r\n]*?)\s*-->", RegexOptions.CultureInvariant);
        private static readonly Regex TaskCommand = new(@"<Command>(?<cmd>[^<]*)</Command>", RegexOptions.CultureInvariant);

        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<SanityCheckupService> _logger;
        private readonly Random _random = new();
        // (PID, creation time) -> the one kind of finding that process may get. Touched only by the sweep loop.
        private readonly Dictionary<(int Pid, long Created), string> _findingKind = new();
        private HashSet<string> _lastMachineNotes = new(StringComparer.Ordinal);

        public SanityCheckupService(DetectionEngine detectionEngine, ILogger<SanityCheckupService> logger)
        {
            _detectionEngine = detectionEngine;
            _logger = logger;
        }

        // ---- Data shapes ----

        internal readonly struct RunningProcess
        {
            public RunningProcess(int pid, string name, string? imagePath) { Pid = pid; Name = name; ImagePath = imagePath; }
            public int Pid { get; }
            public string Name { get; }
            public string? ImagePath { get; }
        }

        internal readonly struct AutostartEntry
        {
            public AutostartEntry(string source, string name, string imagePath) { Source = source; Name = name; ImagePath = imagePath; }
            /// <summary>ScheduledTask, RunKey, ServiceImage or StartupFolder.</summary>
            public string Source { get; }
            public string Name { get; }
            public string ImagePath { get; }
        }

        internal sealed class SweepContext
        {
            public SweepContext(string windowsDir, string[] userWritableRoots, string? selfDir)
            {
                WindowsDir = windowsDir; UserWritableRoots = userWritableRoots; SelfDir = selfDir;
            }
            public string WindowsDir { get; }
            public string[] UserWritableRoots { get; }
            public string? SelfDir { get; }

            internal static SweepContext ForThisMachine()
            {
                var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                var users = Path.Combine(Path.GetPathRoot(windows) ?? @"C:\", "Users");
                return new SweepContext(windows, new[]
                {
                    users,
                    Path.Combine(windows, "Temp"),
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                }.Where(r => !string.IsNullOrWhiteSpace(r)).ToArray(), AppContext.BaseDirectory);
            }
        }

        // ---- Service loop ----

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[SanityCheckup] Started (built-in tool sweep about every {Minutes} min, feeds correlation only)",
                Period.TotalMinutes);
            try { await Task.Delay(StartupGrace, ct).ConfigureAwait(false); } catch (OperationCanceledException) { return; }
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await RunOnceAsync(ct).ConfigureAwait(false);
                    // +/-20% jitter so the sweep time is not a fixed, predictable fingerprint.
                    var wait = TimeSpan.FromMinutes(Period.TotalMinutes * (0.8 + _random.NextDouble() * 0.4));
                    await Task.Delay(wait, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "[SanityCheckup] Sweep failed");
                    try { await Task.Delay(Period, ct).ConfigureAwait(false); } catch (OperationCanceledException) { break; }
                }
            }
        }

        private async Task RunOnceAsync(CancellationToken ct)
        {
            var context = SweepContext.ForThisMachine();
            var processes = ParseTasklistCsv(await RunToolAsync("tasklist.exe", "/fo csv /nh", ct).ConfigureAwait(false))
                .Select(p => new RunningProcess(p.Pid, p.Name, ImagePathOf(p.Pid)))
                .ToList();
            if (processes.Count == 0)
            {
                _logger.LogDebug("[SanityCheckup] tasklist returned no processes; sweep skipped");
                return;
            }

            var autostarts = new List<AutostartEntry>();
            foreach (var (task, command) in ParseScheduledTaskCommands(
                         await RunToolAsync("schtasks.exe", "/query /xml", ct).ConfigureAwait(false)))
                AddAutostart(autostarts, "ScheduledTask", task, command, null, context.WindowsDir);
            ct.ThrowIfCancellationRequested();
            CollectRegistryAutostarts(autostarts, context.WindowsDir);
            CollectStartupFolders(autostarts);

            var signatures = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            bool IsSigned(string path)
            {
                if (!signatures.TryGetValue(path, out var signed))
                {
                    try { signed = SecurityValidation.VerifyAuthenticodeSignature(path); }
                    catch (Exception ex) { BestEffort.Debug(ex, "SanityCheckupService.IsSigned"); signed = true; } // unknown: never a finding
                    signatures[path] = signed;
                }
                return signed;
            }

            var browserModules = CollectBrowserModules(processes, ct);
            var publicCallers = CollectPublicCallers();

            var findings = Evaluate(processes, autostarts, context, IsSigned, browserModules, publicCallers);
            var created = new Dictionary<int, long>();
            foreach (var finding in findings)
            {
                long time = 0;
                try { time = WindowsProcessTreeOperations.GetCreationTime(finding.ProcessId); }
                catch (Exception ex) { BestEffort.Debug(ex, "SanityCheckupService.CreationTime"); }
                if (time > 0) finding.Metadata["ProcessCreationTime"] = time.ToString(CultureInfo.InvariantCulture);
                created[finding.ProcessId] = time;
            }
            findings = KeepOneKindPerProcess(findings, created, _findingKind, processes.Select(p => p.Pid));

            foreach (var finding in findings)
            {
                ct.ThrowIfCancellationRequested();
                await _detectionEngine.EmitAsync(finding).ConfigureAwait(false);
            }
            _logger.LogDebug("[SanityCheckup] Swept {Processes} process(es), {Autostarts} autostart entr(ies); {Findings} fed to correlation",
                processes.Count, autostarts.Count, findings.Count);

            RunMachineCrossChecks();
        }

        /// <summary>Loaded module paths of each browser / WebView2 process, by PID. Unreadable processes are left out.</summary>
        private static Dictionary<int, IReadOnlyList<string>> CollectBrowserModules(IReadOnlyList<RunningProcess> processes,
            CancellationToken ct)
        {
            var map = new Dictionary<int, IReadOnlyList<string>>();
            foreach (var process in processes)
            {
                ct.ThrowIfCancellationRequested();
                var image = process.ImagePath;
                if (process.Pid <= 4 || string.IsNullOrEmpty(image) || !BrowserImages.Contains(Path.GetFileName(image))) continue;
                try
                {
                    map[process.Pid] = NativeProcessMemory.EnumModules(process.Pid)
                        .Select(m => m.Path)
                        .Where(p => !string.IsNullOrWhiteSpace(p))
                        .ToList();
                }
                catch (Exception ex) { BestEffort.Debug(ex, "SanityCheckupService.BrowserModules"); }
            }
            return map;
        }

        /// <summary>PIDs holding an established TCP connection to a public address.</summary>
        private static HashSet<int> CollectPublicCallers()
        {
            var pids = new HashSet<int>();
            try
            {
                NativeConnectionTable.Enumerate(includeUdp: false, row =>
                {
                    if (row.Pid > 4 && row.IsEstablished && IsPublicAddress(row.RemoteAddress)) pids.Add(row.Pid);
                    return true;
                });
            }
            catch (Exception ex) { BestEffort.Debug(ex, "SanityCheckupService.Connections"); }
            return pids;
        }

        private void RunMachineCrossChecks()
        {
            var notes = new List<string>();
            try { notes.AddRange(DescribeBrowserArgumentOverrides(ReadBrowserArgumentOverrides())); }
            catch (Exception ex) { BestEffort.Debug(ex, "SanityCheckupService.BrowserArguments"); }
            try
            {
                using var winlogon = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon");
                var note = DescribeAutoLogon(winlogon?.GetValue("AutoAdminLogon") as string,
                    !string.IsNullOrEmpty(winlogon?.GetValue("DefaultPassword") as string));
                if (note != null) notes.Add(note);
            }
            catch (Exception ex) { BestEffort.Debug(ex, "SanityCheckupService.AutoLogon"); }

            // Logged once when a note appears, not every sweep.
            var current = new HashSet<string>(notes, StringComparer.Ordinal);
            foreach (var note in current)
                if (!_lastMachineNotes.Contains(note))
                    _logger.LogWarning("[SanityCheckup] Machine cross-check (no process to attribute, not fed to correlation): {Note}", note);
            _lastMachineNotes = current;
        }

        /// <summary>WebView2 browser-argument overrides: the machine and per-user environment variable, and the policy key.</summary>
        private static List<(string Source, string Value)> ReadBrowserArgumentOverrides()
        {
            var found = new List<(string, string)>();
            const string policy = @"SOFTWARE\Policies\Microsoft\Edge\WebView2\AdditionalBrowserArguments";
            ReadValues(Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", (name, value) =>
            {
                if (string.Equals(name, WebView2ArgumentsVariable, StringComparison.OrdinalIgnoreCase))
                    found.Add(("machine environment", value));
            });
            ReadValues(Registry.LocalMachine, policy, (name, value) => found.Add(("machine policy (" + name + ")", value)));
            try
            {
                foreach (var sid in Registry.Users.GetSubKeyNames())
                {
                    if (sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase)) continue;
                    ReadValues(Registry.Users, sid + @"\Environment", (name, value) =>
                    {
                        if (string.Equals(name, WebView2ArgumentsVariable, StringComparison.OrdinalIgnoreCase))
                            found.Add(("user environment " + sid, value));
                    });
                    ReadValues(Registry.Users, sid + "\\" + policy,
                        (name, value) => found.Add(("user policy " + sid + " (" + name + ")", value)));
                }
            }
            catch (Exception ex) { BestEffort.Debug(ex, "SanityCheckupService.UserBrowserArguments"); }
            return found;
        }

        private async Task<string> RunToolAsync(string tool, string arguments, CancellationToken ct)
        {
            try
            {
                // Full path in the system directory and constant arguments: nothing is searched or interpolated.
                var psi = new ProcessStartInfo(SystemTools.System32(tool), arguments)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                };
                using var process = Process.Start(psi);
                if (process == null) return "";
                return await BoundedProcess.ReadOutputAsync(process, ToolTimeoutMs, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex)
            {
                // Stripped images may lack a tool; that probe simply yields nothing.
                _logger.LogDebug(ex, "[SanityCheckup] {Tool} unavailable", tool);
                return "";
            }
        }

        private static string? ImagePathOf(int pid)
        {
            if (pid <= 4) return null;
            try { return SecurityValidation.GetProcessImagePath(pid); }
            catch (Exception ex) { BestEffort.Debug(ex, "SanityCheckupService.ImagePathOf"); return null; }
        }

        private static void CollectRegistryAutostarts(List<AutostartEntry> into, string windowsDir)
        {
            string[] runKeys =
            {
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            };
            foreach (var key in runKeys)
                ReadValues(Registry.LocalMachine, key, (name, value) => AddAutostart(into, "RunKey", name, value, null, windowsDir));

            var profiles = UserProfiles();
            try
            {
                foreach (var sid in Registry.Users.GetSubKeyNames())
                {
                    if (sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase)) continue;
                    profiles.TryGetValue(sid, out var profile);
                    foreach (var key in runKeys.Take(2))
                        ReadValues(Registry.Users, sid + "\\" + key,
                            (name, value) => AddAutostart(into, "RunKey", name, value, profile, windowsDir));
                }
            }
            catch (Exception ex) { BestEffort.Debug(ex, "SanityCheckupService.UserRunKeys"); }

            try
            {
                using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
                if (services == null) return;
                foreach (var name in services.GetSubKeyNames())
                {
                    try
                    {
                        using var service = services.OpenSubKey(name);
                        if (service?.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string image)
                            AddAutostart(into, "ServiceImage", name, image, null, windowsDir);
                    }
                    catch (Exception ex) { BestEffort.Debug(ex, "SanityCheckupService.Service"); }
                }
            }
            catch (Exception ex) { BestEffort.Debug(ex, "SanityCheckupService.Services"); }
        }

        private static void CollectStartupFolders(List<AutostartEntry> into)
        {
            var folders = new List<string>
            {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                    "Microsoft", "Windows", "Start Menu", "Programs", "StartUp"),
            };
            foreach (var profile in UserProfiles().Values)
                folders.Add(Path.Combine(profile, "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"));
            foreach (var folder in folders)
            {
                try
                {
                    if (!Directory.Exists(folder)) continue;
                    foreach (var file in Directory.GetFiles(folder, "*.exe"))
                        into.Add(new AutostartEntry("StartupFolder", Path.GetFileName(file), file));
                }
                catch (Exception ex) { BestEffort.Debug(ex, "SanityCheckupService.StartupFolder"); }
            }
        }

        private static void ReadValues(RegistryKey hive, string path, Action<string, string> onValue)
        {
            try
            {
                using var key = hive.OpenSubKey(path);
                if (key == null) return;
                foreach (var name in key.GetValueNames())
                    if (key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string value)
                        onValue(name, value);
            }
            catch (Exception ex) { BestEffort.Debug(ex, "SanityCheckupService.ReadValues"); }
        }

        /// <summary>SID -> profile folder, from ProfileList.</summary>
        private static Dictionary<string, string> UserProfiles()
        {
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                using var list = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList");
                if (list == null) return map;
                foreach (var sid in list.GetSubKeyNames())
                {
                    using var entry = list.OpenSubKey(sid);
                    if (entry?.GetValue("ProfileImagePath") is string path && !string.IsNullOrWhiteSpace(path))
                        map[sid] = Environment.ExpandEnvironmentVariables(path);
                }
            }
            catch (Exception ex) { BestEffort.Debug(ex, "SanityCheckupService.UserProfiles"); }
            return map;
        }

        private static void AddAutostart(List<AutostartEntry> into, string source, string name, string command,
            string? profile, string windowsDir)
        {
            var image = ExtractImagePath(ExpandForProfile(command, profile), windowsDir);
            if (image != null) into.Add(new AutostartEntry(source, name, image));
        }

        // ---- Pure logic (unit tested) ----

        /// <summary>
        /// Findings for one sweep: at most one per process, masquerade first. Signed, unresolvable and Gnyida's own
        /// images never produce a finding.
        /// </summary>
        internal static List<DetectionEvent> Evaluate(IReadOnlyList<RunningProcess> processes,
            IReadOnlyList<AutostartEntry> autostarts, SweepContext context, Func<string, bool> isSigned,
            IReadOnlyDictionary<int, IReadOnlyList<string>>? browserModules = null, ISet<int>? publicCallers = null)
        {
            var findings = new List<DetectionEvent>();
            var autostartByImage = new Dictionary<string, AutostartEntry>(StringComparer.OrdinalIgnoreCase);
            foreach (var entry in autostarts)
                if (!autostartByImage.ContainsKey(entry.ImagePath)) autostartByImage[entry.ImagePath] = entry;

            var system32 = Path.Combine(context.WindowsDir, "System32");
            var sysWow64 = Path.Combine(context.WindowsDir, "SysWOW64");
            var seen = new HashSet<int>();
            foreach (var process in processes)
            {
                if (process.Pid <= 4 || !seen.Add(process.Pid)) continue;
                var image = NormalizePath(process.ImagePath);
                if (image == null) continue;
                if (context.SelfDir != null && IsUnder(image, context.SelfDir)) continue;

                var fileName = Path.GetFileName(image);
                var directory = Path.GetDirectoryName(image) ?? "";
                bool systemName = SystemDirectoryBinaries.Contains(fileName);
                bool windowsName = WindowsDirectoryBinaries.Contains(fileName);
                if (systemName || windowsName)
                {
                    bool expected = SameDirectory(directory, system32) || SameDirectory(directory, sysWow64) ||
                                    (windowsName && SameDirectory(directory, context.WindowsDir));
                    if (!expected)
                        findings.Add(BuildMasquerade(process, image, fileName));
                    continue; // a correctly placed system binary is never a payload candidate
                }

                bool userImage = IsUserWritable(image, context);
                if (userImage && autostartByImage.TryGetValue(image, out var autostart) && !isSigned(image))
                {
                    findings.Add(BuildPersistedPayload(process, image, autostart));
                    continue;
                }

                if (browserModules != null && BrowserImages.Contains(fileName) &&
                    browserModules.TryGetValue(process.Pid, out var modules))
                {
                    var module = FirstForeignModule(modules, image, context, isSigned);
                    if (module != null)
                    {
                        findings.Add(BuildBrowserModule(process, image, module));
                        continue;
                    }
                }

                if (userImage && publicCallers != null && publicCallers.Contains(process.Pid) && !isSigned(image))
                    findings.Add(BuildUserFolderCallout(process, image));
            }
            return findings;
        }

        /// <summary>The first unsigned module from a user-writable folder, other than the browser's own image, or null.</summary>
        private static string? FirstForeignModule(IReadOnlyList<string> modules, string image, SweepContext context,
            Func<string, bool> isSigned)
        {
            foreach (var raw in modules)
            {
                var module = NormalizePath(raw);
                if (module == null || string.Equals(module, image, StringComparison.OrdinalIgnoreCase)) continue;
                if (context.SelfDir != null && IsUnder(module, context.SelfDir)) continue;
                if (!IsUserWritable(module, context)) continue;
                if (!isSigned(module)) return module;
            }
            return null;
        }

        private static bool IsUserWritable(string path, SweepContext context) =>
            context.UserWritableRoots.Any(root => IsUnder(path, root));

        /// <summary>
        /// Drops a finding whose process already got a different kind of sweep finding earlier in its life, so findings
        /// from separate sweeps can never pair into a composite. Forgets processes that are no longer running.
        /// </summary>
        internal static List<DetectionEvent> KeepOneKindPerProcess(List<DetectionEvent> findings,
            IReadOnlyDictionary<int, long> creationTimes, Dictionary<(int Pid, long Created), string> memory,
            IEnumerable<int> runningPids)
        {
            var running = new HashSet<int>(runningPids);
            foreach (var key in memory.Keys.Where(k => !running.Contains(k.Pid)).ToList()) memory.Remove(key);

            var kept = new List<DetectionEvent>(findings.Count);
            foreach (var finding in findings)
            {
                creationTimes.TryGetValue(finding.ProcessId, out long created);
                var key = (finding.ProcessId, created);
                if (memory.TryGetValue(key, out var kind) && !string.Equals(kind, finding.RuleName, StringComparison.Ordinal))
                    continue;
                memory[key] = finding.RuleName;
                kept.Add(finding);
            }
            return kept;
        }

        /// <summary>True for an address outside loopback, private, link-local, unique-local, multicast and unspecified ranges.</summary>
        internal static bool IsPublicAddress(string? address)
        {
            if (string.IsNullOrWhiteSpace(address)) return false;
            var text = address!.Trim().TrimStart('[').TrimEnd(']');
            int zone = text.IndexOf('%');
            if (zone >= 0) text = text.Substring(0, zone);
            if (!System.Net.IPAddress.TryParse(text, out var ip)) return false;
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            if (System.Net.IPAddress.IsLoopback(ip)) return false;
            var b = ip.GetAddressBytes();
            if (b.Length == 4)
            {
                if (b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] >= 224) return false;
                if (b[0] == 169 && b[1] == 254) return false;
                if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return false;
                if (b[0] == 192 && b[1] == 168) return false;
                if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return false; // carrier-grade NAT
                return true;
            }
            if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast) return false;
            if ((b[0] & 0xFE) == 0xFC) return false; // fc00::/7 unique local
            return !ip.Equals(System.Net.IPAddress.IPv6Any);
        }

        /// <summary>One log note per WebView2 browser-argument override, with its launch-flag risk.</summary>
        internal static List<string> DescribeBrowserArgumentOverrides(IEnumerable<(string Source, string Value)> overrides)
        {
            var notes = new List<string>();
            foreach (var (source, value) in overrides)
            {
                if (string.IsNullOrWhiteSpace(value)) continue;
                var (risk, flags) = DangerousLaunchFlagHeuristics.Classify(value);
                notes.Add("WebView2 browser arguments are overridden in " + source + " (risk " + risk +
                          (flags.Count > 0 ? ": " + string.Join(" ", flags) : "") + "): " + value.Trim());
            }
            return notes;
        }

        /// <summary>A note when Windows logs on automatically with a password stored in plain text in the registry.</summary>
        internal static string? DescribeAutoLogon(string? autoAdminLogon, bool hasStoredPassword) =>
            string.Equals(autoAdminLogon?.Trim(), "1", StringComparison.Ordinal) && hasStoredPassword
                ? "Automatic logon is on with a plain-text password stored in the Winlogon key."
                : null;

        private static DetectionEvent BuildBrowserModule(RunningProcess process, string image, string module) => new()
        {
            RuleName = BrowserModuleRuleName,
            ProcessId = process.Pid,
            ProcessName = process.Name,
            Confidence = 0.6,
            Tier = DetectionTier.Tier2Indicator,
            AuthorizedResponse = ResponseAction.LogOnly,
            SignalType = SignalType.ProcessInjection,
            Evidence = $"'{Path.GetFileName(image)}' (PID {process.Pid}) has unsigned module '{Path.GetFileName(module)}' " +
                       "loaded from a user-writable folder; paths are in metadata.",
            Reasoning = "Browsers and WebView2 load their own signed modules. An unsigned DLL from a folder any user can " +
                        "write to inside a browser is how side-loading and injection reach page content and sessions " +
                        "(T1574.002 / T1055.001). Correlation context only; another monitor's leg on this process decides " +
                        "any containment.",
            Metadata = new Dictionary<string, string>
            {
                ["Source"] = "SanityCheckup",
                ["Check"] = "BrowserForeignModule",
                ["ImagePath"] = image,
                ["ModulePath"] = module,
                ["Technique"] = "T1574.002",
            },
        };

        private static DetectionEvent BuildUserFolderCallout(RunningProcess process, string image) => new()
        {
            RuleName = UserFolderCalloutRuleName,
            ProcessId = process.Pid,
            ProcessName = process.Name,
            Confidence = 0.5,
            Tier = DetectionTier.Tier2Indicator,
            AuthorizedResponse = ResponseAction.LogOnly,
            SignalType = SignalType.NetworkC2,
            Evidence = $"Unsigned '{Path.GetFileName(image)}' (PID {process.Pid}) from a user-writable folder holds an " +
                       "established connection to a public address; the path is in metadata.",
            Reasoning = "An unsigned program running from a folder any user can write to and talking to the internet is " +
                        "what a dropped implant looks like (T1071). Many portable tools do the same, so this is " +
                        "correlation context only; it completes a chain when another monitor sees this process inject, " +
                        "reach for credentials or tamper with defenses.",
            Metadata = new Dictionary<string, string>
            {
                ["Source"] = "SanityCheckup",
                ["Check"] = "UserFolderPublicConnection",
                ["ImagePath"] = image,
                ["Technique"] = "T1071",
            },
        };

        private static DetectionEvent BuildMasquerade(RunningProcess process, string image, string fileName) => new()
        {
            RuleName = MasqueradeRuleName,
            ProcessId = process.Pid,
            ProcessName = process.Name,
            Confidence = 0.75,
            Tier = DetectionTier.Tier2Indicator,
            AuthorizedResponse = ResponseAction.LogOnly,
            SignalType = SignalType.SecurityEvasion,
            Evidence = $"'{fileName}' (PID {process.Pid}) runs from outside the Windows directory; the image path is in ImagePath metadata.",
            Reasoning = "Windows ships this binary only in its system directory. The same name elsewhere is the classic " +
                        "masquerade used to blend into a process list (T1036.005). Correlation context only; another " +
                        "monitor's leg on this process decides any containment.",
            Metadata = new Dictionary<string, string>
            {
                ["Source"] = "SanityCheckup",
                ["Check"] = "Masquerade",
                ["ImagePath"] = image,
                ["Technique"] = "T1036.005",
            },
        };

        private static DetectionEvent BuildPersistedPayload(RunningProcess process, string image, AutostartEntry autostart) => new()
        {
            RuleName = PersistedPayloadRuleName,
            ProcessId = process.Pid,
            ProcessName = process.Name,
            Confidence = 0.6,
            Tier = DetectionTier.Tier2Indicator,
            AuthorizedResponse = ResponseAction.LogOnly,
            SignalType = SignalType.Generic,
            Evidence = $"Unsigned '{Path.GetFileName(image)}' (PID {process.Pid}) is registered to auto-start ({autostart.Source}) " +
                       "from a user-writable folder; paths are in metadata.",
            Reasoning = "An unsigned program in a folder any user can write to, set to start automatically, is how a dropped " +
                        "payload survives a reboot (T1547 / T1053). Staged local payload seed only; it completes a chain when " +
                        "another monitor sees this process encrypt, reach for credentials, tamper with defenses, inject or call out.",
            Metadata = new Dictionary<string, string>
            {
                ["Source"] = "SanityCheckup",
                ["Check"] = "PersistedUserPathPayload",
                ["Provenance"] = PersistedUserPathProvenance,
                ["ImagePath"] = image,
                ["AutostartSource"] = autostart.Source,
                ["AutostartName"] = autostart.Name,
            },
        };

        /// <summary>tasklist /fo csv /nh: (PID, image name). Header lines and malformed rows are skipped.</summary>
        internal static List<(int Pid, string Name)> ParseTasklistCsv(string? output)
        {
            var result = new List<(int, string)>();
            if (string.IsNullOrEmpty(output)) return result;
            foreach (var line in output!.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                var fields = SplitCsv(line);
                if (fields.Count < 2 || string.IsNullOrWhiteSpace(fields[0])) continue;
                if (int.TryParse(fields[1], NumberStyles.None, CultureInfo.InvariantCulture, out int pid) && pid > 0)
                    result.Add((pid, fields[0].Trim()));
            }
            return result;
        }

        /// <summary>schtasks /query /xml: (task path, Exec command) for every action. XML entities are decoded.</summary>
        internal static List<(string Task, string Command)> ParseScheduledTaskCommands(string? output)
        {
            var result = new List<(string, string)>();
            if (string.IsNullOrEmpty(output)) return result;
            var text = output!;
            var names = TaskComment.Matches(text).Cast<Match>().ToList();
            foreach (Match command in TaskCommand.Matches(text))
            {
                // The task a command belongs to is the last name comment before it.
                var owner = names.LastOrDefault(n => n.Index < command.Index);
                var name = owner?.Groups["name"].Value ?? "";
                var value = System.Net.WebUtility.HtmlDecode(command.Groups["cmd"].Value).Trim();
                if (value.Length > 0) result.Add((name, value));
            }
            return result;
        }

        /// <summary>
        /// The executable of a command line, as a full path, or null when it cannot be resolved without guessing.
        /// Handles quotes, unquoted paths with spaces up to ".exe", \??\ and \SystemRoot\ prefixes, and paths relative
        /// to the Windows directory (service images such as "system32\svchost.exe").
        /// </summary>
        internal static string? ExtractImagePath(string? command, string windowsDir)
        {
            if (string.IsNullOrWhiteSpace(command)) return null;
            var text = command!.Trim();
            string candidate;
            if (text.StartsWith("\"", StringComparison.Ordinal))
            {
                int end = text.IndexOf('"', 1);
                if (end <= 1) return null;
                candidate = text.Substring(1, end - 1);
            }
            else
            {
                int exe = text.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
                if (exe > 0 && (exe + 4 == text.Length || text[exe + 4] == ' ' || text[exe + 4] == '\t'))
                    candidate = text.Substring(0, exe + 4);
                else
                {
                    int space = text.IndexOf(' ');
                    candidate = space > 0 ? text.Substring(0, space) : text;
                }
            }

            candidate = candidate.Trim();
            if (candidate.StartsWith(@"\??\", StringComparison.Ordinal)) candidate = candidate.Substring(4);
            if (candidate.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
                candidate = Path.Combine(windowsDir, candidate.Substring(@"\SystemRoot\".Length));
            else if (candidate.StartsWith(@"system32\", StringComparison.OrdinalIgnoreCase))
                candidate = Path.Combine(windowsDir, candidate);
            if (candidate.IndexOf('%') >= 0) return null; // an unexpanded variable: unknown, never guessed
            return NormalizePath(candidate);
        }

        /// <summary>Expands %USERPROFILE%, %LOCALAPPDATA%, %APPDATA%, %TEMP% and %TMP% for <paramref name="profile"/>, then the rest.</summary>
        internal static string ExpandForProfile(string value, string? profile)
        {
            var text = value ?? "";
            if (!string.IsNullOrWhiteSpace(profile))
            {
                var local = Path.Combine(profile!, "AppData", "Local");
                text = StringNet48.ReplaceIgnoreCase(text, "%LOCALAPPDATA%", local);
                text = StringNet48.ReplaceIgnoreCase(text, "%APPDATA%", Path.Combine(profile!, "AppData", "Roaming"));
                text = StringNet48.ReplaceIgnoreCase(text, "%TEMP%", Path.Combine(local, "Temp"));
                text = StringNet48.ReplaceIgnoreCase(text, "%TMP%", Path.Combine(local, "Temp"));
                text = StringNet48.ReplaceIgnoreCase(text, "%USERPROFILE%", profile!);
            }
            return Environment.ExpandEnvironmentVariables(text);
        }

        private static List<string> SplitCsv(string line)
        {
            var fields = new List<string>();
            var current = new System.Text.StringBuilder();
            bool quoted = false;
            for (int i = 0; i < line.Length; i++)
            {
                char c = line[i];
                if (c == '"')
                {
                    if (quoted && i + 1 < line.Length && line[i + 1] == '"') { current.Append('"'); i++; }
                    else quoted = !quoted;
                }
                else if (c == ',' && !quoted) { fields.Add(current.ToString()); current.Clear(); }
                else current.Append(c);
            }
            fields.Add(current.ToString());
            return fields;
        }

        private static string? NormalizePath(string? path)
        {
            if (string.IsNullOrWhiteSpace(path)) return null;
            var raw = path!.Trim().Trim('"');
            if (raw.StartsWith(@"\\?\", StringComparison.Ordinal)) raw = raw.Substring(4);
            try
            {
                if (!Path.IsPathRooted(raw) || raw.StartsWith(@"\\", StringComparison.Ordinal)) return null;
                return Path.GetFullPath(raw);
            }
            catch (Exception ex) when (ex is ArgumentException || ex is NotSupportedException || ex is PathTooLongException ||
                                       ex is System.Security.SecurityException)
            {
                return null;
            }
        }

        private static bool SameDirectory(string a, string b) =>
            string.Equals(a.TrimEnd('\\'), b.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);

        /// <summary>Directory-boundary prefix test, case-insensitive.</summary>
        private static bool IsUnder(string path, string root)
        {
            if (string.IsNullOrWhiteSpace(root)) return false;
            var prefix = root.TrimEnd('\\') + "\\";
            return path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
        }
    }
}
