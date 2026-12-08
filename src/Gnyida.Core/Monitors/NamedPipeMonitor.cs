using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core
{
    /// <summary>
    /// v1.6.7: Named Pipe Monitor - IPC C2 / lateral movement detection.
    /// 
    /// Blind spot addressed: Cobalt Strike, PsExec, Impacket, Metasploit, and many privilege-escalation
    /// tools communicate via named pipes (\\.\pipe\*). Previous campaign rules had weak regex matching
    /// only against process command lines - never actually enumerated system pipes.
    /// 
    /// Detection approach:
    /// - Periodically enumerate all named pipes via Directory.GetFiles(@"\\.\pipe\")
    /// - Alert on: known-bad pipe name patterns (C2 frameworks, lateral movement tools)
    /// - Alert on: high-entropy pipe names created by non-system processes
    /// - Alert on: cross-session pipe connections from unexpected processes
    /// - Owner PID attribution via GetNamedPipeServerProcessId
    /// - Correlate pipe server PID with beaconing/network signals via ContextBus
    /// 
    /// Response: LogOnly by default -> KillProcessTree on pipe+beacon composite corroboration.
    /// Scans every 15s. No elevation required.
    /// </summary>
    public sealed class NamedPipeMonitor : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly ProcessAncestryCache _ancestryCache;
        private readonly ContextBus? _contextBus;
        private readonly ILogger<NamedPipeMonitor> _logger;

        private readonly HashSet<string> _baselinePipes = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _alertedPipes = new(StringComparer.OrdinalIgnoreCase);

        // Known-bad pipe name patterns (C2 frameworks, lateral movement, priv-esc tools)
        private static readonly Regex[] KnownBadPatterns = IndicatorCatalog.List("namedPipe.knownBadPatterns").Select(p => new Regex(p, RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)).ToArray();

        // Well-known legitimate pipe patterns to never alert on
        private static readonly HashSet<string> LegitimatePatterns = new(StringComparer.OrdinalIgnoreCase)
        {
            "lsass", "ntsvcs", "scerpc", "samr", "netlogon", "wkssvc", "srvsvc",
            "browser", "atsvc", "eventlog", "InitShutdown", "LSM_API_service",
            "ROUTER", "epmapper", "spoolss", "winreg", "DAV RPC SERVICE",
            "MsFteWds", "SearchTextHarvester", "trkwks", "W32TIME_ALT",
            "vgauth-service", "wsnm", "PIPE_EVENTROOT", "gecko-crash-server-pipe",
            "chrome.", "chromium.", "crashpad_", "mojo_", "discord-ipc-",
            "dotnet-diagnostic-", "clr-debug-", "LOCAL\\edge_", "LOCAL\\chrome.",
            "docker_engine", "openssh-ssh-agent", "mysql", "TSQL", "pgsignal_",
        };

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeServerProcessId(IntPtr pipe, out uint serverProcessId);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateFileW(
            string lpFileName, uint dwDesiredAccess, uint dwShareMode,
            IntPtr lpSecurityAttributes, uint dwCreationDisposition,
            uint dwFlagsAndAttributes, IntPtr hTemplateFile);

        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr hObject);

        private const uint GENERIC_READ = 0x80000000;
        private const uint FILE_SHARE_READ = 0x1;
        private const uint FILE_SHARE_WRITE = 0x2;
        private const uint OPEN_EXISTING = 3;

        public NamedPipeMonitor(
            DetectionEngine detectionEngine,
            ProcessAncestryCache ancestryCache,
            ILogger<NamedPipeMonitor> logger,
            ContextBus? contextBus = null)
        {
            _detectionEngine = detectionEngine;
            _ancestryCache = ancestryCache;
            _logger = logger;
            _contextBus = contextBus;
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[NamedPipeMonitor] Started - polling \\\\.\\.\\pipe\\ every 15s");

            // Baseline existing pipes at startup (don't alert on pre-existing ones)
            await Task.Delay(5000, ct); // Brief startup grace
            BaselineCurrentPipes();

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(15000, ct);
                    await ScanPipesAsync(ct);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[NamedPipeMonitor] Scan error"); }
            }
        }

        private void BaselineCurrentPipes()
        {
            try
            {
                var pipes = Directory.GetFiles(@"\\.\pipe\");
                foreach (var pipe in pipes)
                {
                    var name = Path.GetFileName(pipe);
                    _baselinePipes.Add(name);
                }
                _logger.LogDebug("[NamedPipeMonitor] Baselined {Count} existing pipes", _baselinePipes.Count);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[NamedPipeMonitor] Failed to baseline pipes");
            }
        }

        private async Task ScanPipesAsync(CancellationToken ct)
        {
            string[] currentPipes;
            try
            {
                currentPipes = Directory.GetFiles(@"\\.\pipe\");
            }
            catch
            {
                return; // Pipe directory inaccessible
            }

            foreach (var pipePath in currentPipes)
            {
                if (ct.IsCancellationRequested) break;

                var pipeName = Path.GetFileName(pipePath);
                if (string.IsNullOrEmpty(pipeName)) continue;

                // An explicit known-bad C2/lateral-movement pattern is evaluated FIRST, before any
                // baseline / already-alerted / legitimate-name suppression. A pipe that matches a
                // hard attack signature (Cobalt Strike, PsExec, Sliver, ...) must never be excused
                // just because it happened to exist at boot (baseline) or because its name shares a
                // prefix with a well-known pipe - both are attacker-controllable.
                string? matchedPattern = MatchKnownBadPattern(pipeName);

                if (matchedPattern == null)
                {
                    // Skip if already baselined or already alerted
                    if (_baselinePipes.Contains(pipeName)) continue;
                    if (_alertedPipes.Contains(pipeName)) continue;

                    // Skip well-known legitimate pipes
                    if (IsLegitimate(pipeName)) continue;
                }
                else if (_alertedPipes.Contains(pipeName))
                {
                    continue; // already reported this exact bad pipe
                }

                if (matchedPattern != null)
                {
                    uint ownerPid = TryGetPipeOwner(pipePath);
                    string ownerName = ownerPid > 0 ? ResolveProcessName(ownerPid) : "Unknown";

                    await _detectionEngine.EmitAsync(new DetectionEvent
                    {
                        RuleName = "Named Pipe: Known C2/Lateral Movement Pattern",
                        Evidence = $"Suspicious named pipe detected: '\\\\.\\.\\pipe\\{pipeName}' (owner PID {ownerPid} [{ownerName}]). Matched pattern: {matchedPattern}",
                        Reasoning = "A named pipe matching a known C2 framework or lateral movement tool pattern was created. Post-exploitation frameworks and remote-execution tools use these default pipe names for inter-process communication.",
                        Confidence = 0.86,
                        Tier = DetectionTier.Tier1Behavioral,
                        AuthorizedResponse = ResponseAction.KillProcessTree,
                        SignalType = SignalType.NetworkC2,
                        Family = TerminalFamily.C2Beacon,
                        ProcessName = ownerName,
                        ProcessId = (int)ownerPid,
                    });

                    // v1.6.8: Publish enrichment signal for composite correlation (pipe + beacon)
                    _contextBus?.Publish(new NamedPipeSignal
                    {
                        ProcessId = (int)ownerPid,
                        ProcessName = ownerName,
                        SourceMonitor = "NamedPipeMonitor",
                        PipeName = pipeName,
                        MatchedPattern = matchedPattern,
                        OwnerPid = ownerPid,
                        IsKnownBadPattern = true,
                        Entropy = CalculateEntropy(pipeName),
                    });

                    _alertedPipes.Add(pipeName);
                }
                else if (IsHighEntropy(pipeName))
                {
                    // High-entropy pipe name from non-system process
                    uint ownerPid = TryGetPipeOwner(pipePath);
                    string ownerName = ownerPid > 0 ? ResolveProcessName(ownerPid) : "Unknown";

                    // Only alert if owner is not a known system process
                    if (!IsSystemProcess(ownerName, ownerPid) &&
                        !IsGenuinePowerShellHostPipe(pipeName, ownerPid, ownerPid > 0 ? SecurityValidation.GetProcessImagePath((int)ownerPid) : null))
                    {
                        await _detectionEngine.EmitAsync(new DetectionEvent
                        {
                            RuleName = "Named Pipe: High-Entropy Name (Non-System Owner)",
                            Evidence = $"High-entropy named pipe detected: '\\\\.\\.\\pipe\\{pipeName}' (owner PID {ownerPid} [{ownerName}]). Shannon entropy: {CalculateEntropy(pipeName):F2}",
                            Reasoning = "A named pipe with a high-entropy (random-looking) name was created by a non-system process. C2 implants often use randomized pipe names for IPC to avoid static detection.",
                            Confidence = 0.65,
                            Tier = DetectionTier.Tier2Indicator,
                            AuthorizedResponse = ResponseAction.LogOnly,
                            SignalType = SignalType.NetworkC2,
                            ProcessName = ownerName,
                            ProcessId = (int)ownerPid,
                        });

                        // v1.6.8: Publish enrichment signal for composite correlation
                        _contextBus?.Publish(new NamedPipeSignal
                        {
                            ProcessId = (int)ownerPid,
                            ProcessName = ownerName,
                            SourceMonitor = "NamedPipeMonitor",
                            PipeName = pipeName,
                            MatchedPattern = string.Empty,
                            OwnerPid = ownerPid,
                            IsKnownBadPattern = false,
                            Entropy = CalculateEntropy(pipeName),
                        });

                        _alertedPipes.Add(pipeName);
                    }
                }
            }

            // Prune alerted pipes that no longer exist (allow re-detection if recreated)
            if (_alertedPipes.Count > 500)
            {
                var currentNames = new HashSet<string>(currentPipes.Select(Path.GetFileName)!, StringComparer.OrdinalIgnoreCase);
                _alertedPipes.RemoveWhere(p => !currentNames.Contains(p));
            }
        }

        /// <summary>
        /// Returns the human-readable regex string of the first known-bad C2/lateral-movement
        /// pattern the pipe name matches, or null if none. Evaluated before any legitimate/baseline
        /// suppression so an explicit attack signature is never excused.
        /// </summary>
        private static string? MatchKnownBadPattern(string pipeName)
        {
            foreach (var pattern in KnownBadPatterns)
            {
                if (pattern.IsMatch(pipeName))
                    return pattern.ToString();
            }
            return null;
        }

        private static bool IsLegitimate(string pipeName)
        {
            foreach (var pattern in LegitimatePatterns)
            {
                // The pipe name is attacker-chosen. A bare well-known name (lsass, srvsvc,
                // svcctl, ...) must match EXACTLY - otherwise a C2 pipe named "srvsvc_evil" or
                // "lsass_c2" inherits the legitimate prefix and suppresses the known-bad-pattern
                // alert. Only entries that are genuine namespace prefixes (they end with a
                // separator such as '.', '_', '-', '\') are matched by StartsWith.
                bool isPrefixPattern = pattern.Length > 0 &&
                    (pattern[pattern.Length - 1] is '.' or '_' or '-' or '\\');
                if (isPrefixPattern)
                {
                    if (pipeName.StartsWith(pattern, StringComparison.OrdinalIgnoreCase))
                        return true;
                }
                else if (pipeName.Equals(pattern, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            // Skip UUIDs / GUIDs in standard format (common for legitimate RPC endpoints).
            // Note: a pure 32+ hex-char name (no dashes) is NOT covered here - that is handled as
            // a known-bad C2 pattern; only canonical dashed GUIDs are treated as legitimate.
            if (pipeName.Length == 36 && pipeName[8] == '-' && pipeName[13] == '-' &&
                pipeName[18] == '-' && pipeName[23] == '-')
                return true;

            return false;
        }

        private static bool IsHighEntropy(string name)
        {
            if (name.Length < 8) return false;
            double entropy = CalculateEntropy(name);
            return entropy >= 4.0 && name.Length >= 12;
        }

        private static double CalculateEntropy(string s)
        {
            if (string.IsNullOrEmpty(s)) return 0;
            var freq = new Dictionary<char, int>();
            foreach (var c in s.ToLowerInvariant())
            {
                freq[c] = freq.GetValueOrDefault(c) + 1;
            }
            double entropy = 0;
            double len = s.Length;
            foreach (var count in freq.Values)
            {
                double p = count / len;
                if (p > 0) entropy -= p * MathNet48.Log2(p);
            }
            return entropy;
        }


        private static readonly Regex PowerShellHostPipe = new(
            @"^PSHost\.\d{15,20}\.(\d+)\.DefaultAppDomain\.(powershell|pwsh|Gnyida\.PolicyHost)$",
            RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        /// <summary>
        /// PowerShell names its remoting pipe PSHost.[ticks].[pid].DefaultAppDomain.[host]; the random
        /// ticks look high-entropy. A name alone never earns trust, because any process can create a
        /// pipe with any name. Both anchors must hold: the PID inside the name equals the kernel-reported
        /// owner of the pipe, and that owner's image is a PowerShell binary under Windows\System32,
        /// Windows\SysWOW64 or Program Files, which a standard user cannot write to.
        /// </summary>
        internal static bool IsGenuinePowerShellHostPipe(string pipeName, uint ownerPid, string? ownerImagePath)
        {
            if (ownerPid == 0 || ownerImagePath == null || ownerImagePath.Length == 0) return false;
            string image = ownerImagePath;
            var m = PowerShellHostPipe.Match(pipeName);
            if (!m.Success || !uint.TryParse(m.Groups[1].Value, out var namedPid) || namedPid != ownerPid) return false;
            var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            var pfx86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            var file = Path.GetFileName(image);
            if (file.Equals("powershell.exe", StringComparison.OrdinalIgnoreCase))
                return PathEquals(image, Path.Combine(win, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"))
                    || PathEquals(image, Path.Combine(win, "SysWOW64", "WindowsPowerShell", "v1.0", "powershell.exe"));
            if (file.Equals("pwsh.exe", StringComparison.OrdinalIgnoreCase))
                return UnderRoot(image, Path.Combine(pf, "PowerShell"))
                    || (!string.IsNullOrEmpty(pfx86) && UnderRoot(image, Path.Combine(pfx86, "PowerShell")));
            // Gnyida's firewall host runs a PowerShell runspace; only the installed binary qualifies.
            if (file.Equals("Gnyida.PolicyHost.exe", StringComparison.OrdinalIgnoreCase))
                return m.Groups[2].Value.Equals("Gnyida.PolicyHost", StringComparison.OrdinalIgnoreCase)
                    && SelfPathGuard.IsGnyidaSelfBinary(image);
            return false;
        }
        private static bool PathEquals(string a, string b)
            => string.Equals(Path.GetFullPath(a), Path.GetFullPath(b), StringComparison.OrdinalIgnoreCase);
        private static bool UnderRoot(string path, string root)
            => Path.GetFullPath(path).StartsWith(Path.GetFullPath(root).TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);
        private uint TryGetPipeOwner(string pipePath)
        {
            IntPtr handle = IntPtr.Zero;
            try
            {
                handle = CreateFileW(pipePath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
                if (handle == IntPtr.Zero || handle == new IntPtr(-1))
                    return 0;

                if (GetNamedPipeServerProcessId(handle, out uint pid))
                    return pid;
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[NamedPipeMonitor] TryGetPipeOwner failed"); }
            finally
            {
                if (handle != IntPtr.Zero && handle != new IntPtr(-1))
                    CloseHandle(handle);
            }
            return 0;
        }

        private string ResolveProcessName(uint pid)
        {
            try
            {
                var info = _ancestryCache.GetProcessInfo((int)pid);
                if (!string.IsNullOrEmpty(info.name)) return info.name;

                using var proc = System.Diagnostics.Process.GetProcessById((int)pid);
                return proc.ProcessName;
            }
            catch { return $"PID:{pid}"; }
        }

        private static bool IsSystemProcess(string name, uint pid)
        {
            if (pid <= 4) return true;
            var lower = name.ToLowerInvariant();
            bool nameMatches = lower is "system" or "svchost" or "services" or "lsass" or "csrss"
                or "wininit" or "winlogon" or "smss" or "dwm" or "explorer"
                or "spoolsv" or "searchindexer" or "wmiprvse" or "runtimebroker"
                or "dllhost" or "taskhostw" or "sihost" or "fontdrvhost";
            if (!nameMatches) return false;

            // A system process NAME is attacker-controllable (rename an implant "svchost.exe"),
            // and this check suppresses the high-entropy C2-pipe alert - so anchor it to the
            // owner's real image path. The owner must resolve to a genuine System32 / SysWOW64
            // image, never a user-writable drop. If the path can't be resolved, do NOT treat it
            // as system (fail closed - a real System32 host resolves fine; a hidden implant that
            // blocks path queries is exactly what we want to keep alerting on).
            string? imagePath = SecurityValidation.GetProcessImagePath((int)pid);
            if (string.IsNullOrEmpty(imagePath)) return false;
            if (ModuleIdentity.IsUserWritableDrop(imagePath)) return false;
            var pathLower = imagePath!.ToLowerInvariant();
            return pathLower.Contains(@"\windows\system32\") ||
                   pathLower.Contains(@"\windows\syswow64\");
        }
    }
}
