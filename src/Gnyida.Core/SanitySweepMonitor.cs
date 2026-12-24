using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace Gnyida.Core
{
    /// <summary>
    /// Sanity Sweep - periodic forensic self-check of the whole host, invisible to the user.
    ///
    /// Every ~45-60 minutes (jittered, so an observer cannot predict it) the sweep runs a
    /// battery of intrusion checks and emits each finding as a standard DetectionEvent.
    /// Tier2 findings only observe (they feed the correlation engine; composite kills are
    /// decided there). Kill-grade shapes are emitted as Tier1 signals with a typed
    /// TerminalFamily so ResponsePolicy chain-confirms before anything destructive happens.
    ///
    /// Repeat-offender memory (ProgramData\Gnyida\sanity-seen.json): an artifact seen in two
    /// different sweeps escalates one tier - if the attacker returns after removal, the sweep
    /// notices and raises the stakes instead of reporting the same observation forever.
    ///
    /// Debloated-Windows fallbacks: nothing here depends on WMI, sc.exe, netstat or the Task
    /// Scheduler COM service. Sockets come from iphlpapi, processes from Toolhelp32, command
    /// lines from NtQueryInformationProcess/PEB with WMI only as a first try, services from
    /// the registry hive directly. Every check fails soft and the rest of the battery runs.
    /// </summary>
    public sealed class SanitySweepMonitor : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<SanitySweepMonitor> _logger;
        private readonly SanitySeenStore _seen;

        private static readonly TimeSpan StartupDelay = TimeSpan.FromMinutes(2);
        private static readonly TimeSpan BaseInterval = TimeSpan.FromMinutes(45);
        private static readonly TimeSpan MaxJitter = TimeSpan.FromMinutes(15);

        private static readonly HashSet<string> BrowserNames = new(StringComparer.OrdinalIgnoreCase)
        {
            "chrome", "msedge", "msedgewebview2", "firefox", "brave", "vivaldi", "opera", "chromium", "ceprkac"
        };

        // Listening ports that mean remote control of this host (inbound admin channels).
        private static readonly int[] RemoteAdminPorts = { 3389, 5900, 5901, 5902, 5938, 7070, 22, 5985, 5986 };
        // Browser automation / debug channels.
        private static readonly int[] DebugPorts = { 9222, 9229, 9515, 8317, 4444 };

        private static readonly HashSet<string> RemoteAccessToolNames = new(StringComparer.OrdinalIgnoreCase)
        {
            "teamviewer", "teamviewer_service", "anydesk", "rustdesk", "vncserver", "winvnc", "tightvnc", "ultravnc",
            "ngrok", "cloudflared", "frpc", "frps", "hamachi", "zerotier-one_x64", "zerotier-one", "ammyy", "aeroadmin"
        };

        private static readonly HashSet<string> DebuggerToolNames = new(StringComparer.OrdinalIgnoreCase)
        {
            "x64dbg", "x32dbg", "windbg", "ollydbg", "dnspy", "cheatengine-x86_64", "cheatengine",
            "processhacker", "systeminformer", "fiddler", "wireshark", "httpdebugger", "immunitydebugger"
        };

        public SanitySweepMonitor(DetectionEngine detectionEngine, ILogger<SanitySweepMonitor> logger)
        {
            _detectionEngine = detectionEngine;
            _logger = logger;
            _seen = new SanitySeenStore(Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Gnyida", "sanity-seen.json"));
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[SanitySweep] started - periodic forensic host self-check");
            await Task.Delay(StartupDelay, ct);
            var rng = new Random();
            while (!ct.IsCancellationRequested)
            {
                RunSweep();
                var jitter = TimeSpan.FromMinutes(rng.NextDouble() * MaxJitter.TotalMinutes);
                await Task.Delay(BaseInterval + jitter, ct);
            }
        }

        private void RunSweep()
        {
            Sweep("listeners", SweepSuspiciousListeners);
            Sweep("commandlines", SweepDangerousCommandLines);
            Sweep("browser-modules", SweepForeignModulesInBrowsers);
            Sweep("persistence", SweepPersistence);
            Sweep("remote-access-tools", SweepRemoteAccessTools);
            Sweep("debugger-tools", SweepDebuggerTools);
            Sweep("inbound-sessions", SweepInboundSessions);
            _seen.Save();
        }

        private void Sweep(string name, Action check)
        {
            try { check(); }
            catch (Exception ex)
            {
                // Debloated host: a missing API must never kill the battery.
                _logger.LogDebug(ex, "[SanitySweep] check '{Name}' failed soft", name);
            }
        }

        // ---------------------------------------------------------------- listeners

        private void SweepSuspiciousListeners()
        {
            var rows = TcpRows.GetAll();
            var procs = ProcSnap.Take();
            foreach (var row in rows.Where(r => r.State == 2)) // LISTEN
            {
                if (!procs.TryGetValue(row.Pid, out var proc)) continue;
                string name = proc.Name;
                bool isBrowser = BrowserNames.Contains(name);
                if (isBrowser)
                {
                    bool debugPort = Array.IndexOf(DebugPorts, row.LocalPort) >= 0;
                    Emit(
                        key: "browser-listener:" + name + ":" + row.LocalPort,
                        tier2Reasoning: "A browser process holds a listening socket. Legitimate for some apps, but this is also the channel shape used to remote-control a browser session.",
                        tier1Reasoning: debugPort
                            ? "Browser process '" + name + "' listens on the DevTools/debug port " + row.LocalPort + " - anyone on this host (or network, if bound wide) can drive the browser session, read pages and steal tokens."
                            : null,
                        tier1Family: debugPort ? TerminalFamily.Evasion : (TerminalFamily?)null,
                        signal: SignalType.SecurityEvasion,
                        processName: name, pid: row.Pid,
                        evidence: "Process '" + name + "' (PID " + row.Pid + ") is LISTENING on " + row.LocalAddress + ":" + row.LocalPort +
                                  (debugPort ? " (DevTools channel)" : "") + ". If this was not started deliberately for automation, a local controller may be attached to the browser.");
                }
                else if (Array.IndexOf(RemoteAdminPorts, row.LocalPort) >= 0)
                {
                    Emit(
                        key: "admin-listener:" + name + ":" + row.LocalPort,
                        tier2Reasoning: "A process accepts inbound remote-administration connections. On a single-user workstation this is a classic attacker-presence channel.",
                        tier1Reasoning: null,
                        tier1Family: null,
                        signal: SignalType.ReverseShell,
                        processName: name, pid: row.Pid,
                        evidence: "Process '" + name + "' (PID " + row.Pid + ") LISTENS on remote-admin port " + row.LocalPort + " (" + row.LocalAddress + "). Verify this is a service you installed.");
                }
            }
        }

        // ---------------------------------------------------------------- command lines

        private void SweepDangerousCommandLines()
        {
            var rows = CommandLines.GetAll();
            foreach (var row in rows)
            {
                if (string.IsNullOrEmpty(row.CommandLine)) continue;
                var (risk, flags) = DangerousLaunchFlagHeuristics.Classify(row.CommandLine);
                if (risk == DangerousLaunchFlagHeuristics.FlagRisk.None) continue;
                bool strong = risk == DangerousLaunchFlagHeuristics.FlagRisk.Strong;
                bool parentBrowser = row.ParentName != null && BrowserNames.Contains(row.ParentName);
                bool killShape = strong && !parentBrowser;

                Emit(
                    key: "dangerous-cl:" + row.Name + ":" + row.Pid,
                    tier2Reasoning: "A running process carries browser-control / origin-isolation-defeating flags. New launches are caught by DangerousBrowserFlagRule; the sweep catches anything started before the agent or spawned indirectly.",
                    tier1Reasoning: killShape
                        ? "Running process '" + row.Name + "' carries strong control flags [" + string.Join(" ", flags) + "] from non-browser parent '" + (row.ParentName ?? "?") + "' - the launch shape of a site-to-local-app hijack or session-relay, still alive right now."
                        : null,
                    tier1Family: killShape ? TerminalFamily.Evasion : (TerminalFamily?)null,
                    signal: SignalType.SecurityEvasion,
                    processName: row.Name, pid: row.Pid,
                    evidence: "Running process '" + row.Name + "' (PID " + row.Pid + ", parent '" + (row.ParentName ?? "?") + "') has dangerous flag(s) [" + string.Join(" ", flags) + "]. CommandLine: " + Truncate(row.CommandLine, 300));
            }
        }

        // ---------------------------------------------------------------- browser modules

        private void SweepForeignModulesInBrowsers()
        {
            var procs = ProcSnap.Take();
            foreach (var kv in procs)
            {
                if (!BrowserNames.Contains(kv.Value.Name)) continue;
                List<(string Path, IntPtr Base)> mods;
                try { mods = ModuleEnum.List(kv.Key); }
                catch { continue; }
                foreach (var mod in mods)
                {
                    if (string.IsNullOrEmpty(mod.Path)) continue;
                    var p = mod.Path.ToLowerInvariant();
                    if (ModuleBelongs(p)) continue;
                    bool userWritable = p.Contains("\\temp\\") || p.Contains("\\downloads\\") || p.Contains("\\desktop\\") || p.Contains("\\appdata\\");
                    bool signed = SecurityValidation.VerifyAuthenticodeSignature(mod.Path);
                    if (userWritable && !signed)
                    {
                        // The injection shape: unsigned binary mapped into a live browser.
                        EmitTier1Only(
                            key: "browser-module:" + kv.Key + ":" + p,
                            family: TerminalFamily.Injection,
                            signal: SignalType.ProcessInjection,
                            processName: kv.Value.Name, pid: kv.Key,
                            reasoning: "An unsigned module from a user-writable location is mapped into a live browser process. This is remote code execution inside the browser: session cookies, tokens and page content are all exposed to it.",
                            evidence: "Unsigned module '" + mod.Path + "' is loaded in browser process '" + kv.Value.Name + "' (PID " + kv.Key + ").");
                    }
                    else if (!signed)
                    {
                        Emit(
                            key: "browser-module-odd:" + kv.Key + ":" + p,
                            tier2Reasoning: "An unsigned module outside the known browser/runtime locations is mapped into a browser. Most are shell extensions or codecs; some are injected implants.",
                            tier1Reasoning: null, tier1Family: null,
                            signal: SignalType.ProcessInjection,
                            processName: kv.Value.Name, pid: kv.Key,
                            evidence: "Unsigned out-of-tree module '" + mod.Path + "' in browser process '" + kv.Value.Name + "' (PID " + kv.Key + ").");
                    }
                }
            }
        }

        private static bool ModuleBelongs(string p)
        {
            if (p.Contains("\\windows\\")) return true;
            if (p.Contains("\\program files\\") || p.Contains("\\program files (x86)\\")) return true;
            if (p.Contains("\\microsoft\\edgewebview\\") || p.Contains("\\microsoft\\edge\\")) return true;
            if (p.Contains("\\webview2userdata\\") || p.Contains("\\ebwebview\\")) return true;
            if (p.Contains("\\dotnet\\") || p.Contains("\\microsoft.net\\")) return true;
            if (p.Contains("\\nvidia corporation\\") || p.Contains("\\amd\\") || p.Contains("\\ati technologies\\") || p.Contains("\\intel\\")) return true;
            if (p.Contains("\\common files\\microsoft shared\\")) return true;
            return false;
        }

        // ---------------------------------------------------------------- persistence

        private void SweepPersistence()
        {
            foreach (var entry in PersistenceEntries.GetAll())
            {
                var p = entry.ImagePath.ToLowerInvariant();
                bool userWritable = p.Contains("\\temp\\") || p.Contains("\\downloads\\") || p.Contains("\\desktop\\") ||
                                    (p.Contains("\\appdata\\") && !p.Contains("\\microsoft\\"));
                if (!userWritable) continue;
                bool signed = File.Exists(entry.ImagePath) && SecurityValidation.VerifyAuthenticodeSignature(entry.ImagePath);
                Emit(
                    key: "persistence:" + entry.Source + ":" + entry.ImagePath,
                    tier2Reasoning: "An auto-start entry points into a user-writable location. Persistence is how an intruder survives a reboot.",
                    tier1Reasoning: !signed
                        ? "Unsigned auto-start binary '" + entry.ImagePath + "' in " + entry.Source + " - unsigned persistence in a user-writable path is the standard attacker return-ticket."
                        : null,
                    tier1Family: !signed ? TerminalFamily.WmiPersistence : (TerminalFamily?)null,
                    signal: SignalType.SuspiciousProcess,
                    processName: entry.Name, pid: 0,
                    evidence: entry.Source + " auto-start '" + entry.Name + "' -> '" + entry.ImagePath + "'" + (signed ? " (signed)" : " (UNSIGNED)") + ".");
            }
        }

        // ---------------------------------------------------------------- RAT tools

        private void SweepRemoteAccessTools()
        {
            var procs = ProcSnap.Take();
            foreach (var kv in procs)
            {
                if (!RemoteAccessToolNames.Contains(kv.Value.Name)) continue;
                Emit(
                    key: "rat:" + kv.Value.Name,
                    tier2Reasoning: "A remote-access / tunneling tool is running. These are legitimate tools, but on a machine where nobody installed them they are the attacker's hands and eyes.",
                    tier1Reasoning: null, tier1Family: null,
                    signal: SignalType.NetworkC2,
                    processName: kv.Value.Name, pid: kv.Key,
                    evidence: "Remote-access tool '" + kv.Value.Name + "' (PID " + kv.Key + ") is running. Confirm you installed and expect it.");
            }
            foreach (var svc in ServiceEntries.GetAll())
            {
                if (!RemoteAccessToolNames.Contains(svc.Name)) continue;
                Emit(
                    key: "rat-service:" + svc.Name,
                    tier2Reasoning: "A remote-access tool is installed as a service (starts with Windows). Legitimate if deployed by the user; otherwise a persistent attacker channel.",
                    tier1Reasoning: null, tier1Family: null,
                    signal: SignalType.NetworkC2,
                    processName: svc.Name, pid: 0,
                    evidence: "Remote-access service '" + svc.Name + "' -> '" + svc.ImagePath + "'.");
            }
        }

        // ---------------------------------------------------------------- debugger tools

        private void SweepDebuggerTools()
        {
            var procs = ProcSnap.Take();
            foreach (var kv in procs)
            {
                if (!DebuggerToolNames.Contains(kv.Value.Name)) continue;
                Emit(
                    key: "debugger:" + kv.Value.Name,
                    tier2Reasoning: "A debugger / inspection tool is running. On a box that is not actively being used for reverse engineering this usually means someone is reading process memory - possibly yours.",
                    tier1Reasoning: null, tier1Family: null,
                    signal: SignalType.SuspiciousProcess,
                    processName: kv.Value.Name, pid: kv.Key,
                    evidence: "Inspection tool '" + kv.Value.Name + "' (PID " + kv.Key + ") is running.");
            }
        }

        // ---------------------------------------------------------------- inbound sessions

        private void SweepInboundSessions()
        {
            var rows = TcpRows.GetAll();
            foreach (var row in rows.Where(r => r.State == 5)) // ESTABLISHED
            {
                if (Array.IndexOf(RemoteAdminPorts, row.LocalPort) < 0) continue;
                if (row.IsRemoteLoopback) continue;
                Emit(
                    key: "inbound:" + row.LocalPort + ":" + row.RemoteAddress,
                    tier2Reasoning: "A live inbound remote-administration session exists on this machine. On a single-user workstation nobody should be connected in.",
                    tier1Reasoning: "ACTIVE inbound session on admin port " + row.LocalPort + " from " + row.RemoteAddress + " - someone is on this machine right now. This is a live intruder channel, not a historical artifact.",
                    tier1Family: TerminalFamily.ReverseShell,
                    signal: SignalType.NetworkC2,
                    processName: row.ProcessName ?? "?", pid: row.Pid,
                    evidence: "ESTABLISHED inbound connection " + row.RemoteAddress + ":" + row.RemotePort + " -> local port " + row.LocalPort +
                              (row.ProcessName != null ? " owned by '" + row.ProcessName + "' (PID " + row.Pid + ")" : "") +
                              ". Repeated sightings escalate to network isolation of the remote host.",
                    repeatResponse: ResponseAction.NetworkIsolate);
            }
        }

        // ---------------------------------------------------------------- emit helpers

        private void Emit(string key, string tier2Reasoning, string? tier1Reasoning, TerminalFamily? tier1Family,
                          SignalType signal, string processName, int pid, string evidence, ResponseAction repeatResponse = ResponseAction.LogOnly)
        {
            bool repeat = _seen.Register(key);
            bool tier1 = tier1Reasoning != null && (repeat || tier1Family != null);
            var family = tier1 ? tier1Family : null;
            var response = repeat ? repeatResponse : ResponseAction.LogOnly;
            _ = _detectionEngine.EmitAsync(new DetectionEvent
            {
                RuleName = "Sanity Sweep: " + key.Split(':')[0],
                SignalType = signal,
                Family = family,
                Tier = tier1 ? DetectionTier.Tier1Behavioral : DetectionTier.Tier2Indicator,
                Confidence = tier1 ? 0.88 : 0.55,
                AuthorizedResponse = response,
                ProcessName = processName,
                ProcessId = pid,
                Evidence = evidence + (repeat ? " SEEN BEFORE (attacker returned - escalated)." : ""),
                Reasoning = (tier1 ? tier1Reasoning : tier2Reasoning) ?? tier2Reasoning,
                Metadata = new Dictionary<string, string>
                {
                    ["SweepKey"] = key,
                    ["RepeatOffender"] = repeat.ToString(),
                }
            });
        }

        private void EmitTier1Only(string key, TerminalFamily family, SignalType signal, string processName, int pid, string reasoning, string evidence)
        {
            bool repeat = _seen.Register(key);
            _ = _detectionEngine.EmitAsync(new DetectionEvent
            {
                RuleName = "Sanity Sweep: " + key.Split(':')[0],
                SignalType = signal,
                Family = family,
                Tier = DetectionTier.Tier1Behavioral,
                Confidence = repeat ? 0.95 : 0.9,
                AuthorizedResponse = ResponseAction.LogOnly,
                ProcessName = processName,
                ProcessId = pid,
                Evidence = evidence + (repeat ? " SEEN BEFORE (attacker returned - escalated)." : ""),
                Reasoning = reasoning,
                Metadata = new Dictionary<string, string>
                {
                    ["SweepKey"] = key,
                    ["RepeatOffender"] = repeat.ToString(),
                }
            });
        }

        private static string Truncate(string s, int n) => s.Length <= n ? s : s.Substring(0, n) + "...";
    }
}
