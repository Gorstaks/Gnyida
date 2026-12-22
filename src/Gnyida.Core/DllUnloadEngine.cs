using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core
{
    /// <summary>
    /// DLL identity defense - remediation on map, not on count.
    ///
    /// Every mapped module is run through <see cref="ModuleIdentity"/>. Foreign
    /// path / user-writable drop / unsigned sideload plant -> immediate containment
    /// and disk quarantine (constraint: DLL remediation may act without a chain).
    /// Hijack-name plants on disk (dbghelp/version/winmm/...) are quarantined so
    /// the loader cannot bind them. Never kill a process from a disk plant alone (0.5.3).
    /// Games skipped for handle safety only. Never terminate lsass/csrss/DISM/NTLite.
    ///
    /// ARCHITECTURE NOTE (4.3.4): the primary response is in-memory unload
    /// (<see cref="NativeProcessMemory.TryUnloadModuleAsync"/>: FreeLibrary APC, execute-strip
    /// fallback). Process-tree containment runs only when an unload cannot be verified.
    /// Atomic disk quarantine follows for hostile (non foreign-path) modules.
    /// </summary>
    public sealed class DllUnloadEngine : IDisposable
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly QuarantineManager _quarantineManager;
        private readonly SignerTrustService _signerTrust;
        private readonly ILogger<DllUnloadEngine> _logger;
        private readonly ConcurrentDictionary<string, DateTimeOffset> _alertHistory = new();
        private readonly ConcurrentDictionary<string, DateTimeOffset> _remediationHistory = new();
        // Path -> "re-check requested" while a plant evaluation for that path is running.
        private readonly ConcurrentDictionary<string, bool> _plantInFlight = new(StringComparer.Ordinal);
        private const int MaxPlantRechecks = 3;
        private static readonly TimeSpan ApprovedModuleSettleTimeout = TimeSpan.FromSeconds(5);
        // MBA runs every 5s. Re-Authenticode of the same mapped PE was the LatencyMon
        // hard-fault source (mba-hf.log: 30-107 faults/cycle). Evaluate+WinVerifyTrust
        // only on first sight of a path in that PID. New mapped modules still run identity.
        private readonly ConcurrentDictionary<int, PidModuleCache> _pidModules = new();
        private int _remediationsThisMinute;
        private DateTimeOffset _minuteStart = DateTimeOffset.UtcNow;
        private readonly object _rateLock = new();

        private const int MaxRemediationsPerMinute = 20;
        internal static readonly TimeSpan FailedQuarantineBackoff = TimeSpan.FromMinutes(10);

        /// <summary>
        /// Hosts where termination is a boot-loop or self-kill. Identity still
        /// applies to explorer/svchost - those are inject targets.
        /// </summary>
        private static readonly HashSet<string> ProtectedProcessNames = new(StringComparer.OrdinalIgnoreCase)
        {
            "system", "smss", "csrss", "wininit", "services", "lsass",
            "dwm", "winlogon", "MsMpEng", "NisSrv",
            "Gnyida.Service", "Gnyida.Agent",
            // OS servicing / imaging - NEVER terminate/quarantine (NTLite, DISM, Setup)
            "DismHost", "Dism", "TrustedInstaller", "TiWorker", "NTLite",
            "SetupHost", "WUSA", "msiexec", "Setup", "WindowsPackageManagerServer",
            "MoUsoCoreWorker", "UsoClient", "wuauclt", "MusNotification",
        };

        /// <summary>
        /// Paths used by legitimate offline/online servicing (NTLite scratch, CBS, WinSxS, DISM).
        /// Modules here are not "Temp sideload plants".
        /// </summary>
        private static bool IsOsServicingPath(string? path) => ModuleIdentity.IsOsServicingPath(path);

        private static bool IsOsServicingProcess(string processName, string? imagePath)
        {
            if (!string.IsNullOrEmpty(processName) && ProtectedProcessNames.Contains(processName))
            {
                // Only treat the servicing names as protected when path matches OR name is exclusive
                var n = processName;
                if (n.Equals("DismHost", StringComparison.OrdinalIgnoreCase) ||
                    n.Equals("Dism", StringComparison.OrdinalIgnoreCase) ||
                    n.Equals("TrustedInstaller", StringComparison.OrdinalIgnoreCase) ||
                    n.Equals("TiWorker", StringComparison.OrdinalIgnoreCase) ||
                    n.Equals("NTLite", StringComparison.OrdinalIgnoreCase) ||
                    n.Equals("SetupHost", StringComparison.OrdinalIgnoreCase) ||
                    n.Equals("WUSA", StringComparison.OrdinalIgnoreCase))
                    return true;
            }

            return IsOsServicingPath(imagePath);
        }

        public static readonly HashSet<string> SideloadTargets = new(StringComparer.OrdinalIgnoreCase)
        {
            "dbghelp.dll", "version.dll", "winmm.dll", "dwrite.dll",
            "cryptsp.dll", "userenv.dll", "profapi.dll", "wtsapi32.dll",
            "dhcpcsvc.dll", "iphlpapi.dll", "msasn1.dll", "netapi32.dll",
            "samcli.dll", "sspicli.dll", "crypt32.dll", "textshaping.dll",
            "winhttp.dll", "urlmon.dll", "propsys.dll", "dwmapi.dll",
        };

        public DllUnloadEngine(
            DetectionEngine de,
            QuarantineManager qm,
            ILogger<DllUnloadEngine> l,
            SignerTrustService? signerTrust = null)
        {
            _detectionEngine = de;
            _quarantineManager = qm;
            _logger = l;
            _signerTrust = signerTrust ?? new SignerTrustService(
                new Microsoft.Extensions.Logging.Abstractions.NullLogger<SignerTrustService>());
        }

        // Foreign location + unavailable publisher identity is not proof of an attack.
        // Do not turn normal cross-application plugins/overlays into a host kill.
        internal static bool IsReviewOnlyIdentity(ModuleIdentity.Verdict verdict) =>
            !verdict.Allowed && verdict.Reason == "foreign-path";

        /// <summary>
        /// An installer loading a helper DLL it extracted into Temp itself (NSIS plugins, self-extractors,
        /// WiX/Burn engines). Only the plain "user-writable-drop" verdict qualifies; hijack names,
        /// servicing names and keep-tree drops keep their kill authority. Provenance comes from
        /// Kernel-File NameCreate (see <see cref="ModuleProvenance"/>); without it the module is still denied.
        /// </summary>
        internal static bool IsSelfExtractedInstallerModule(
            ModuleIdentity.Verdict verdict, int processId, string? imagePath, string? modulePath) =>
            !verdict.Allowed && verdict.Reason == "user-writable-drop" &&
            ModuleProvenance.IsSelfExtracted(modulePath, processId, imagePath);

        private async Task EmitSelfExtractedReviewAsync(int pid, string name, string path)
        {
            long created = WindowsProcessTreeOperations.GetCreationTime(pid);
            string key = "self-extract-review:" + pid + ":" + created + ":" + path;
            if (_alertHistory.Count >= 4096) _alertHistory.Clear();
            if (!_alertHistory.TryAdd(key, DateTimeOffset.UtcNow)) return;
            await _detectionEngine.EmitAsync(new DetectionEvent
            {
                RuleName = "DLL Identity: Self-Extracted Temp Module",
                Evidence = "The process loaded a module from a Temp folder that it (or its parent installer) created: " + path,
                Reasoning = "Installers extract helper DLLs to Temp and load them. The module was written by the loading process tree, " +
                            "not planted for another process, so it is not treated as a sideload. Review only; no trust grant.",
                ProcessId = pid, ProcessName = name, Confidence = 0.4,
                Tier = DetectionTier.Tier2Indicator, AuthorizedResponse = ResponseAction.LogOnly,
                Metadata = new Dictionary<string, string> { ["WeakObserveSeed"] = "true", ["ObserveOnly"] = "true",
                    ["ModulePath"] = path, ["Provenance"] = "SelfExtracted",
                    ["ProcessCreationTime"] = created.ToString(System.Globalization.CultureInfo.InvariantCulture) }
            }).ConfigureAwait(false);
        }

        private async Task EmitIdentityReviewAsync(int pid, string name, string path)
        {
            long created = WindowsProcessTreeOperations.GetCreationTime(pid);
            string key = "identity-review:" + pid + ":" + created + ":" + path;
            if (_alertHistory.Count >= 4096) _alertHistory.Clear();
            if (!_alertHistory.TryAdd(key, DateTimeOffset.UtcNow)) return;
            await _detectionEngine.EmitAsync(new DetectionEvent
            {
                RuleName = "DLL Identity: Unverified External Module",
                Evidence = "A mapped module outside the host application has unverified publisher identity: " + path,
                Reasoning = "External plugins and overlays can load this way. Location or absent signature alone does not prove malicious injection. Review only; no trust grant.",
                ProcessId = pid, ProcessName = name, Confidence = 0.5,
                Tier = DetectionTier.Tier2Indicator, AuthorizedResponse = ResponseAction.LogOnly,
                Metadata = new Dictionary<string, string> { ["WeakObserveSeed"] = "true", ["ObserveOnly"] = "true",
                    ["ModulePath"] = path, ["ProcessCreationTime"] = created.ToString(System.Globalization.CultureInfo.InvariantCulture) }
            }).ConfigureAwait(false);
        }

        /// <summary>
        /// Per-process scan used by timers. Observe-first:
        /// - Hijack-name disk plant -> quarantine the file (no process kill).
        /// - Process has loaded a hostile module -> proven load -> Contain & Quarantine.
        /// </summary>
        public Task<DllUnloadResult> CheckAndUnloadAsync(int processId, string processName)
            => ScanProcessAsync(processId, processName, allowRemediateOnProvenLoad: true);

        /// <summary>
        /// ETW ImageLoad path: identity-check one mapped PE without EnumModules of the whole process.
        /// </summary>
        public Task NotifyMappedModuleAsync(int processId, string? processName, string? modulePath,
            ulong imageBase = 0, uint imageSize = 0)
        {
            if (processId <= 4 || string.IsNullOrEmpty(modulePath))
                return Task.CompletedTask;

            try
            {
                var imagePath = SecurityValidation.GetProcessImagePath(processId);
                if (SelfPathGuard.IsInstalledNanoAvBinary(imagePath)) return Task.CompletedTask;
                // Unloading a module is a mutation of the process; games stay excluded here even though they are scanned.
                if (!NativeProcessMemory.CanInspect(processId, imagePath) || NativeProcessMemory.IsGameWorkload(processId, imagePath))
                    return Task.CompletedTask;
                if (string.Equals(modulePath, imagePath, StringComparison.OrdinalIgnoreCase))
                    return Task.CompletedTask;

                var cache = ResolvePidCache(_pidModules, processId, TryGetCreationTime(processId));
                cache.LastSeenUtc = DateTime.UtcNow;

                bool inStartup = cache.InStartupWindow;
                bool firstSight;
                lock (cache.Paths)
                {
                    // Bound the per-PID set: a busy long-lived host is refreshed on every load, so idle
                    // eviction never reaches it. Reset when oversized (worst case: re-evaluation of a module).
                    if (cache.Paths.Count >= MaxPathsPerPid)
                        cache.Paths.Clear();
                    firstSight = cache.Paths.Add(modulePath!);
                    // During the startup window, record the module as part of the process's
                    // expected/normal set. These are never treated as late-load anomalies.
                    if (inStartup)
                        cache.StartupModules.Add(modulePath!);
                }
                if (!firstSight)
                    return Task.CompletedTask;

                var verdict = ModuleIdentity.Evaluate(imagePath, modulePath, IsMicrosoftFamilySigned);
                if (verdict.Allowed)
                {
                    // The module FILE itself is legitimate (signed / trusted tree). But if it
                    // appeared AFTER the process's startup window and was not part of the
                    // baseline module set, its PROVENANCE-IN-THIS-HOST is anomalous: a signed,
                    // otherwise-trusted DLL materializing late in a process that never loaded it
                    // at launch is the classic shape of COM-hijack / AppInit / late side-load
                    // into a signed host. This is "what happened" (an unexpected late load), not
                    // "what it is", so it is a weak Tier2 observe-fuel contributor - never a solo
                    // action. It only escalates via a composite when it chains with a local-harm
                    // behavioral act (see BehavioralCorrelationEngine local composites).
                    return MaybeEmitUnexpectedLateLoadAsync(processId, processName, imagePath, modulePath!, cache, inStartup);
                }

                var observedBase = new IntPtr(unchecked((long)imageBase));
                if (IsReviewOnlyIdentity(verdict))
                    return UnloadForeignModuleAsync(processId, processName ?? "", modulePath!, observedBase, imageSize);
                if (IsSelfExtractedInstallerModule(verdict, processId, imagePath, modulePath))
                    return EmitSelfExtractedReviewAsync(processId, processName ?? "", modulePath!);
                // The ImageLoad event is the proof of load. Pass the module in directly: the
                // per-PID cache already marks it seen, and EnumModules can miss it (process not
                // inspectable, module already unmapped). Not forceRemediate - that would let a
                // disk plant next to the exe kill the host without a proven load (0.5.3).
                return ScanProcessAsync(processId, processName ?? "", allowRemediateOnProvenLoad: true,
                    forceRemediate: false, observedHostileModule: modulePath,
                    observedBase: observedBase, observedSize: imageSize);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "[DllUnloadEngine] ImageLoad identity check failed for PID {Pid} module {Module}",
                    processId, modulePath);
                return Task.CompletedTask;
            }
        }

        /// <summary>
        /// v2.7.3: Emits a weak Tier2 "Unexpected Late Module Load" observe-fuel signal when a
        /// module that PASSED <see cref="ModuleIdentity"/> (the file is signed/trusted) loads
        /// AFTER the process startup window and was not part of the process's baseline module
        /// set. Intentionally conservative to avoid flagging normal deferred/lazy loading:
        ///   - Never fires during the startup window.
        ///   - Never fires for a module in the process's own application directory (plugins,
        ///     codecs, and app-bundled DLLs load late legitimately).
        ///   - Fires at most once per process (LateLoadFlagged latch) so it cannot spam.
        /// This is LogOnly / Tier2 and NEVER acts on its own; escalation happens only via a
        /// composite when it chains with a local-harm behavioral act. Honors the constraint
        /// "Tier2 can never trigger a response" and "behavioral signals only for kill authority".
        /// </summary>
        private Task MaybeEmitUnexpectedLateLoadAsync(
            int processId, string? processName, string? imagePath, string modulePath,
            PidModuleCache cache, bool inStartup)
        {
            try
            {
                // Only late loads (past the startup window) are anomalous.
                if (inStartup) return Task.CompletedTask;

                // One weak signal per process - do not flood the correlation buffer.
                if (cache.LateLoadFlagged) return Task.CompletedTask;

                // A module already recorded in the baseline set is a normal re-load, not new.
                lock (cache.Paths)
                {
                    if (cache.StartupModules.Contains(modulePath))
                        return Task.CompletedTask;
                }

                // App-directory modules (the host's own bundled DLLs / plugins) load late as a
                // matter of course. Path is not attacker-controllable here because it must sit
                // under the already-trusted host image directory; skip to avoid false positives.
                var procDir = string.IsNullOrEmpty(imagePath) ? "" : (Path.GetDirectoryName(imagePath) ?? "");
                if (procDir.Length > 0)
                {
                    var modDir = Path.GetDirectoryName(modulePath) ?? "";
                    if (!string.IsNullOrEmpty(modDir) &&
                        modDir.StartsWith(procDir, StringComparison.OrdinalIgnoreCase))
                        return Task.CompletedTask;
                }

                cache.LateLoadFlagged = true;

                var name = string.IsNullOrEmpty(processName)
                    ? (Path.GetFileNameWithoutExtension(imagePath) ?? "")
                    : processName!;

                return _detectionEngine.EmitAsync(new DetectionEvent
                {
                    RuleName = "Module Provenance: Unexpected Late Module Load",
                    Evidence = $"Process '{name}' (PID {processId}) loaded module '{modulePath}' after its startup " +
                               $"window and outside its baseline module set. The module file is individually trusted, " +
                               $"but its appearance in this host is unexpected (possible COM-hijack / AppInit / late side-load).",
                    Reasoning = "A signed/trusted DLL materialized late in a process that did not load it at launch. " +
                                "On its own this is only weak observe-fuel (legitimate lazy-loading also looks like this), " +
                                "so it never acts alone. It contributes weight to the behavioral chain and escalates only " +
                                "when correlated with a local-harm act (mass encryption, credential/LSASS access, security " +
                                "tampering) or an injection signal on the same process.",
                    Confidence = 0.40,
                    Tier = DetectionTier.Tier2Indicator,
                    AuthorizedResponse = ResponseAction.LogOnly,
                    ProcessName = name,
                    ProcessId = processId,
                    SignalType = SignalType.ProcessInjection,
                    Metadata = new Dictionary<string, string>
                    {
                        ["ImagePath"] = imagePath ?? "",
                        ["ModulePath"] = modulePath,
                        // Provenance tag is how the correlation engine's local composites find
                        // this signal. Deliberately NOT tagged WeakObserveSeed=true: that flag
                        // routes through IsPureUxObserveNoise -> IsNonCorrelatingObserveNoise,
                        // which RegisterSignalAsync uses to DROP a signal before buffering - it
                        // would prevent this signal from ever correlating. It doesn't need that
                        // flag for solo-safety anyway: it is Tier2 + LogOnly and its rule name is
                        // in no IsAttackClassTerminal list, so it can never authorize a response
                        // alone; it only ever contributes to a composite.
                        ["Provenance"] = "unexpected-late-load"
                    }
                });
            }
            catch
            {
                return Task.CompletedTask;
            }
        }

        /// <summary>
        /// Response path after AdvancedResponseEngine Tier1 (already proven malicious chain).
        /// Always remediates hostile modules/plants for that PID.
        /// </summary>
        public async Task<DllUnloadResult> UnloadInjectedDllAsync(int targetPid)
        {
            string name = "";
            try
            {
                using var proc = Process.GetProcessById(targetPid);
                name = proc.ProcessName;
            }
            catch (Exception ex) { /* dead */ _logger.LogDebug(ex, "[DllUnloadEngine] UnloadInjectedDllAsync failed"); }

            return await ScanProcessAsync(targetPid, name, allowRemediateOnProvenLoad: true, forceRemediate: true);
        }

        /// <summary>
        /// Hijack-name plant on disk (dbghelp/version/winmm/... outside the OS tree).
        /// Quarantine the file so the loader cannot bind it on next start. Never
        /// kill a process from this path alone (0.5.3 cascade). If a host already mapped
        /// it, ScanProcessAsync terminates and cleans up.
        /// </summary>
        public async Task<DllUnloadResult> OnSideloadDllDroppedAsync(string dllPath, int writerPid = 0, string? writerName = null)
        {
            var result = new DllUnloadResult { ProcessId = writerPid, ProcessName = writerName ?? "" };
            if (string.IsNullOrEmpty(dllPath) || !File.Exists(dllPath)) return result;

            // One write raises Created + Changed (often several Changed). Each event used to run its
            // own evaluation, so one dbghelp.dll was quarantined twice within milliseconds. Now one
            // evaluation runs per path; an event that arrives during it asks for exactly one re-check,
            // so a file swapped mid-evaluation is still evaluated again.
            var key = dllPath.ToLowerInvariant();
            if (!_plantInFlight.TryAdd(key, false))
            {
                _plantInFlight[key] = true;
                return result;
            }

            bool released = false;
            try
            {
                for (int pass = 0; pass < MaxPlantRechecks; pass++)
                {
                    _plantInFlight[key] = false;
                    result = await OnSideloadDllDroppedCoreAsync(dllPath, writerPid, writerName).ConfigureAwait(false);
                    // Atomic remove only if no event asked for a re-check in the meantime.
                    if (((ICollection<KeyValuePair<string, bool>>)_plantInFlight).Remove(new KeyValuePair<string, bool>(key, false)))
                    {
                        released = true;
                        return result;
                    }
                }
                return result;
            }
            finally
            {
                // Once released, the key may already belong to a newer evaluation; never remove that one.
                if (!released) _plantInFlight.TryRemove(key, out _);
            }
        }

        private async Task<DllUnloadResult> OnSideloadDllDroppedCoreAsync(string dllPath, int writerPid, string? writerName)
        {
            var result = new DllUnloadResult { ProcessId = writerPid, ProcessName = writerName ?? "" };
            if (!File.Exists(dllPath)) return result;

            // A self-extractor may still be writing an approved module when Created fires. Hashing a
            // half-written file would mismatch and quarantine it, so wait for the writer to close it.
            if (ApprovedBundledModules.HasApprovedName(dllPath))
                await ApprovedBundledModules.WaitForWriterToFinishAsync(dllPath, ApprovedModuleSettleTimeout).ConfigureAwait(false);

            if (!IsHijackPlantPath(dllPath) && !ComHijackEvaluator.ShouldQuarantinePayload(dllPath))
            {
                if (ApprovedBundledModules.IsApproved(dllPath))
                    _logger.LogInformation("[DllUnloadEngine] Approved bundled module left in place (SHA-256 + Microsoft signature match): {Path}", dllPath);
                return result;
            }

            try
            {
                var fileName = Path.GetFileName(dllPath);
                var dir = Path.GetDirectoryName(dllPath) ?? "";

                var hosts = FindProcessIdsFromDirectory(dir);
                foreach (var pid in hosts)
                {
                    var r = await ScanProcessAsync(pid, "", allowRemediateOnProvenLoad: true);
                    result.MergeFileOutcomes(r);
                    if (r.Containment != null) result.Containments.Add(r.Containment);
                }

                var alertKey = $"plant:{dllPath.ToLowerInvariant()}";
                if (_alertHistory.ContainsKey(alertKey) && result.Success)
                    return result;

                // A refused quarantine (e.g. a trusted-publisher signed copy that QuarantineManager
                // never removes) used to be retried on every file event for the same path - six
                // identical refusals per file in the 3.9.2 logs. Retry after a backoff instead.
                var failKey = $"plantfail:{dllPath.ToLowerInvariant()}";
                if (_remediationHistory.TryGetValue(failKey, out var lastFail) &&
                    DateTimeOffset.UtcNow - lastFail < FailedQuarantineBackoff)
                    return result;

                _alertHistory[alertKey] = DateTimeOffset.UtcNow;

                if (!TryConsumeRateLimit())
                    return result;

                // A deferred deletion is distinct from a verified quarantine/removal.
                var fileOutcome = await RemediateDroppedDll(dllPath, writerName ?? "", writerPid);
                result.RecordFileOutcome(dllPath, fileOutcome);
                if (fileOutcome == DllFileOutcome.Quarantined)
                    await EmitHijackPlantQuarantinedAsync(dllPath, fileName, dir, writerPid, writerName);
                if (fileOutcome == DllFileOutcome.Failed)
                    _remediationHistory[failKey] = DateTimeOffset.UtcNow;
                if (fileOutcome == DllFileOutcome.Failed || fileOutcome == DllFileOutcome.Deferred)
                    _alertHistory.TryRemove(alertKey, out _);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[DllUnloadEngine] OnSideloadDllDropped failed for {Path}", dllPath);
            }

            return result;
        }

        /// <summary>
        /// COM InprocServer32/Handler payload that failed <see cref="ComHijackEvaluator"/>.
        /// Quarantines the file (including a user-writable non-sideload DLL). Never
        /// deletes the CLSID key.
        /// </summary>
        public Task<DllUnloadResult> OnComServerPlantAsync(string dllPath, int writerPid = 0, string? writerName = null)
            => OnSideloadDllDroppedAsync(dllPath, writerPid, writerName);

        public static bool IsSideloadTargetFileName(string? pathOrName)
        {
            if (string.IsNullOrEmpty(pathOrName)) return false;
            return SideloadTargets.Contains(Path.GetFileName(pathOrName));
        }

        /// <summary>
        /// True when <paramref name="pathOrName"/> is a loadable module by extension
        /// (.dll, .winmd, .ocx, .cpl, .ax, .node, .drv, ...). The engine enumerates and
        /// evaluates every mapped PE regardless of extension; this helper exists so
        /// filename-keyed logic and disk scans are not silently .dll-only.
        /// </summary>
        public static bool IsLoadableModuleFileName(string? pathOrName)
            => ModuleIdentity.IsModuleFileName(pathOrName);

        /// <summary>
        /// True when <paramref name="dllPath"/> is a disk plant that should be
        /// quarantined on sight: a search-order hijack name outside the OS tree,
        /// or a CBS/servicing-stack DLL name outside WinSxS/Windows\servicing
        /// (including a fake cbsapi.dll in System32).
        /// </summary>
        public static bool IsHijackPlantPath(string? dllPath)
        {
            if (string.IsNullOrEmpty(dllPath))
                return false;
            try
            {
                if (IsGnyidaHoneypotPath(dllPath!))
                    return false;

                // Servicing-name plants are hostile even in System32. The real CBS
                // stack is the component store; keep-tree must not spare a fake
                // cbsapi.dll sitting next to kernel32.
                if (ModuleIdentity.IsServicingNameOutsideStore(dllPath))
                    return true;

                if (!IsSideloadTargetFileName(dllPath))
                    return false;

                var dir = Path.GetDirectoryName(dllPath);
                if (string.IsNullOrEmpty(dir) || IsWindowsSystemDirectory(dir))
                    return false;
                if (ModuleIdentity.IsOsServicingPath(dllPath))
                    return false;
                if (ModuleIdentity.IsKeepTree(dllPath) && !ModuleIdentity.IsUserWritableDrop(dllPath))
                    return false;
                // Exact-content exception (SHA-256 + Microsoft signature), e.g. KVRT's bundled dbghelp.
                if (ApprovedBundledModules.IsApproved(dllPath))
                    return false;
                return true;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Filename that FileActivityMonitor must not skip: classic sideload
        /// targets plus CBS/servicing impersonation names.
        /// </summary>
        public static bool IsImmediatePlantFileName(string? pathOrName) =>
            IsSideloadTargetFileName(pathOrName) || ModuleIdentity.IsServicingImpersonationName(pathOrName);

        private static bool IsGnyidaHoneypotPath(string path)
        {
            var n = ModuleIdentity.Normalize(path);
            return n.IndexOf(@"\" + HoneypotDllMonitor.HoneypotSubdir + @"\", StringComparison.Ordinal) >= 0;
        }

        /// <param name="allowRemediateOnProvenLoad">
        /// When true, remediates if process has loaded hostile modules (behavior).
        /// </param>
        /// <param name="forceRemediate">
        /// When true (Tier1 response path), remediate disk plants for this PID even if not yet enumerated as loaded.
        /// </param>
        /// <param name="observedHostileModule">
        /// A module that an ImageLoad event already proved is mapped and that failed identity.
        /// Counts as a proven load even when EnumModules does not return it.
        /// </param>
        private async Task<DllUnloadResult> ScanProcessAsync(
            int processId,
            string processName,
            bool allowRemediateOnProvenLoad,
            bool forceRemediate = false,
            string? observedHostileModule = null,
            IntPtr observedBase = default,
            uint observedSize = 0)
        {
            var result = new DllUnloadResult { ProcessId = processId, ProcessName = processName ?? "" };
            if (processId <= 4) return result;

            try
            {
                long originalCreationTime = WindowsProcessTreeOperations.GetCreationTime(processId);
                var imagePath = SecurityValidation.GetProcessImagePath(processId);
                if (string.IsNullOrEmpty(imagePath)) return result;
                if (SelfPathGuard.IsInstalledNanoAvBinary(imagePath)) return result;

                if (!AlwaysOnPolicies.MayUnloadDllsFrom(processId, imagePath))
                    return result;

                var name = string.IsNullOrEmpty(processName)
                    ? (Path.GetFileNameWithoutExtension(imagePath) ?? "")
                    : processName;
                result.ProcessName = name!;

                // Never touch NTLite / DISM / TrustedInstaller / offline servicing hosts.
                if (IsOsServicingProcess(name!, imagePath))
                    return result;

                if (ProtectedProcessNames.Contains(name!) && IsProtectedPath(imagePath))
                    return result;

                var procDir = Path.GetDirectoryName(imagePath);
                if (ModuleIdentity.IsOsServicingPath(procDir) || ModuleIdentity.IsOsServicingPath(imagePath))
                    return result;

                var cache = ResolvePidCache(_pidModules, processId, originalCreationTime);
                cache.LastSeenUtc = DateTime.UtcNow;

                var hostileDisk = new List<string>();
                if (forceRemediate || !cache.DiskPlantsChecked)
                {
                    hostileDisk = string.IsNullOrEmpty(procDir)
                        ? new List<string>()
                        : FindHostileSideloadDlls(procDir!);
                    cache.DiskPlantsChecked = true;
                }
                var hostileLoaded = new List<(string Path, IntPtr Base, int Size)>();

                if (NativeProcessMemory.CanInspect(processId, imagePath) && !NativeProcessMemory.IsGameWorkload(processId, imagePath))
                {
                    foreach (var mod in NativeProcessMemory.EnumModules(processId))
                    {
                        if (string.IsNullOrEmpty(mod.Path)) continue;
                        if (string.Equals(mod.Path, imagePath, StringComparison.OrdinalIgnoreCase))
                            continue;

                        bool firstSight;
                        lock (cache.Paths)
                            firstSight = cache.Paths.Add(mod.Path);
                        if (!firstSight && !forceRemediate)
                            continue;

                        var verdict = ModuleIdentity.Evaluate(
                            imagePath, mod.Path, IsMicrosoftFamilySigned);
                        if (verdict.Allowed) continue;
                        if (IsReviewOnlyIdentity(verdict))
                        {
                            // Foreign module: unloaded from memory, host not killed, file not quarantined.
                            await UnloadForeignModuleAsync(processId, name!, mod.Path, mod.Base, (uint)Math.Max(0, mod.Size))
                                .ConfigureAwait(false);
                            continue;
                        }
                        if (IsSelfExtractedInstallerModule(verdict, processId, imagePath, mod.Path))
                        {
                            await EmitSelfExtractedReviewAsync(processId, name!, mod.Path).ConfigureAwait(false);
                            continue;
                        }

                        hostileLoaded.Add((mod.Path, mod.Base, mod.Size));
                    }
                }

                if (!string.IsNullOrEmpty(observedHostileModule) &&
                    !hostileLoaded.Any(h => string.Equals(h.Path, observedHostileModule, StringComparison.OrdinalIgnoreCase)))
                {
                    // ETW ImageLoad supplies the mapped base even before the loader lists the module.
                    hostileLoaded.Add((observedHostileModule!, observedBase,
                        (int)Math.Min(observedSize, (uint)int.MaxValue)));
                }

                // Proven malicious behavior: process loaded hostile DLL(s)
                bool provenLoad = hostileLoaded.Count > 0;

                // Disk plant not yet mapped: quarantine the file so the loader cannot
                // bind it. Do not kill the host (0.5.3).
                if (!provenLoad && hostileDisk.Count > 0 && !forceRemediate)
                {
                    result.DetectedDlls.AddRange(hostileDisk);
                    foreach (var plant in hostileDisk)
                    {
                        if (!IsHijackPlantPath(plant)) continue;
                        var rkey = $"diskq:{plant.ToLowerInvariant()}";
                        if (_remediationHistory.ContainsKey(rkey)) continue;
                        if (!TryConsumeRateLimit()) break;
                        // Record history only on actual success, so a failed/refused quarantine
                        // is retried on the next scan instead of being marked permanently handled.
                        var fileOutcome = await RemediateDroppedDll(plant, name!, processId);
                        result.RecordFileOutcome(plant, fileOutcome);
                        if (fileOutcome == DllFileOutcome.Quarantined || fileOutcome == DllFileOutcome.AlreadyAbsent)
                            _remediationHistory[rkey] = DateTimeOffset.UtcNow;
                    }

                    if (result.QuarantinedDlls.Count > 0)
                    {
                        await EmitHijackPlantQuarantinedAsync(
                            result.QuarantinedDlls[0],
                            Path.GetFileName(result.QuarantinedDlls[0]),
                            procDir ?? "",
                            processId,
                            name);
                    }

                    return result;
                }

                if (!provenLoad && !forceRemediate)
                    return result;

                // Proven: remediate (contain process tree -> quarantine hostile DLL on disk)
                if (!allowRemediateOnProvenLoad && !forceRemediate)
                    return result;

                var pathsToQuarantine = hostileLoaded.Select(h => h.Path)
                    .Concat(forceRemediate ? hostileDisk : Array.Empty<string>())
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();

                if (pathsToQuarantine.Count == 0 && provenLoad)
                    pathsToQuarantine = hostileLoaded.Select(h => h.Path).ToList();

                if (pathsToQuarantine.Count == 0) return result;

                result.DetectedDlls.AddRange(pathsToQuarantine);

                // Primary response: unload every hostile mapped module from memory (FreeLibrary APC,
                // execute-strip fallback). The host survives when every module is verified gone or
                // neutered; it is terminated only when an unload cannot be verified.
                bool allUnloaded = hostileLoaded.Count > 0;
                foreach (var (modPath, modBase, modSize) in hostileLoaded)
                {
                    var outcome = NativeProcessMemory.ModuleUnloadOutcome.NotAttempted;
                    IntPtr baseToUnload = modBase != IntPtr.Zero ? modBase : FindModuleBase(processId, modPath);
                    if (baseToUnload != IntPtr.Zero)
                        outcome = await NativeProcessMemory.TryUnloadModuleAsync(processId, baseToUnload, modSize)
                            .ConfigureAwait(false);
                    result.RecordUnloadOutcome(modPath, outcome);
                    if (outcome != NativeProcessMemory.ModuleUnloadOutcome.Unloaded &&
                        outcome != NativeProcessMemory.ModuleUnloadOutcome.Neutered)
                        allUnloaded = false;
                }

                if (!allUnloaded || forceRemediate)
                    result.Containment = HardeningModule.SafeKillProcessTree(processId, originalCreationTime);
                // A refused/failed protected-process kill must never fall back to an unchecked kill.
                foreach (var dllPath in pathsToQuarantine)
                {
                    if (!TryConsumeRateLimit())
                    {
                        result.RecordFileOutcome(dllPath, DllFileOutcome.Failed);
                        continue;
                    }
                    var outcome = await RemediateDroppedDll(dllPath, name!, processId);
                    result.RecordFileOutcome(dllPath, outcome);
                    if (outcome == DllFileOutcome.Quarantined || outcome == DllFileOutcome.AlreadyAbsent)
                        _remediationHistory[$"{processId}:{dllPath.ToLowerInvariant()}"] = DateTimeOffset.UtcNow;
                }

                if (result.Success)
                    _logger.LogInformation("[DllUnloadEngine] PID {Pid}: {Containment}", processId, result.ContainmentSummary);
                else
                    _logger.LogWarning("[DllUnloadEngine] PID {Pid}: {Containment}", processId, result.ContainmentSummary);

                // Always publish the attempted outcome, including refusals and partial failures.
                // The observed hostile module list is distinct from verified disk remediation.
                await _detectionEngine.EmitAsync(new DetectionEvent
                {
                    RecordedExecution = result.CreateExecutionReceipt(),
                    RuleName = !result.Success ? "DLL Injection: Foreign Module Containment Incomplete"
                        : result.Containment == null ? "DLL Injection: Foreign Module Unloaded"
                        : "DLL Injection: Foreign Module Remediated",
                    Evidence = $"Process '{name}' (PID {processId}) loaded hostile DLL(s): " +
                               string.Join(", ", result.DetectedDlls) + ". " + result.ContainmentSummary,
                    Reasoning = "A mapped module failed path+signer identity. " +
                                "It was unloaded from memory first (FreeLibrary APC, execute-strip fallback); the process tree " +
                                "was terminated only if an unload could not be verified. Disk quarantine was attempted independently; " +
                                "reported outcomes describe verified effects, not inferred success (T1055 / T1574.001).",
                    Confidence = 0.95,
                    Tier = DetectionTier.Tier1Behavioral,
                    AuthorizedResponse = ResponseAction.LogOnly, // outcome report, not another action request
                    ProcessName = name!,
                    ProcessId = processId,
                    SignalType = SignalType.ProcessInjection,
                    Metadata = result.CreateContainmentMetadata(imagePath!)
                });

                return result;
            }
            catch (Exception ex)
            {
                // Warning, not Debug: a failed scan must not look like a clean one in normal logs.
                _logger.LogWarning(ex, "[DllUnloadEngine] ScanProcess failed for PID {Pid}", processId);
                return result;
            }
        }

        /// <summary>Base address of <paramref name="modulePath"/> in <paramref name="processId"/>, or zero.</summary>
        private static IntPtr FindModuleBase(int processId, string modulePath)
        {
            foreach (var mod in NativeProcessMemory.EnumModules(processId))
                if (string.Equals(mod.Path, modulePath, StringComparison.OrdinalIgnoreCase))
                    return mod.Base;
            return IntPtr.Zero;
        }

        /// <summary>
        /// Foreign-path module with unverified publisher (not a writable drop or sideload plant):
        /// unloaded from memory the moment it is seen. The host is never killed and the file is never
        /// quarantined on this verdict (3.4.6: location alone does not prove an attack on disk).
        /// When the unload cannot be done or verified, the Tier2 review event is emitted instead.
        /// </summary>
        private async Task UnloadForeignModuleAsync(int pid, string name, string path, IntPtr moduleBase, uint size)
        {
            string? imagePath = SecurityValidation.GetProcessImagePath(pid);
            bool mayMutate = !string.IsNullOrEmpty(imagePath) &&
                             AlwaysOnPolicies.MayUnloadDllsFrom(pid, imagePath) &&
                             !IsOsServicingProcess(name, imagePath) &&
                             !(ProtectedProcessNames.Contains(name) && IsProtectedPath(imagePath));
            var outcome = NativeProcessMemory.ModuleUnloadOutcome.NotAttempted;
            if (mayMutate && TryConsumeRateLimit())
            {
                IntPtr b = moduleBase != IntPtr.Zero ? moduleBase : FindModuleBase(pid, path);
                if (b != IntPtr.Zero)
                    outcome = await NativeProcessMemory.TryUnloadModuleAsync(pid, b, size).ConfigureAwait(false);
            }

            if (outcome != NativeProcessMemory.ModuleUnloadOutcome.Unloaded &&
                outcome != NativeProcessMemory.ModuleUnloadOutcome.Neutered)
            {
                _logger.LogWarning("[DllUnloadEngine] PID {Pid} ({Name}): foreign module {Path} not unloaded ({Outcome})",
                    pid, name, path, outcome);
                await EmitIdentityReviewAsync(pid, name, path).ConfigureAwait(false);
                return;
            }

            _logger.LogInformation("[DllUnloadEngine] PID {Pid} ({Name}): foreign module {Path} {Outcome}",
                pid, name, path, outcome);
            long created = WindowsProcessTreeOperations.GetCreationTime(pid);
            await _detectionEngine.EmitAsync(new DetectionEvent
            {
                RuleName = "DLL Injection: Foreign Module Unloaded",
                Evidence = $"Process '{name}' (PID {pid}) mapped a module from outside its application directory with no " +
                           $"trusted publisher: {path}. Outcome: {outcome} (process left running, file left on disk).",
                Reasoning = "Module identity unload is permanent: a mapped module that fails path+signer identity is removed " +
                            "from memory (FreeLibrary APC; execute-strip if FreeLibrary cannot be verified). T1055.001.",
                Confidence = 0.9,
                Tier = DetectionTier.Tier1Behavioral,
                AuthorizedResponse = ResponseAction.LogOnly, // outcome report; the unload already happened
                ProcessName = name,
                ProcessId = pid,
                SignalType = SignalType.ProcessInjection,
                Metadata = new Dictionary<string, string>
                {
                    ["ModulePath"] = path,
                    ["UnloadOutcome"] = outcome.ToString(),
                    ["Verdict"] = "foreign-path",
                    ["ProcessCreationTime"] = created.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    ["DllUnloadExempt"] = "true",
                    ["PermanentRule"] = "ModuleIdentityUnload",
                    ["AlwaysOnPolicy"] = "DllUnload"
                }
            }).ConfigureAwait(false);
        }

        private async Task EmitHijackPlantQuarantinedAsync(
            string dllPath, string? fileName, string dir, int writerPid, string? writerName)
        {
            bool servicingPlant = ModuleIdentity.IsServicingNameOutsideStore(dllPath);
            var receipt = new ResponseExecutionResult
            {
                ProcessId = writerPid, ProcessName = writerName ?? "unknown",
                RequestedAction = nameof(ResponseAction.Quarantine), EffectiveAction = nameof(ResponseAction.Quarantine),
                CompletedAt = DateTimeOffset.UtcNow, Reason = "Disk plant quarantine verified; no process termination was requested."
            };
            receipt.Add("DllQuarantine", dllPath, ResponseExecutionStatus.Verified, "Vault file and source removal were verified by the DLL executor.");
            await _detectionEngine.EmitAsync(new DetectionEvent
            {
                RecordedExecution = receipt,
                RuleName = servicingPlant
                    ? "Servicing Impersonation: CBS DLL Plant Quarantined"
                    : "DLL Sideloading: Hijack-Name Plant Quarantined",
                Evidence = servicingPlant
                    ? $"Servicing-stack DLL name '{fileName}' at '{dllPath}' is not under WinSxS/Windows\\servicing " +
                      $"(writer='{writerName}' PID {writerPid}). File quarantined; CLSID keys left intact."
                    : $"Hostile sideload-target '{fileName}' written to '{dllPath}' " +
                      $"(writer='{writerName}' PID {writerPid}). File quarantined; no process killed.",
                Reasoning = servicingPlant
                    ? "Component Based Servicing DLLs (cbsapi/cbscore/cbsmsg) live in the component store. " +
                      "A copy in System32, Temp, AppData, or anywhere else is a plant used for COM hijack / " +
                      "servicing impersonation. Quarantine the file; never delete the COM class."
                    : "Search-order hijack: a local dbghelp/version/winmm copy is loaded " +
                      "before System32, including a real Microsoft-signed copy. Quarantining " +
                      "the file (not the host) is the prevention; a host that already mapped it is contained.",
                Confidence = 0.90,
                Tier = DetectionTier.Tier1Behavioral,
                AuthorizedResponse = ResponseAction.LogOnly,
                ProcessName = writerName ?? "unknown",
                ProcessId = writerPid,
                SignalType = SignalType.ProcessInjection,
                Metadata = new Dictionary<string, string>
                {
                    ["DllPath"] = dllPath,
                    ["Directory"] = dir,
                    ["Phase"] = "Remediate",
                    ["DllUnloadExempt"] = "true",
                    ["PermanentRule"] = "ModuleIdentityUnload",
                    ["AlwaysOnPolicy"] = "DllUnload"
                }
            });
        }

        private List<string> FindHostileSideloadDlls(string directory)
        {
            var found = new List<string>();
            try
            {
                foreach (var target in SideloadTargets)
                {
                    var path = Path.Combine(directory, target);
                    if (File.Exists(path) && IsHostileSideloadDll(path))
                        found.Add(path);
                }
                foreach (var target in ModuleIdentity.ServicingStackDllNames)
                {
                    var path = Path.Combine(directory, target);
                    if (File.Exists(path) && IsHijackPlantPath(path) && !found.Contains(path))
                        found.Add(path);
                }
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[DllUnloadEngine] FindHostileSideloadDlls failed"); }
            return found;
        }

        private bool IsHostileSideloadDll(string dllPath) => IsHijackPlantPath(dllPath);

        private bool IsMicrosoftFamilySigned(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            if (!_signerTrust.IsSignedFile(path)) return false;
            var signer = _signerTrust.GetSignerName(path) ?? "";
            return MicrosoftPublisher.IsMicrosoftCommonName(signer);
        }

        private List<int> FindProcessIdsFromDirectory(string directory)
        {
            var list = new List<int>();
            try
            {
                foreach (var proc in Process.GetProcesses())
                {
                    try
                    {
                        if (proc.Id <= 4) continue;
                        var path = SecurityValidation.GetProcessImagePath(proc.Id);
                        if (string.IsNullOrEmpty(path)) continue;
                        if (AlwaysOnPolicies.IsProtectedGamePath(path)) continue;
                        var pDir = Path.GetDirectoryName(path);
                        if (string.IsNullOrEmpty(pDir)) continue;
                        if (!pDir.TrimEnd('\\').Equals(directory.TrimEnd('\\')))
                            continue;
                        list.Add(proc.Id);
                    }
                    catch (Exception ex) { _logger.LogDebug(ex, "[DllUnloadEngine] FindProcessIdsFromDirectory failed"); }
                    finally { proc.Dispose(); }
                }
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[DllUnloadEngine] FindProcessIdsFromDirectory failed"); }
            return list;
        }

        /// <summary>
        /// Quarantines a hostile DLL and reports whether the ORIGINAL was actually removed.
        /// Returns true only when quarantine succeeded (vault written AND the source file is
        /// gone now or guaranteed to be deleted on reboot). Returns false when quarantine was
        /// refused or failed - the caller must NOT then claim the file was neutralized.
        ///
        /// This closes the "quarantined the same DLL again" bug: the previous code logged
        /// "Quarantined" unconditionally and ignored the return value, so a locked/mapped DLL
        /// (which cannot be deleted in place) survived on disk while Gnyida reported success -
        /// and was re-detected on the next scan / install as if nothing had happened.
        /// </summary>
        private async Task<DllFileOutcome> RemediateDroppedDll(string dllPath, string processName, int processId)
        {
            try
            {
                await Task.Delay(150);
                if (IsFileAbsent(dllPath))
                {
                    // Already gone (e.g. removed by a prior remediation) - nothing to do.
                    return DllFileOutcome.AlreadyAbsent;
                }

                // hardenedRemoval: this engine remediates DLLs that are mapped into a live
                // process - exactly the delete-locked case this method's summary describes. Kill
                // the holders and seize ownership so the original leaves disk now, instead of the
                // old retry-then-reboot path that let a mapped DLL survive and be re-detected.
                var vaultPath = await _quarantineManager.QuarantineFileAtomicAsync(
                    dllPath, forceQuarantineSigned: true, hardenedRemoval: true);

                if (vaultPath == null || !File.Exists(vaultPath))
                {
                    // QuarantineManager refused (OS-critical path, size cap, or verification
                    // error). The file is UNTOUCHED - do not pretend it was quarantined.
                    _logger.LogWarning(
                        "[DllUnloadEngine] Quarantine REFUSED for '{Dll}' (host {Name} PID {Pid}) - file left on disk",
                        dllPath, processName, processId);
                    return DllFileOutcome.Failed;
                }

                // No zero-byte Hidden|System stub after quarantine - that pattern scores as
                // wiper/ransom agent behavior (Alyac MSIL.Ransom.Agent). Re-drops are caught
                // by FileActivityMonitor; sideload names must not be re-planted either
                // (search order would bind the stub instead of System32).

                if (!IsFileAbsent(dllPath))
                {
                    // Vault copy exists and a delete-on-reboot is scheduled, but the original
                    // is still on disk until the next boot because a process still maps it.
                    // Report this honestly instead of claiming it is already gone.
                    _logger.LogWarning(
                        "[DllUnloadEngine] Vault copy created for '{Dll}' (host {Name} PID {Pid}) - source still present; disk containment deferred",
                        dllPath, processName, processId);
                    return DllFileOutcome.Deferred;
                }
                else
                {
                    _logger.LogInformation(
                        "[DllUnloadEngine] Quarantined '{Dll}' (host {Name} PID {Pid}) - original removed",
                        dllPath, processName, processId);
                }

                return DllFileOutcome.Quarantined;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "[DllUnloadEngine] Failed to quarantine '{Dll}'", dllPath);
                return DllFileOutcome.Failed;
            }
        }

        private static bool IsFileAbsent(string path)
        {
            try { File.GetAttributes(path); return false; }
            catch (FileNotFoundException) { return true; }
            catch (DirectoryNotFoundException) { return true; }
            // Access/IO failures propagate to the failed outcome, never masquerade as absence.
        }

        private bool TryConsumeRateLimit()
        {
            lock (_rateLock)
            {
                var now = DateTimeOffset.UtcNow;
                if ((now - _minuteStart).TotalMinutes >= 1)
                {
                    _minuteStart = now;
                    _remediationsThisMinute = 0;
                }
                if (_remediationsThisMinute >= MaxRemediationsPerMinute) return false;
                _remediationsThisMinute++;
                return true;
            }
        }

        private static readonly TimeSpan PruneInterval = TimeSpan.FromSeconds(30);
        private DateTime _lastPruneUtc = DateTime.MinValue;

        /// <summary>
        /// Drops caches whose process has exited or whose PID now belongs to another process.
        /// A live process keeps its cache however long it is idle. Dropping it on idle time
        /// (the old 3-minute rule) re-created it on the next load with a fresh startup window,
        /// so late loads were treated as startup modules and every module was re-verified.
        /// Entries with an unknown creation time fall back to the 3-minute idle rule.
        /// </summary>
        internal void PruneStalePidCaches()
        {
            var now = DateTime.UtcNow;
            if (now - _lastPruneUtc < PruneInterval) return;
            _lastPruneUtc = now;

            var idleCutoff = now.AddMinutes(-3);
            foreach (var kv in _pidModules)
            {
                // Remove only this exact entry: a concurrent ResolvePidCache may have replaced it.
                if (IsCacheStale(kv.Value, TryGetCreationTime(kv.Key), idleCutoff))
                    ((ICollection<KeyValuePair<int, PidModuleCache>>)_pidModules).Remove(kv);
            }
        }

        internal static bool IsCacheStale(PidModuleCache cache, long currentCreationTime, DateTime idleCutoffUtc)
        {
            if (cache.CreationTime == 0)
                return cache.LastSeenUtc < idleCutoffUtc;
            // 0 = process gone (open failed); any other mismatch = PID reused.
            return currentCreationTime != cache.CreationTime;
        }

        public void Dispose()
        {
            var cutoff = DateTimeOffset.UtcNow.AddHours(-1);
            foreach (var kv in _alertHistory)
                if (kv.Value < cutoff) _alertHistory.TryRemove(kv.Key, out _);
            foreach (var kv in _remediationHistory)
                if (kv.Value < cutoff) _remediationHistory.TryRemove(kv.Key, out _);
            _pidModules.Clear();
        }

        private const int MaxPathsPerPid = 8192;

        /// <summary>
        /// Returns the module cache for this process instance. Windows reuses PIDs quickly and
        /// entries live up to 3 minutes (<see cref="PruneStalePidCaches"/>), so a cache keyed by
        /// PID alone let a new process inherit the previous owner's state: modules already marked
        /// seen were never identity-checked, the disk-plant check was skipped, and the startup
        /// window had already elapsed. The entry is bound to the process creation time and is
        /// replaced when the PID now belongs to a different process.
        /// A creation time of 0 means "unknown" and only matches another unknown read.
        /// </summary>
        internal static PidModuleCache ResolvePidCache(
            ConcurrentDictionary<int, PidModuleCache> map, int processId, long creationTime)
        {
            while (true)
            {
                var existing = map.GetOrAdd(processId, _ => new PidModuleCache(creationTime));
                if (existing.CreationTime == creationTime)
                    return existing;
                var fresh = new PidModuleCache(creationTime);
                if (map.TryUpdate(processId, fresh, existing))
                    return fresh;
                // Another thread replaced the entry first; re-read and compare again.
            }
        }

        private static long TryGetCreationTime(int processId)
        {
            try { return WindowsProcessTreeOperations.GetCreationTime(processId); }
            catch { return 0; }
        }

        internal sealed class PidModuleCache
        {
            public PidModuleCache(long creationTime) => CreationTime = creationTime;

            /// <summary>Process creation time (FILETIME) of the instance this cache belongs to.</summary>
            public readonly long CreationTime;

            public readonly HashSet<string> Paths = new(StringComparer.OrdinalIgnoreCase);
            public DateTime LastSeenUtc;
            public bool DiskPlantsChecked;

            // v2.7.3: Per-process module-provenance baseline for the "unexpected late load"
            // detector. A process establishes its normal module set during a short startup
            // window; a module that appears AFTER that window and is not part of the expected
            // set is treated as a late load. This closes the "malicious DLL that harms locally
            // without ever phoning home" gap: a late, anomalous load becomes a Tier2 weighted
            // contributor that only escalates when it chains with a local-harm behavioral act.
            //
            // FirstSeenUtc is when this PID was first observed loading a module (proxy for
            // process start on the ETW path). The startup window is FirstSeenUtc + StartupWindow.
            public DateTime FirstSeenUtc = DateTime.UtcNow;

            // Modules observed during the startup window - the "expected" set for this process.
            // A late load whose path is in this set is a normal re-load, not an anomaly.
            public readonly HashSet<string> StartupModules = new(StringComparer.OrdinalIgnoreCase);

            // Dedup: PIDs already flagged for a late-load anomaly, so a single process cannot
            // spam the correlation buffer with the same weak signal.
            public bool LateLoadFlagged;

            // The startup window after which a first-sight module counts as a "late" load.
            // Kept short but generous enough to cover normal lazy/deferred loading at launch.
            public static readonly TimeSpan StartupWindow = TimeSpan.FromSeconds(20);

            public bool InStartupWindow => (DateTime.UtcNow - FirstSeenUtc) < StartupWindow;
        }

        private static bool IsWindowsSystemDirectory(string directory)
        {
            var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            var lower = directory.ToLowerInvariant();
            return lower.StartsWith((win + @"\system32").ToLowerInvariant(), StringComparison.Ordinal) ||
                   lower.StartsWith((win + @"\syswow64").ToLowerInvariant(), StringComparison.Ordinal) ||
                   lower.StartsWith((win + @"\winsxs").ToLowerInvariant(), StringComparison.Ordinal) ||
                   lower.StartsWith((win + @"\servicing").ToLowerInvariant(), StringComparison.Ordinal);
        }

        /// <summary>
        /// Install locations where a <see cref="ProtectedProcessNames"/> host is genuine.
        /// Case-insensitive and drive-independent: the old ordinal "C:\Windows\" check missed
        /// other casings and system drives, and "\Gnyida" anywhere in a path (for example a
        /// user folder) counted as protected.
        /// </summary>
        internal static bool IsProtectedPath(string? path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            static bool Under(string p, string? root) =>
                !string.IsNullOrEmpty(root) &&
                p.StartsWith(root!.TrimEnd('\\') + @"\", StringComparison.OrdinalIgnoreCase);

            return Under(path!, Environment.GetFolderPath(Environment.SpecialFolder.Windows)) ||
                   Under(path!, Environment.GetEnvironmentVariable("ProgramFiles")) ||
                   Under(path!, Environment.GetEnvironmentVariable("ProgramFiles(x86)")) ||
                   Under(path!, Environment.GetEnvironmentVariable("ProgramW6432")) ||
                   path!.IndexOf(@"\AppData\Local\Google\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   path.IndexOf(@"\AppData\Local\Microsoft\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   path.IndexOf(@"\AppData\Local\Programs\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   SelfPathGuard.IsGnyidaSelfBinary(path);
        }
    }

}
