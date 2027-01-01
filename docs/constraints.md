# Engineering rules and release checks

These are requirements for changes. They do not prove that every implementation meets them. The [capability and threat review](CAPABILITY_MATRIX.md) describes what users can reasonably rely on. The full historical constraints, with the component-specific exceptions and rationale, are restored at the end of this file ("Full historical constraints"); where they conflict with the rules above, the rules above win. The "Known deviations" section lists where the current code does not meet these rules. This summary grants no additional response authority.

## Architecture

- Keep endpoint binaries on Windows x64, .NET Framework 4.8 and documented user-mode APIs. No kernel driver, direct syscall, self-hiding, replication or undeclared persistence. Only explicitly installed services and authorized scheduled work may survive restart.
- Put monitor types in Core and register monitors through their priority group with start delay and restart policy. Keep heavy I/O, subprocesses and enumeration out of critical startup. Inject service dependencies and avoid mutable global state.
- The service owns privileged response. The interactive Agent cannot disable it. Keep the WinForms message pump free of asynchronous continuations, blocking work, toast and balloon calls. Run background work off the UI thread.
- Authenticate loopback clients, validate host and origin, and check CSRF protection for changes. A Referer is never a credential. Never put secrets into an unauthenticated page.
- Serialize JSON with System.Text.Json. Use fixed operations and typed arguments across process boundaries. Never build shell commands from untrusted input. Validate external output, bound execution time and request only necessary handle rights.
- Propagate cancellation, dispose resources during shutdown and log failures. Isolate unavailable providers so the host can continue with explicitly reduced coverage. Rate-limit critical Event Log entries, rotate local JSONL and deduplicate observations.

## Detection and response

1. Tier2 always produces LogOnly, including with active response enabled. Never turn repeated weak hints into response authority. Cast, UI, installer, redistributable, module-count and outbound-list noise cannot supply a terminal outcome.
2. Authorized Tier1 behavior acts immediately. Apply the relevant confidence, terminal-family, identity, lifetime, critical-process and action-specific checks. Names, file paths, hashes and scores alone cannot authorize killing a process. Preserve explicit already-remediated Tier1 log-only records.
3. Record actions before execution. Distinguish attempted, refused, partial, failed and verified outcomes. Preserve confirmed-chain evidence packs and report collection failures. Do not promise attribution to a person or a remote device.
4. Keep module identity and memory defenses active. Validate trusted paths, verified signatures or host provenance. Never trust a writable folder name, a familiar filename or a game label. Never unload protected Windows or servicing components. Unverified identity alone warrants review. Keep explicit drop, sideload, unload and quarantine policies separate. A handle-safety exception is not a trust grant.
5. Keep file-arrival observations metadata-only except for read-only YARA-X inspection of new files and rename destinations on local fixed drives after at least three seconds of stable size and write time. Skip incomplete downloads, preserve servicing, game and installer exclusions, bound retries and workload, and never walk volumes to backfill events. Arrival matches are Tier2 LogOnly and must never feed scoring, correlation, reputation, quarantine or any response. Do not re-enable unattended content scanning through old configuration. Use compatible file sharing for live inspection, including delete sharing, subject to existing evidence and containment locks. Store verdicts centrally. No adjacent verdict files.
6. Treat missing reputation as unknown. Keep lookup requests bounded, hash-only and separate from authorization. No automatic outbound threat reporting. Inventory differences, replay outputs and incident grouping cannot grant response authority.
7. Keep optional auxiliary actions inside their existing limits. Never run them on Tier2, self, protected processes or ransomware responses. They cannot delay or veto authorized containment. Preserve audit, scope, isolation and time limits. Do not place decoy DLLs next to product executables.
8. Active remote DLL ejection. On a proven-hostile module mapped into a live host, the engine may remove the module in place by calling the host's own FreeLibrary through a remote thread (`RemoteModuleEjector`), so the host keeps running and the loaded module is actually gone rather than only quarantined on disk. The FreeLibrary address is resolved from the loaded kernel32 export table and the remote-thread creator API name comes from the compressed indicator catalog invoked through a delegate - no plaintext injection-API import, no GetProcAddress, so the shipped library carries no injector signature. Success is verified (thread exit code + module re-enumeration) and fails closed: a module not verifiably ejected stays recorded as an unverified unload, never reported as removed. NEVER ejects an OS-core module (ntdll/kernel32/CLR/...), a game/anti-cheat host, or a cross-bitness (WOW64) target, so point 4's "never unload protected Windows or servicing components" still holds. The DLL file is quarantined regardless so it cannot be re-mapped.

## Host configuration

- Mandatory product hardening runs through privileged components. Preserve unrelated policy and report conflicts. Do not change Defender exclusions or ASR rules. Maintain inbound-only product rules, loopback access and existing outbound policy.
- Keep Script Kiddie Shield and password rotation opt-in. The shipped template must not weaken password length, complexity, history, auditing or FIPS. Only an explicit rotation installation can use the recorded minimum-length exception. Restore the prior setting on failure or uninstall unless an administrator subsequently changed it.
- Treat VPN adapters as context. Do not manage a VPN, trust client logs or use tunnel routes as evidence of LAN interception. Keep broad network lockdown separate from ordinary observations. Preserve owner-created IPsec policy during uninstall.
- Certificate names and missing markers cannot justify removal. Require explicit fingerprint policy. Respect the narrow duplicate cleanup rule for exact live machine distrust matches.
- DNS changes require administrator authority, a fresh preview, a durable protected snapshot and audit acceptance. Restrict reconciliation to previously verified policy. Verify native state and cache flushing, and preserve the original rollback target.
- Keep scheduled document recovery in the user session. Preserve consent, existing versions and original documents. Verify the complete version before writing to a new review folder. Keep the vault outside installer cleanup.

## Build and test

Use Windows, PowerShell, .NET SDK 10 and Inno Setup 7 for packaging. From the repository root run the commands below. They are a subset of CI: `.github/workflows/build.yml` also runs the Worker tests, the security-template, firewall-policy and release-artifact tests and the Windows lifecycle and smoke jobs. `tests/OutboundPolicy.Tests.ps1` is not run by CI; run it by hand when changing outbound policy.

```powershell
dotnet build Gnyida.sln -c Release -warnaserror
dotnet test tests/Gnyida.Tests -c Release --no-build
dotnet test tests/Gnyida.PortableAudit.Tests -c Release
node --test tests/dashboard-response.test.cjs
./tests/FieldTools.Tests.ps1
./tests/InstallerLifecycle.Tests.ps1
./tools/validation/CheckDocs.ps1
./tools/validation/Quality.ps1 -OutputDirectory ./TestResults/Current
```

Test both positive findings and benign lookalikes. Each rule needs a tier assertion. Verify Tier2 with active response enabled. Use mockable composite tests and keep unit tests independent of administrator rights, network availability and existing machine state. Run native policy, installation and recovery fixtures only on disposable Windows runners.

Quality.ps1 accepts a separate previous report directory with `-Previous`. Compare identical fixture fingerprints. Its wall time includes process startup. CPU and memory are sampled every 20 ms. These are replay costs, not live endpoint benchmarks.

## Release

Preview the next version with `installer/release.ps1 -DryRun`. Use the release script for version changes. Maintain the matching changelog heading. On main, Build & Test gates the automated Release workflow. Check the actual run, the files scanned by Defender and the published hashes. Existing releases are immutable. Never infer signing from a successful build.
## Known deviations (4.6.1 audit)
Measured in the source on 2027-01-01 (4.6.1). These are real gaps, not exceptions granted by policy. Fix them when touching the code; do not add new ones.
- **Silent or generic exception handling.** 102 bare `catch { return <default>; }` blocks in `src/` return a fail-closed default without logging, and `src/Gnyida.PolicyHost/EmergencyGateway.cs` has a bare `catch { }`. The 3.9.1 note that about 750 empty catches were fixed is true for empty blocks, but this form remains.
- **Uncancellable sleeps.** 11 `Thread.Sleep(` calls remain in `src/` (for example `Gnyida.Agent/Program.cs` restart cooldown, `WebView2Installer.cs`, `InstallBootstrap.cs`, `PageFaultDiag.cs`).
- **Static mutable state.** 9 static `ConcurrentDictionary` fields, including `ResponsePolicy` chain-confirmation buffers (`PidBuffers`, `RootBuffers`), and a formerly public mutable set. In 4.6.2 the terminal family list is read-only and its lookup is private.
- **Cancellation.** 4.6.2 adds pre-dispatch cancellation to the response entry point. The compatibility overload uses CancellationToken.None. In-flight actions retain their receipts.
- **JSON reading.** `Gnyida.PolicyHost/EmergencyDirectory.cs` reads JSON with `JavaScriptSerializer` instead of `System.Text.Json` (reading only; no string-built JSON was found).
- **Memory acceptance.** The 3.7.8 leak fix is in place with regression tests (`DualLaneWaitTests`), but the 24-hour running-service acceptance check recorded in that release has no recorded result.
## Full historical constraints (restored from git 0e9b168, as of 4.3.x)
Kept for the component-specific rules and rationale. Statements about defaults or components may be out of date; `CHANGELOG.md` records later changes.
### Gnyida - Constraints

The optional ScriptKiddieShield policy applies to administrators and blocks
listed script types under Windows and Program Files. This can interrupt
installers and maintenance. Registry rules cover supported launch paths;
interpreter monitoring is best-effort and cannot guarantee blocking in-memory
or extensionless scripts.

**Version: 3.6.6**

3.4.5 scope, explicitly authorized by the owner: Gnyida is online-capable; the Service may perform fixed HTTPS hash-only reputation requests. Inbound-only image rules cover Service/Guard and Agent; old outbound self-blocks are removed. Outbound threat reporting remains removed. NanoAV coverage follows Gnyida policy; its archived independent engine is no longer packaged or executed. An exact current malware-feed match may authorize the separately compiled, audited, bounded pinned-file containment policy, never a process kill or a Tier2 response. See [integration limits](CAPABILITY_MATRIX.md).

3.5.4 scope, explicitly authorized by the owner: `GnyidaAutoRotate` is an opt-in installer task, unchecked by default. When enabled for the account running setup, it blanks that account's password at each boot, sets a random password the moment the account signs in, and again every ten minutes while it is signed in. Uninstall restores a blank password. This is a deliberate exception to the 2.7.6 prohibition on password and auto-logon changes. It stores no password and uses no auto-logon. Its scheduled tasks survive reboots only because the user opted in during setup. It is userland and uses no kernel driver or syscall. Known consequences, recorded in THREAT_MODEL (Threat model section of [design.md](design.md)): the console accepts an empty password from boot until the account's first sign-in, which triggers the first rotation; DPAPI-protected data may become unreadable; a locked session may not unlock until restart; services and tasks that use the account password stop working. The 2.7.6 `RemoteLogonHardeningGuard` still never touches passwords; this exception applies only to the opt-in tool.

3.7.1 scope of that exception (owner decision): the machine-wide password policy is never weakened by default. The shipped `GSecurity.inf` must not set `MinimumPasswordLength`, `PasswordComplexity` or `PasswordHistorySize` to 0, nor force FIPS off (`SecurityTemplate.Tests.ps1` enforces this). Only an opted-in `GnyidaAutoRotate` install may lower the local minimum password length to 0, recording the original. Uninstall and failed install restore it unless an administrator has changed it since.

Approved DNS profile reconciliation may run automatically from a protected verified administrator transaction. Preserve its original rollback state and verify new state before claiming success. Unapproved DNS, route and IPsec changes do not establish a trusted repair target.

---

#### Hard Rules " Never Violate

| Constraint | Rationale |
|-----------|-----------|
| No kernel drivers | Keeps the tool transparent, safe, and installable without admin trust |
| No direct syscalls | Maintains standard Windows API contract; no bypass of security boundaries |
| No persistence mechanisms | The tool must not survive reboots unless the user explicitly installs it as a service |
| No self-hiding behavior | Must be visible in process list, task manager, and event logs |
| No string-built JSON | All JSON output via `System.Text.Json` serialization only " no concatenation |
| No `Thread.Sleep` without cancellation | All waits must respect `CancellationToken` |
| No static mutable state | All shared state via `ConcurrentDictionary`, `Channel<T>`, or `SemaphoreSlim` |
| System-tool boundary | No `Process.Start("cmd.exe", ...)` for detection/response logic. Local/GPO firewall management uses fixed embedded NetSecurity code via absolute native Windows PowerShell, encoded bootstrap and JSON request data; execution and output are bounded. |
| Tier2 can never trigger action | Enforced unconditionally in `AdvancedResponseEngine.HandleAsync` " no exceptions, no config override |
| Immediate authorized Tier1 response | `ActiveResponse` is always armed. High-confidence Tier1 kill-grade signals may authorize response without waiting for a second signal. Tier2 always remains LogOnly; action-specific protections and budgets still apply. |
| Tier1 = kill-grade only | `ResponsePolicy.ApplyTierLaw`: Tier1 only for high-confidence (>=`MinTier1Confidence`, default 0.85) token theft / cred dump / reverse shell / C2, or multi-signal composites that prove those. **Exception:** `DLL Injection: Foreign Module Unloaded` is permanent Tier1 LogOnly (already unloaded; never demote, never kill-promote). All other monitor signals are Tier2 + LogOnly observe fuel. Critical score alone must not promote noise to Tier1. |
| DirectX / redist = Tier2 observe only | Steam DirectX, VC++, GPU redistributables may emit **1-2 Tier2** signals (e.g. System32 write). They must **never** be Tier1, never chain-seed, never composite legs (`IsBenignInstallerNoise` / `IsNonCorrelatingObserveNoise`). |
| Certificate trust mutations | Explicit thumbprint distrust authorizes blocking and associated file actions. Exact live machine Disallowed matches permit duplicate Root/CA removal only. Missing AuthRoot/OS markers and certificate names never authorize removal. |
| Weak observe seeds never chain-nuke (v1.9.3) | Cast observe, module-count growth, screen/UX heuristics, outbound-whitelist noise (`IsWeakObserveSeed` / `IsPureUxObserveNoise`) never classify as terminal and never fill the PID chain buffer. Pure UX also skips composites. Attack-adjacent weak signals (SeImpersonate, PPID) may still feed composites but not alone complete a chain nuke. Terminal chain legs require conf >= `MinTier1Confidence`. |
| Chain-confirmed packs always (v1.9.3) | When a chain-confirmed nuke fires, `AutoIncidentReporter` MUST write a sealed evidence pack. Do not drop packs because the seed rule had low confidence or local-only kill flags. |
| Digital coercion toolkit = host tools only (v1.9.4) | Defend remote-control, stalkerware, session-theft, exfil toolkits used in online harassment/sexual coercion. NEVER claim chat moderation, offender identity, or offline sexual assault detection. Marketing and packs must stay technical. |
| Graceful degradation on barebone Windows (v1.9.5) | Optional features (Windows Event Log, ETW, custom channels) MUST fail soft: disable permanently for the process after hard failure, keep JSONL + core detection, never throw out of response/pack/service paths. Prefer Application log over custom Event Log channels. |
| Windows Event Log = critical only (v1.9.5) | When Event Log is available, write lifecycle + chain response + pack + heartbeat only. Never flood with Tier2 observe. Rate-limit writes. |
| Installer and Defender policy coexistence | Gnyida must not write, repair, remove, or rely on Defender ASR rules or exclusions. ASR policy may be managed by the machine administrator; registry edits risk overriding local or enterprise policy. Installer extraction and execution from the normal Windows temporary directory must remain compatible. |
| **HARDENING IS ALWAYS-ON (v2.5.5)** | Gnyida-owned IPSec, RPC/DCOM firewall, remote session guard, registry, credential (LSASS PPL, WDigest off), SMB signing, LLMNR suppression, browser, and LGPO hardening run on privileged Service startup; the unprivileged Agent applies self-only process mitigations. SMB/LLMNR settings are applied only for installed Windows services. Defender ASR belongs to Windows administrator policy: Gnyida does not write, repair, remove, or rely on ASR settings, and registry values are not proof of enforcement. `RestrictivePortHardening` is always `true`; the setter is a no-op. `ProductPosture.AllowsProactiveHostLockdown` always returns `true`. There is no work-first mode. **`IsAttackClassTerminal` exceptions:** Campaign-IOC filename carve-out `SecurityPDF.exe` / `Afd4Eop12_x64.dll` are excluded from skip lists. |
| Never FreeLibrary OS servicing (v1.9.8) | `DllUnloadEngine` must not unload/quarantine DismHost, TrustedInstaller, TiWorker, NTLite, or modules under NLTmpScratch/WinSxS/CBS. Temp load is only hostile for classic sideload **target names** (version.dll, ...), not every Temp DLL. |
| DLL containment | `DllUnloadEngine` remediates immediately on **identity failure** (explicit user-writable drop or unsigned sideload plant) and on proven sideload load. Module *count* is not a signal. Other monitors retain Tier1 and action-specific authorization checks. |
| Module identity unload is permanent (v2.2.7 / v2.4.6) | `MemoryBehaviorAnalyzer` + `ModuleIdentity` + `DllUnloadEngine` scan **every mapped PE** (startup `EnumModules` baseline + Kernel-Process ImageLoad). Authenticode/`Evaluate` is first-sight per `(pid, path)` - not a 5s re-hash of every image. Unverified foreign-path identity alone is Tier2 review-only; explicit writable-drop/sideload identity failures retain their separate containment policy. Hijack-name plants (`dbghelp`/`version`/...) outside the OS tree are **quarantined on drop** (file only, no process kill, no same-name stub). `DLL Injection: Foreign Module Unloaded` and `DLL Sideloading: Hijack-Name Plant Quarantined` are **permanent Tier1**. **No config flag** may disable this. Games/anti-cheat skip is **handle safety only** (no VM_READ) - disk plants in steamapps are still quarantined. Never FreeLibrary lsass/csrss/wininit/DISM/NTLite. |
| Adversarial mindset: no attacker-controllable trust | Gnyida exists to defeat attackers, so no "allow" path may rest on a signal the attacker controls. A filename, filename prefix, or folder name **alone** must never self-authorize a module. Filename/prefix/vendor-folder trust (GPU ICDs like `nvapi*`/`amdocl*`/`igc64*`, servicing names, `\amd\`/`\intel\`/`\nvidia corporation\` trees) MUST be combined with a non-attacker-controllable anchor: a trusted-root load location (OS keep-tree / Program Files) that is **not** user-writable, a valid Authenticode signature, and/or a proven legitimate loading host (e.g. Roslyn/SDK build host for `.nuget\packages` and analyzer shadow-copy). Any default-writable directory is a **drop, not a trusted tree** - including writable subdirs *under* the Windows root (`Windows\Tasks`, `Windows\tracing`, `Windows\registration\CRMLog`, `System32\spool\drivers\color`, `System32`/`SysWOW64` `Tasks`/`COM\dmp`/`FxsTmp`, `Windows\PLA\*`, `Windows\debug\WIA`) and the per-user `.nuget\packages` cache. In a keep-tree writable drop, only Microsoft-signed / Authenticode-trusted modules are spared; sideload names are always denied. When adding any new allow rule, first ask "how does an attacker abuse this?" and close that path before merging. Fail closed. |
| Silent observe | `SilentObserve=true`: notify/report confirmed chains and immediate authorized kill-grade Tier1 detections. Detection logging always continues. Reporting confidence/capacity gates and failure records remain explicit; Tier2 stays LogOnly. |
| Observe-first for user activity (v1.8.3) | Weak single-signal heuristics (shell+port, Downloads network, SeImpersonate alone, cloud-sync tools) MUST be LogOnly. IPSec default MUST be attack-only ports - not SSH/RDP/SMB. Full lockdown only via `RestrictivePortHardening`. |
| Observe-first: no touch until proven malicious | Behavioral detection stays fully armed. "Touch" includes opening a file: no file is opened, hashed, signature-checked or quarantined because it was created, changed or exists on disk. Automatic arrival and unattended volume content scans are disabled even if an old `EnableProactiveFileInspection` value is true. Use file-event metadata (path, size, timestamps, Restart Manager holder). Read content only for a process image that runs or an explicit user-started scan. File reputation and static findings are Tier2/LogOnly; only behavioral evidence can authorize a Tier1 response. Games: skip process-memory handles only (Denuvo) - fail-closed when path unresolved. |
| Process-memory defenses stay armed | Do not disable Hell's Gate, injection, ETW-patch, or DLL unload **capability**. Workaround for Denuvo: skip handle opens via `IsGameOrAntiCheatPath` / `IsGameOrAntiCheatProcess` only - **fail closed** when image path is unresolved (no `PROCESS_VM_READ` on unknown PIDs). `OpenRemoteHandle` must refuse `VM_READ` unless `CanInspect` passes. Name/path skips are **not** trust grants. Workaround for AV PE-import heuristics: `NativeProcessMemory` dynamic resolve - never gut the feature. Do not "fix" Denuvo by turning off system-wide module identity. |
| All file reads use `FileShare.Delete` | All file I/O opens with `FileShare.ReadWrite | FileShare.Delete` - Gnyida never blocks user file deletion, even during active scanning or hashing. Exceptions: intentional DLL lock files from response actions, and event/audit writers that use `FileShare.Read | FileShare.Delete` to enforce single-writer ownership. |
| Monitors registered in groups | All background monitors must be registered via `MonitorGroup` with appropriate priority, start delay, and restart policy - no flat `AddHostedService` for monitors. |
| Monitor source files match groups | Each monitor class lives in the group file it belongs to under `Monitors/` (CriticalMonitors.cs, CoreDetectionMonitors.cs, etc.). No monolith files - new monitors go into their group file. |
| No user-session response mode toggle | The Agent MUST NOT expose any mechanism (menu item, API, named pipe, etc.) to disable ActiveResponse from user-level context. Only the Service (SYSTEM) controls response mode. |
| No async/await on STA thread | The Agent's WinForms STA message pump MUST NOT have async continuations posted to its SynchronizationContext. All background work (log tailing, file I/O, network) MUST run on dedicated `Thread` instances or `Task.Run` with `ConfigureAwait(false)`. Violations freeze the tray icon. |
| No Win32 notification API calls | `ShowBalloonTip` and toast notification APIs MUST NOT be called - `WpnService` is removed by hardening. These calls silently deadlock the STA pump without throwing. |
| Critical group: no heavy I/O at startup | Monitors in the Critical group (0ms start delay) MUST NOT perform registry enumeration, subprocess spawning, or disk-wide scanning in their constructor or early `ExecuteAsync`. Heavy-I/O monitors belong in SystemIntegrity (10s delay) or later groups. |
| Absence != safety in reputation | Unavailable hash reputation is always `Unknown`; legacy online cache entries, synthetic hashes and known-file context cannot grant runtime trust. Local signature/static/ML context is evaluated separately and is not kill authority. |
| No string interpolation into shell commands | All PowerShell/cmd invocations MUST use `-EncodedCommand` or `ArgumentList` - never string-interpolate untrusted data into `-Command` strings. |
| Minimum-privilege process handles | `OpenProcess` calls MUST request only the access rights actually used. Never open with `PROCESS_ALL_ACCESS` unless every right is exercised. |
| No outbound threat reporting (3.2.3) | Product reporting/mirroring transports are removed and legacy settings cannot restore them. The retained standalone Worker is outside the endpoint runtime. |
| Validate all external process output | Data from `Process.Start` stdout (docker inspect, netsh, sc.exe, etc.) is untrusted. MUST be validated before use in subsequent commands or logic. |
| Compiled config only | Operational defaults live in the binary. Disk JSON is not loaded. Removed reporting transports and embedded credentials remain removed; hash reputation is explicitly wired in the Service, never restored by legacy overrides. |

---

#### Detection Integrity Constraints (v1.1.0)

| Constraint | Rationale |
|-----------|-----------|
| No placeholder/fake data in detection rules | If a hash list, IOC set, or signature database isn't real, remove it. False confidence is worse than no feature. |
| No filename-based primary detection | Process names are trivially spoofed. Filename lists are metadata enrichment / observe fuel only, never a President's Law kill (v2.2.0: `EdrKillerDetectionMonitor` is LogOnly). |
| No security theater features | If a feature doesn't work against an attacker who reads the source code, it must be removed or honestly documented as limited. |
| Settings is native (v2.2.2) | Tray Settings opens `AgentDashboardForm`. Do not ShellExecute `http://` for Settings. The authenticated loopback dashboard is hosted inside the unprivileged Agent for the native shell. |
| Kernel CVEs are OS patches (v2.2.3) | Do not claim to patch `afd.sys` / Cloud Files Mini Filter / User Profile Service. Hunt the userland campaign and toast KEV posture. Do not disable OneDrive or WinSock. |
| Generic CVE-class, not one detector per CVE (v2.2.4) | New Patch Tuesday bugs are covered by exploit-host / MOTW / installer / KEV-match sensors. Do not add a named campaign pack as the only coverage for a kernel EoP. |
| Monitor types live in `Gnyida.Core` (v2.2.4) | The `Monitors/` folder is layout. Do not put runtime monitor classes in `Gnyida.Core.Monitors` (that hid V217 types behind a second using). |
| Dashboard Referer is not auth (v2.2.0) | If the HTTP dashboard is ever re-enabled: authenticate with a bearer token. A client-controlled `Referer` header never grants access. Secrets are not embedded in `GET /`. |
| No self-sideload decoys (v2.2.0) | Honeypot `version.dll` / `winhttp.dll` / `winmm.dll` MUST NOT be planted in the Gnyida exe directory. Decoys live in `{install}\honeypot\`. |
| Game reputation skip is not a trust grant (v2.2.0) | `ShouldSkipReputationForGamePath` refuses user-profile / Temp / Downloads / Desktop trees. Memory-inspect skip (`IsGameOrAntiCheatPath`) is separate and is not a reputation skip. |
| Kiosk LGPO must not weaken the host (v2.2.0) | `GSecurity.inf` must not set password length 0, complexity off, all audit off, or force FIPS off. |
| Behavioral signals only for kill authority | President's Law rules must detect what processes DO (API calls, file operations, network behavior), not what they ARE (name, path, hash). |
| Online hash reputation (3.4.5) | Fixed bounded HTTPS SHA256 lookups in Service only; no file upload/reporting or runtime trust grant. Missing/failed evidence stays Unknown. |

---

#### Transparency Requirements

- Must not hide itself from the process list, task manager, or ETW
- Must not self-replicate or copy itself to other locations
- Must be fully user-controlled " no autonomous behavior beyond what is configured
- All actions taken (including process kills) must be logged before execution

---

#### Code Quality Constraints

- **Dependency Injection** required for all services " no service locator, no `new` for injected dependencies
- **CancellationToken** must be threaded through every async method
- **All disposable objects** must implement `IAsyncDisposable` and be disposed in `StopAsync` / `DisposeAsync`
- **No silent exception swallowing** " every `catch` block must log the exception (debug level minimum)
- **Graceful degradation** " if a monitor fails to start, log the error and continue; do not crash the host

---

#### Testing Constraints

- Every Tier1 rule must have at least one test that verifies it fires and returns `Tier1Behavioral`
- Every Tier2 rule must have at least one test that verifies it returns `Tier2Indicator`
- The `ResponseEngine` Tier2 contract must be verified by automated test: Tier2 detection with `activeResponseEnabled: true` must still produce `LogOnly`
- Composite detection rules must be testable with a mock `IDetectionEngine` (no live system access)
- Tests must not require elevation, network access, or specific file system state

---

#### Deception Constraints (v1.7.0)

| Constraint | Rationale |
|-----------|-----------|
| Deception time budget: 2 seconds maximum | Kill must never be significantly delayed by deception. Attacker is still active during deception window. |
| Deception failure never prevents kill | Deception is a bonus, not a gate. All tactic failures are caught and logged; kill proceeds unconditionally. |
| Never deceive own PID or PID  4 | Self-protection and system stability. Deception targets only confirmed malicious processes. |
| No deception on Tier2 detections | Deception only fires on President's Law kills. Tier2 is log-only " no action of any kind. |
| Beacon flooding only targets public IPs | Never flood private/loopback addresses. Prevents accidental DoS of local services. |
| All deception actions logged before execution | Full forensic trail. User can review exactly what was done and revert if needed. |
| Environment poisoning is HKCU-scoped only | Never modify HKLM (system-wide). Limits blast radius to the compromised user session. |
| Honeypot files use non-standard names (.bak, backup) | Prevents confusion with real credentials. Legitimate applications won't read these files. |
| Sparse files and symlinks are deployed in hidden/cache directories | Minimizes user-visible filesystem clutter. |
| Ransomware bypasses deception | Ransomware kills proceed instantly without running deception tactics to minimize file encryption damage. |
| Thread suspension for context queries | Thread context queries on x64 must suspend target threads to avoid random access violations or stack corruption. |
| Async execution for network/off-host deception | Network-based deception (BeaconFlooder, NetworkHoneypotDeployer) must run asynchronously in the background so they do not block process termination or exhaust the pre-kill budget. |

---

#### Operational Constraints

- Must run on Windows 10 / Windows Server 2019 or later
- Must target `net48-windows` for product binaries (Core / Service / Agent / Tests)
- Optional offline tools may target modern TFMs (e.g. MlTrainer `net10.0-windows`) without changing product runtime
- Must function as a standard user (reduced capability, no crash)
- Must function as an elevated user (full capability)
- Log files must not grow unbounded - rotation required (20 MB / 5 files for `events.jsonl`)
- Detection deduplication required - same signal must not flood the log
- File reputation verdicts must not pollute user/system directories with adjacent `*.gnyida_verdict` sidecars; use central ProgramData cache (and optional NTFS ADS only)



DNS configuration observations never authorize mutation. Repair requires an elevated administrator IPC caller, fresh preview, durable protected snapshot and audit acceptance; native read-back and cache flushing determine success. No router-clean claim or active DNS probe is permitted. See [DNS repair limits](INVESTIGATION.md#dns-repair).


##### 3.4.6 maintenance boundary

Unverified foreign-path DLL identity alone now produces a Tier2 review event, not process containment or a runtime trust grant. Explicit writable-drop and sideload-plant checks remain separate. MalwareBazaar and ThreatFox integrations are removed because their current feeds require Auth-Keys; CIRCL supplies known-file context only. Duplicate per-PID registry hints coalesce before queue admission; all other event and loss semantics remain unchanged. Owner-created GSecurity IPsec policy is preserved during uninstall. See [3.4.6 release scope and limits](CHANGELOG.md).
