# Gnyida - Design and Reference

One reference file for how Gnyida is built and what it must do. It holds the architecture (Design), the requirements, the full threat model and the reference notes that used to be separate files. History is in `CHANGELOG.md`; the current coverage summary is `CAPABILITY_MATRIX.md`; hard rules are in `constraints.md`.

**Currency.** The sections below were restored in 4.6.1 from the documents removed in 4.3.0 (git `a667edb~1`, 2026-12-27; GFocus from `cd49886~1`). They describe behavior as of 4.2.9 unless a later `CHANGELOG.md` entry changes it. Where they disagree with a later changelog entry, the changelog wins.

Sections: Design, Requirements, Threat model, Reference notes (certificates, hash context, GFocus firewall, Windows breach baseline, VirusTotal notes, roadmap, documentation index).

## 4.6.2 protection review

The following changes supersede the corresponding 4.6.1 findings. Other historical discrepancies below remain visible.

- The service registers NetworkFacingParentShellRule as context only. A dedicated server launching an interpreter warrants investigation. Direct socket evidence is evaluated separately. PPID mismatches also remain context only. The previous unresolved-name exception was in a helper, not the live response gate.
- Kernel-File 15 was excluded before the credential tracker. Native and managed collection now include reads only when a tracker is attached. The callback checks a file key before dispatch and the worker verifies the mapping and age. Loss, out-of-order events and unsupported formats still reduce visibility.
- The response engine journals authorized confirmed-chain attempts. Startup recovery marks interrupted entries for review without issuing actions. The journal does not reconstruct all in-memory correlation state. An unverified response is sealed as abandoned. Check response_result for the actual outcome.
- LoaderChainPersistenceMonitor now records detections and cycle duration. Other sensors without instrumentation can still show zero. The public terminal family collection is read-only. Chain-only evidence does not bypass the safety budget.
- Names alone cannot establish console identity. A chain walk skips unresolved targets. The response entry point accepts cancellation before dispatch and finishes started actions and receipts.

## Corrections from the 4.6.1 audit
A source review on 2027-01-01 (4.6.1) checked the restored text against the code. Where a statement below disagrees with this list, this list is what the code does. Evidence paths are relative to `src/` unless stated.

**Not wired (described as working, but nothing calls it)**
- `MlThreatScorer` and the "optional PE ML" in `FileReputationEngine`: compiled, never called by any scoring path (it was not called at 4.2.9 either). No ML signal contributes to detection.
- `NamedPipeSignal` and `TokenTheftSignal` are published to `ContextBus` but nothing subscribes; `BehavioralCorrelationEngine` and `ChainTracer` do not consume them. The only ContextBus subscriber is `VoipSessionMonitor`. Composites are built from DetectionEvents.
- `ProxyAuthHelper` exists but has no caller since reporting transports were removed in 3.2.3.
- `NetworkFacingParentShellRule` (3.1.2) has never been registered, so the Tier1 "network-facing parent spawned shell" rule never runs. `NetworkMonitor` emits a detection with the same name for shells with outbound connections.
- `IncidentJournal` (3.2.0 write-ahead journal and `Incident: Interrupted Chain Recovered`) has no registration, caller or test. `MonitorRegistry.RecordTelemetry` has no callers, so per-sensor budgets in `ops_metrics.json` are always empty.
- `CrossFilesystemExecutionMonitor` was never called on this line until 4.6.1 restored its dispatcher hook.
- `AcousticThreatMonitor` is not registered (since 3.0.2; it degraded audio playback). The class is still in the tree.
- `RegistryTelemetry` is never produced. Kernel-Registry events only refresh the WMI host hint; `RegistryMonitor` collects registry state itself.
- DNS, firewall and task-scheduler telemetry go to `TelemetryFusionEngine` and `DetectionEngine.SubmitTelemetry`; `DnsQueryMonitor`, `FirewallIntegrityMonitor` and `ScheduledTaskMonitor` use their own collection. `NetworkTelemetry` is not consumed by `ReverseShellRule` (it evaluates process telemetry); `BeaconingDetector` is fed by `NetworkMonitor.RecordConnection`.
- T2-02 "high-entropy process names (Shannon > 4.2)": no rule does this. Entropy is used for DNS subdomains (threshold 4.0), named pipes and file reputation.
- `ServiceProtectionMonitor` and a service/registry ACL that denies Administrators delete do not exist. `AntiTamperGuard` records unexpected service stops and checks that the service ImagePath names the running executable.

**Changed on purpose (the restored text is out of date)**
- Kill budget: only direct socket-shell proof (`ResponsePolicy.IsDirectSocketShell`) bypasses `MaxKillsPerMinute` (15). Chain-confirmed kills consume the budget (`AdvancedResponseEngine.cs`). The 2.1.8 "chain-confirmed kills are unlimited" bypass is gone, and no changelog entry records when or why. **Open question for the owner.**
- `ActiveResponse` cannot be turned off (getter always true). `EnforceActiveResponse` is an obsolete no-op kept for deserialization. The MitM defense suite is always on; certificate removal still needs an explicit distrust thumbprint.
- `ChainConfirmMinSignals` / `ChainConfirmWindowSeconds` gate only the weak multi-signal path. High-confidence Tier1 terminal detections act immediately.
- Phantom keystrokes are not blocked. `InputIntegrityGuard` (replaced `PhantomKeystrokeGuard` in 3.0.1) installs `WH_KEYBOARD_LL` / `WH_MOUSE_LL`, always passes input on, and reports Tier2/LogOnly.
- The localhost dashboard runs: `WebDashboardService` (Agent) on port 19845, authenticated.
- Not offline: besides CIRCL hash lookup and the Feodo list, the service downloads the YARA-X engine and Elastic / YARA Forge rules from GitHub (4.4.8+), and the optional ExploitShield tool pulls CISA KEV, Exploit-DB and PoC-in-GitHub.
- Self-network-isolation rules are inbound only since 3.4.5 (outbound self-blocks retired).
- `VpnShieldEngine` retired in 3.6.8; Gnyida controls no VPN. `Network Tamper: Local MitM Chain` is LogOnly.
- NanoAV coverage is native Core code (3.4.5); the standalone source was removed in 3.7.0.
- `AmsiIntegrityCheck` was removed in 2.3.10; `EtwProviderTamperMonitor` and `SyscallStubMonitor` cover ETW and stub tampering. There is no `EtwTamperingRule` class.
- `IPSecIntegrityGuard` verifies and repairs owned port-block firewall filters (not IPsec output parsing since 3.4.1), every 30 s backing off to 15 min on repeated failure.
- Online reputation was retired in 3.2.3 and returned in 3.4.5 as bounded CIRCL hash lookup; MalwareBazaar, ThreatFox and URLhaus are not called.
- The composite "Active Ransomware Chain" is named "Active Mass-Encryption Chain" (2.3.9).
- ETW session buffers: 256 KB, 128 minimum / 320 maximum (4.5.2).
- Command line: the Service accepts `--log` / `-l`, `--allow-inbound`, `--deny-inbound`, `--restore-firewall`. There is no `--active-response`, `--verbose` or "Hardened Mode".
- IPC also handles `dns_inspect`, `dns_repair`, `dns_restore`, `dns_recover` and `cert_distrust` (elevated administrator only).
- GFocus (Reference notes): removed on purpose by the owner's 2026-12-26 rollback to 4.2.2 because it was trivially bypassed and caused problems. It does not exist in the code. The current outbound design is the Internet modes in `OutboundPolicy.md`.

**Placement and names that never matched**
- `LanDeviceInventoryMonitor` and `CaptureDeviceUseMonitor` are in the Peripheral group, `BrowserRedirectGuard` in SystemIntegrity; `ScheduledScanService` is a standalone hosted service. A seventh group, "Network policy", exists. Monitors registered but not listed in the inventory include `ImageIntegrityMonitor`, `LingeringProcessMonitor`, `DormantPayloadMonitor`, `ComHijackMonitor`, `StateReconciliationMonitor`, `HostIntegrityInventoryMonitor`, `TrustedHostModuleIntegrityMonitor`, `AggressiveUnsignedDllSweepMonitor`, `RemoteInputSourceMonitor`, `HiddenDesktopMonitor`, `InputIntegrityGuard`, `LocalFirewallPolicyService`, `SelfNetworkIsolationService`, `SanityCheckupService`, the YARA monitors, `LoaderChainPersistenceMonitor` and the 4.6.1 rules.
- Test classes: `V200PlatformTests` does not exist; `V181SecurityHardeningTests`, `V208SecurityHardeningTests` and `ProductPostureTests` do.
- Kernel-File reads (event 15): `EtwCollectionPolicy` admits only ids 10 and 11, yet `UnifiedEtwSession` still has a read-admission path and the 4.2.x notes describe Owner/Foreign read attribution. Whether credential-store reads reach `SensitiveStoreReadRule` is **unresolved**.
- Links in the restored text to `RULE_PACKS.md`, `tools/Gnyida.MlTrainer/README.md` and `installer/Recover-GFocus.ps1` point at files that no longer exist (`RULE_PACKS` is a record in the 2.0.0 changelog section).

**Verified as described:** Tier2 never acts (`ResponsePolicy.EnforceDispatchPolicy` before any action, with a contract test); the kill-grade family list; System.Text.Json for JSON output; logging rotation (20 MB, 5 files) and rate limits (1000/5000); dedup windows (10 s Tier1, 30 s Tier2); `MaxKillsPerMinute` 15 and `MaxNetworkIsolatesPerMinute` 10; quarantine cap 128 MB; IPC pipe limits; the 3.7.8 leak fix (`DualLaneWait`) and its tests; bounded caches from 3.7.3.

## Design (formerly docs/design.md)
## Script Kiddie Shield and firewall policy host (4.0.4)

Script Kiddie Shield (`tools/Gnyida.ScriptKiddieShield`) is an optional companion with its own SYSTEM service and policy (Safer rules, Windows Script Host off, PowerShell AllSigned plus machine-wide Constrained Language Mode via `__PSLockdownPolicy`, Office macros off, a 40 ms runtime guard that suspends, checks and kills new processes). Gnyida does not alter or exempt itself from that policy. Setup installs it only when its task is selected, in blocking mode unless "log only" is chosen, and records a marker so uninstall removes only a Gnyida-installed shield. `ScriptKiddieShieldLogMonitor` turns `shield.log` lines into Tier2 / LogOnly events with process id 0 and fixed rule names after an owner/ACL/reparse check; log text is evidence only and never feeds family classification or response.

Machine-wide CLM applies to every `powershell.exe`, including SYSTEM children, and a per-process `__PSLockdownPolicy` does not override it. Firewall policy management therefore runs in `Gnyida.PolicyHost.exe` next to the service: a net48 host that opens a runspace explicitly set to FullLanguage and runs only the `LocalFirewallPolicy.ps1` text embedded in it at build time. It accepts no script from stdin, files or arguments (a general FullLanguage host would be a CLM bypass for any user). The request is JSON data in the child environment; NetSecurity is imported by absolute System32 path. `WindowsFirewallPolicyBridge` keeps the operation semaphore, journal path checks, 10-minute timeout, bounded output and signed management-child registration. A missing or reparse-point host fails closed. Isolation and volume PowerShell children use only cmdlets with environment-variable data, which CLM permits, and stay on `ConstantPowerShell`.

## Sensor collection and worker supervision (3.3.7)

Pending ExploitShield maintenance is implemented as a separate net48 console
companion and visible four-hour SYSTEM task. Fixed HTTPS feeds supply CVE IDs;
Windows Update/WSUS supplies applicability and security packages. Injection of
feed, update and audit interfaces keeps planning testable without network/admin
access. Update metadata is revalidated and outcomes read back before remediation
is recorded. Core detection tiers, removed reporting transports and response dispatch remain
separate. Since 3.8.3 the companion writes a per-cycle `posture.json` (state plus a diff
against the previous cycle) into its protected folder, and the Service's
`ExploitShieldPostureMonitor` turns it into Tier2 LogOnly patch-posture events after an
owner/DACL/reparse check. See [automatic maintenance details and limits](../tools/Gnyida.ExploitShield/README.md).

DNS collection subscribes to query-start events 3006 from the shared real-time DNS provider. The dispatcher also handles completion events 3008; server-configuration IDs 1001/1002 are not query telemetry. A bounded queue connects the dispatcher to `DnsQueryMonitor`; overflow is counted and reported without discarding the available batch. Structured `QueryName` event-log reads provide fallback when the real-time provider/consumer is unavailable. Source transitions can create a coverage gap and are logged; missing/denied channels do not become an imaginary cache fallback.

Task liveness and successful collection are independent. Worker-owned progress snapshots carry scope, successful cycles, observations and errors. Supervisor ticks cannot clear collection errors. Watchdog scheduling grace is bounded and does not alter historical heartbeat evidence. File watching remains supervised after its initial walk; watcher errors fault the worker for group recovery and reconciliation. Explicit one-time loaders/cleanup operations finish as Completed; unsupported workers remain Unavailable; the process fallback is Standby while kernel-process ETW works. The dashboard retains the registered roster and keeps unverified or failed collection visible.

The local injection scanner is registered in the monitor collection and does not consume the legacy feed URL. Successful scan cycles do not prove that the protected Threat-Intelligence provider supplied events. Provider access denial, native ETW loss and target-image limitations remain separately visible.

## Kill-authority and IPC boundary hardening (3.3.5)

A red-team audit of the response-authorization path and the Service/Agent IPC boundary produced six corrections. Terminal-outcome classification now matches kill-grade family fragments against the monitor-authored `RuleName` only, never the `Evidence`/`Reasoning` text that embeds the observed command line verbatim; an attacker-chosen or benign command line can no longer promote a non-terminal detection into a kill-grade family. Rule names also have parenthesized interpolation spans stripped before matching, so an attacker-chosen process image name interpolated into a rule name (for example `Script: Anomalous Parent-Child (parent->child)`) cannot smuggle a kill-grade token into classification or the single-signal attack-class path. Monitors that need a precise family continue to declare a typed `Family` or a terminal `SignalType`, which remain authoritative and attacker-free.

The `cert_distrust` IPC operation now requires an elevated administrator caller, matching the DNS repair gate; root-store certificate removal is privileged host mutation and token possession alone is insufficient. The administrator-client check additionally verifies token elevation type, so a split-token administrator that has not passed UAC is refused even when administrators-group membership is present. These checks fail closed.

The cross-process ancestry chain buffer now requires the terminal leg's own process to contribute an additional distinct signal before a root-buffer confirmation, so unrelated sibling processes under a shared launcher cannot combine into a kill. The final destructive-response gate vets the detection (Tier1 plus chain confirmation, composite, DLL-unload exemption, or a kill-grade terminal at confidence) rather than returning only the arming state. These controls reduce false-positive kill surface and tighten the privileged IPC boundary; they do not add new quarantine, certificate-removal, or driver-file authority, and the live-Windows elevation behavior of the certificate and DNS operations still requires manual UAC validation.

## Windows CI corrections for 3.3.4

Verified weak firewall-helper observations emitted directly by monitors use the same coalescing/scoring path as rule-derived observations; other direct signals retain immediate dispatch. Custom `SecureCacheStore` paths now contain their own entropy and DPAPI machine-secret files and do not modify production key ACLs. The default production store retains its existing paths and SYSTEM-only key ACLs. Existing custom-path caches derived from the old global installation material can become invalid and regenerate; this is a cache boundary change, not a production-store migration. Native DPAPI persistence and complete Framework regression results require Windows validation.

## Log reliability and evidence (3.3.4)

The service removes the default host EventLog ILogger provider, whose write exceptions could terminate the ETW thread. A bounded diagnostic JSONL provider writes under `%ProgramData%\Gnyida\Logs` (5 MiB plus one rotated file); sink/formatting failures fall back to Trace without recursion. The existing guarded, critical-only `GnyidaEventLogWriter` remains the Windows Event Log trail. Agent logging and the primary events/audit writers are unchanged.

ETW coverage remains degraded while provider access, native query, consumer or loss checks fail. Unavailable session/consumer recreation backs off from 5 to 60 seconds until stable recovery; provider-only access denial does not trigger session recreation. Unchanged degradation produces at most a five-minute reminder; a changed cause alerts immediately. Recovery requires 30 seconds of healthy guard samples, emits a recovery observation and does not restore lost telemetry. Native and dispatch loss counters are compared separately, and failed native queries do not reset their baseline. The native counters are reported as observed; this change does not prove that their magnitude is accurate on every Windows build. Threat-Intelligence provider access denial can reflect Windows protected-provider restrictions; this release does not bypass those restrictions or claim to grant access.

Only fixed firewall-bridge children with a verified executable signature, exact launched image and matching live creation time receive five-minute coalescing for encoded-command, weak reputation and high-entropy pipe observations. The first event and subsequent summaries retain actual process attribution and repeat counts; the last incomplete interval is not durably summarized at shutdown. No process-name or script-text allowlist is added. Missing identity fails closed to ordinary alerting. Behavioral/terminal detections and response remain armed, and PID reuse removes the registration. Weak helper observations cannot fill composite legs. Initial telemetry racing registration may still emit normally.

Driver paths expand native SystemRoot/NT prefixes against the actual Windows directory, normalize traversal and use directory-boundary checks. Standard location is classification only, not signature trust. Unknown-image SYSTEM token ownership is a weak, non-correlating observation rather than a token-theft claim. Process-rule evidence retains original command line, image and parent fields from telemetry; these are evidence, not authorization. Existing policy continues to reject PID 0 process containment and path/name-only remediation authority.

## Incident housekeeping safety (3.3.3)

`IncidentManager` retains Open/Active incidents with actionable evidence until a verified response is recorded; a missing receipt does not become resolution after an inactivity timeout. Incomplete responses remain unresolved. Observation-only incidents retain the existing ten-minute expiry, and verified Responded incidents may close after five minutes of inactivity. Reopening/closing updates the lifecycle timestamp. PID mapping cleanup atomically matches both PID and closing incident ID, preserving a newer owner and receipt routing. This does not add process-generation identity to incident grouping, durable incident-manager storage, automatic response retries or restart recovery.

## Integrated NanoAV coverage (3.4.5)

Useful socket-shell coverage is native Core code in `NanoAvCoverage`/`NanoAvBehaviorRule`; file reputation runs after process start or on explicit user scans. There is no second autonomous response engine. The original source remains archived, while installer migration retires only owned runtime/startup artifacts and preserves recovery data. Hash context never authorizes a response. See integration and limits ([CHANGELOG.md](CHANGELOG.md), record "NANOAV" in 3.3.8).

## Interrupted DNS recovery (3.2.5)

`DnsRepairRecord` saves PendingFrom/PendingTarget alongside the original snapshot before mutation. The explicit dns_recover operation shares the real administrator-token/UAC boundary. Recovery accepts only saved static family combinations, unchanged protocol support, a fresh fingerprint and no newer transaction; it never runs automatically at startup. Failed recovery rolls back to the newly approved current state while retaining the original target. A disposable Windows job tests the production native backend/audit/transaction code with a temporary fixture journal and an independent emergency restore; it does not claim production SYSTEM-journal ACL or reboot/power-loss validation.

## DNS repair and observation (3.2.4)

`DnsRepairService` coordinates injected configuration, protected journal and audit backends. The dashboard previews fixed resolver profiles, then a short-lived UAC helper sends an authenticated operation to the service; the service validates the actual caller token and the preview fingerprint. Snapshots and audit acceptance precede native Windows DNS settings changes. Static/effective read-back, cache flushing, rollback and explicit receipts prevent attempted changes from appearing verified. IPv4/IPv6/DHCP drift stays Tier2 LogOnly; startup observations never authorize DNS restoration. See DNS repair ([CHANGELOG.md](CHANGELOG.md), record "DNS_REPAIR" in 3.2.5) and its live-Windows validation limits. These controls supersede historical DNS-lock descriptions below.

## Design document

## Firewall defaults, policy stores, and monitoring (3.2.3)

The service manages PersistentStore and, when the OS exposes it, the local computer Group Policy store (`localhost`). It mirrors Gnyida's own process blocks into local Group Policy and inspects ActiveStore, including rule filters, enforcement status, profile settings, and BFE/MpsSvc health. It never writes a domain GPO. Effective domain exceptions, disabled/overridden profiles, missing rules, or non-enforced filters produce visible conflicts and a dashboard attention state instead of a protected claim. A trimmed image without a local GPO store uses PersistentStore; missing NetSecurity/PowerShell means policy management is unavailable and is reported, while COM inbound-block reconciliation and local detection continue.

Inbound allow rules in both local stores are disabled and retained. Outbound allow rules and default outbound actions are preserved; old Gnyida outbound self-blocks are retired. Firewall profiles are enabled and default inbound policy is Block in the two writable local stores. Exact DHCP-service UDP 68/67 and 546/547 rules are exempt. System-only ICMPv6 error/control types 1-4 and neighbour/router discovery 133-136 are exempt to preserve outbound IPv6; echo and arbitrary application ICMPv6 rules are not. The policy does not automatically enable an existing disabled essential rule.

Registry tree notifications trigger coalesced rechecks, with a 15-second polling fallback. These are detection/reconciliation intervals, not an atomic prevention guarantee: an unapproved exception may exist briefly before reconciliation. New exceptions and re-enabled unapproved exceptions are disabled again on refresh/restart. Windows changes cannot be reliably distinguished from manual changes from the Enabled flag, so opt-in is explicit. Approval is bound to the store, exact rule name, and complete filter identity; changed definitions lose approval. Privileged approval/revocation is not exposed over the user-session web/pipe API.

Administrators can approve an existing rule from an elevated terminal in the install directory:

```powershell
.\Gnyida.Service.exe --allow-inbound PersistentStore 'Exact-Rule-Name'
.\Gnyida.Service.exe --allow-inbound localhost 'Exact-GPO-Rule-Name'
.\Gnyida.Service.exe --deny-inbound PersistentStore 'Exact-Rule-Name'
```

The names are the rule `Name` identifiers, not translated display names or wildcard patterns. No new arbitrary rule or command is created by these operations. Windows Firewall UI can still disable an approved exception; enabling an unapproved exception there is temporary until the next reconciliation.

An ACL-protected, atomic rollback journal records original enabled/profile states before changing them, supports interrupted operations, and is serialized across service/administrator processes. Uninstall restores matching recorded original states and removes owned self-blocks; changed rule definitions are skipped and reported. `Gnyida.Service.exe --restore-firewall` is an elevated rollback command that first stops the service/watchdog. Starting Gnyida again resumes the baseline. Preserve the journal for recovery; a malformed/unsafe journal fails visibly rather than silently replacing the original state.

The fixed, embedded NetSecurity management script runs through an absolute Windows PowerShell path with no profile. Script text is embedded code; request/rule data travels as JSON, not command interpolation. Output, execution time, and pre-authentication pipe input are bounded. This management-only bridge is the reason PowerShell is used here: the firewall COM API does not offer the required policy-store selection. No online lookup is involved.

## Runtime exploit observation (3.2.3)

Existing ETW process/module, credential-access, injection, script, file, DNS, and network sensors remain active. A new bounded, passive cross-process rule correlates recent non-loopback networking with an evasive script child for all process identities, including Defender/security software, browsers, games, and OS hosts. It handles expiry/PID-reuse reset and emits Tier2 LogOnly context, never exploit proof or kill authority. Classic-port observations now cover browsers/games too and remain Tier2; a port alone is not a kill reason. Persistent-connection follow-up no longer omits recognized application identities, and child-spawn analysis requires actual parentage rather than coincident process start times.

Game/anti-cheat memory-handle safety restrictions remain. Protected/PPL processes, missing/stripped ETW providers, inaccessible memory, event loss, and unobservable exploits limit userland coverage. A signed image or trusted install path does not establish runtime safety. This release does not claim detection of every exploit or a patch for application/OS vulnerabilities.

## Online capability and privilege boundary (3.4.5)

The Service performs fixed, bounded HTTPS hash reputation checks. No file upload, arbitrary reporting endpoint or removed embedded credential is restored. Agent legacy reputation remains Unknown unless explicitly wired; outbound networking itself is not prohibited. Two inbound-only image rules cover Service, Agent and Guard, because Guard runs `Gnyida.Service.exe --watchdog`. Loopback remains available; legacy outbound self-blocks are removed from PersistentStore and local GPO, including COM DisplayName aliases. These are inbound packet filters, not a local injection sandbox. Windows Firewall and IPsec rely on Windows filtering services; registry presence does not prove active enforcement.


The Agent uses an explicit asInvoker manifest and refuses SYSTEM/elevated-administrator execution. The service watchdog checks the session token and selects its limited linked token where necessary; if no suitable token exists it refuses an elevated launch. The Agent applies only its own process mitigations, writes logs/restart state to user-owned storage by default, and delegates privileged operations to the service. Module UI requests schedule service inspection rather than directly quarantining a browser-supplied file path. Certificate requests retain the service's explicit distrust-list authorization. If the service is unavailable these operations fail without an elevated fallback. No generic command execution, arbitrary privileged file-write/delete, or response-disable operation is exposed.

The privileged service still contains system sensors and the response engine: this is not yet a minimal standalone privilege broker. Splitting ETW/native sensors and response execution from the rest of analysis is future work and requires its own protocol and authorization review. Agent-only operation has reduced visibility and response capability. The existing service IPC now denies network-logon access, bounds input to 16 Ki characters before JSON/auth parsing, and disconnects stalled request readers after five seconds; HMAC, freshness, replay checks, and the operation allowlist remain in place.

These controls reduce exposure; they do not confine an already-compromised SYSTEM process. Such a process can potentially alter firewall rules or use other processes/OS services. Malicious local files, telemetry, dependencies, and IPC remain attack surfaces. The localhost dashboard is still active and authenticated. There is no longer an off-host evidence mirror; administrators can destroy local evidence. No kernel/PPL boundary is claimed.


**Version: 3.2.5**

---

Versioned feature-addition sections below retain implementation history. Current 3.4.5 controls above, current requirements and action-specific response policy take precedence over superseded descriptions. See the documentation index (Reference notes: documentation index section of this file).

## Platform

- **Product (Core / Service / Agent / Tests):** .NET Framework 4.8, Windows only (`net48-windows`)
- **Installer:** framework-dependent publish via `installer/build.ps1` (requires .NET Framework 4.8 on the target PC; Setup offers the Microsoft download if missing)
- **Optional tooling:** `tools/Gnyida.MlTrainer` targets `net10.0-windows` (build host needs .NET SDK 10)
- Architecture: win-x64

---

## Architecture Overview

Gnyida follows a clean pipeline architecture with strict separation of concerns:

```
Monitors -> TelemetryFusionEngine -> DetectionEngine -> AdvancedResponseEngine -> JsonlEventLogger
                                                         
               EventGraph     BehavioralCorrelationEngine  (+ WeightedCorrelationEngine v2.0)
           (queryable graph)   hand-authored composites     score cards + threshold emit
                                                     
                               (composite detections via EmitAsync)
                                                     ChainTracer (kill + quarantine)
                                                     OpsMetricsPublisher -> ops_metrics.json
```

### Source layout of the kill-authority code (v2.7.9)

The three largest safety-critical types are split across files for reviewability. The split is
purely structural (C# `partial class` for the engines; per-domain files for the rules) - the
compiled types and behavior are unchanged:

- **Detection rules** (the `IDetectionRule` set) live in per-domain files: `Rules.CredentialAccess.cs`,
  `Rules.Ransomware.cs`, `Rules.ReverseShell.cs`, `Rules.Injection.cs`, `Rules.PrivEsc.cs`,
  `Rules.AttackTools.cs`, `Rules.CampaignIoc.cs`, `Rules.SupplyChain.cs`, `Rules.VerdictGate.cs`,
  `Rules.PathProvenance.cs` (there is no single `Rules.cs` type - it was always a container).
- **`AdvancedResponseEngine`** is a `partial class`: the decision layer (`HandleAsync`, Tier1-only
  branch guards and pre-action audit) is in `AdvancedResponseEngine.cs`; the
  low-level network/certificate P/Invoke executors are in `AdvancedResponseEngine.NetworkActions.cs`.
- **`BehavioralCorrelationEngine`** is a `partial class`: the per-PID composite cascade and shared
  buffers/locks are in `BehavioralCorrelationEngine.cs`; the host-wide (PID 0) network-tamper
  report subsystem is in `BehavioralCorrelationEngine.NetworkTamper.cs`.

### v2.0 platform additions

| Component | Role |
|-----------|------|
| `WeightedCorrelationEngine` | Explainable category weights; emits when Total >= Threshold |
| `AttackTechniqueMap` | MITRE ATT&CK technique IDs on detections |
| `PluginRegistry` + interfaces | Extensibility surface for detectors / correlation / response |
| `RulePackLoader` | RSA-SHA256 signed `*.pack.json` -> `ICorrelationRule` plugins |
| `EventGraph.GetProcessDiversity` | Graph fan-out boost for weighted score cards |
| `ServiceAgentIpcHost` / `ServiceAgentIpcClient` | HMAC authenticated named pipe with nonce replay prevention (ops/health/scan) |
| `OpsMetricsPublisher` | Writes `%ProgramData%\Gnyida\ops_metrics.json` |
| `SelfPathGuard` | Hardlink-aware install self-exclusion |
| `EncryptedConfigStore` | DPAPI `config.enc` for Hardened Mode / victim identity only; cannot disable detection or rewrite compiled HMAC |
| `ProductInfo.Version` | Stamped from `version.txt` (3.2.3) |
| `VpnTunnelClassifier` | **3.6.8.** Replaces the retired `VpnShieldEngine`/`VpnShieldConfig` (GVPN is a separate project). Classifies VPN/overlay tunnel interfaces by IANA type or driver description so route/gateway/adapter/traffic monitors coexist with any VPN client; tunnel observations never feed the LAN MitM composite. `ResponseAction.VpnShieldUp` is an `[Obsolete]` numeric slot only |

All components are wired via Microsoft.Extensions.DependencyInjection. No static mutable state anywhere.

### Telemetry Fusion Layer

Every monitor feeds raw telemetry through the `TelemetryFusionEngine` before the `DetectionEngine`. The fusion layer:
1. Enriches events with cross-source context
2. Builds temporal event chains per-process
3. Maintains the `EventGraph` for causal/temporal queries
4. Produces `FusedTelemetryContext` with behavioral velocity, diversity, and multi-vector flags

The fusion layer is PASSIVE - it never blocks, kills, or modifies telemetry.

**Reflexive-loop guard (ingestion self-exclusion).** `FeedEvent` drops any event whose
`ProcessId` is Gnyida's own PID before it enters any accumulator (chain, `EventGraph`, or the
derived context). The Service runs as SYSTEM and continuously scans other processes
(`OpenProcess` / `ReadProcessMemory` / handle enumeration) and writes its own logs, quarantine,
and diagnostics; without this guard that self-generated activity could be re-ingested as
telemetry and re-scored, a self-amplifying A->B->A loop that keeps every bounded buffer saturated
and drives per-event allocation churn (the practical cause of runaway RAM, not an unbounded map).
The `AdvancedResponseEngine` already self-excludes via `SelfPathGuard`, but that is a response-stage
gate that runs *after* ingestion/accumulation; the fusion guard closes the loop at the single
ingestion choke point, mirroring the `owningPid == myPid` filter the network scanners already use.
The self-PID is cached once (constant for the process lifetime) rather than resolved per event on
the hot path. In addition, `_processChains` caps the number of distinct tracked PIDs
(`MaxTrackedPids`), shedding the least-recently-touched chain on insert so a burst of distinct PIDs
cannot spike RAM between the periodic 15s/2min cleanup passes.

---

## Three core processes

| Process | Session | Runs As | Purpose |
|---------|---------|---------|---------|
| `Gnyida.Service.exe` | Session 0 | SYSTEM | Core detection, response, ETW, network, file, registry monitoring |
| `Gnyida.Agent.exe` | User session | Logged-in user | Tray icon, keyboard hooks, screen/webcam, UI attack detection |
| `Gnyida.Service.exe --watchdog` (`GnyidaGuard`) | Session 0 | SYSTEM | Separate visible watchdog service for core-service recovery |

The Service is the authority. The Agent provides user-session visibility and UI.
Guard is a separate persistent process, although it uses the Service executable with
a watchdog argument. Scheduled companions, including NanoAV, can add processes beyond
these three core roles.
`AgentWatchdog` (Service-side) monitors Agent liveness and relaunches it if killed.

---

## Component Inventory

### Service-Side Monitors (SYSTEM session)

Organized by MonitorGroup. Each group has staggered startup, independent failure restart, and priority-based resource allocation.

#### Group 1: Critical (starts immediately, restarts indefinitely)

| Component | Mechanism | Interval |
|-----------|-----------|----------|
| `AntiTamperGuard` | Service self-reinstall, anti-suspend timing, binary integrity, encrypted config monitoring | 2s timing / 10s integrity |
| `IPSecIntegrityGuard` | Self-heals GSecurity IPSec: **attack-only** ports by default; full lockdown if `RestrictivePortHardening` | 30s |
| `AgentWatchdog` | Polls for Agent process; relaunches via CreateProcessAsUser if absent | 10s |
| `SyscallStubMonitor` | Compares ntdll/amsi function prologues against startup baseline; indirect syscall pattern detection | 30s |
| `EtwSessionGuard` | Checks UnifiedEtwSession IsActive + events/sec floor; auto-recreates | 3s |
| `EtwProviderTamperMonitor` | Checks EtwEventWrite patches in critical processes; detects logman/wevtutil manipulation | 30s |
| ~~`AmsiIntegrityCheck`~~ | **Removed v2.3.10** (its `AmsiScanBuffer`/`amsi.dll` string literals were a Kaspersky ML trigger on `Gnyida.Core.dll`). AMSI/ETW integrity coverage preserved via `SyscallStubMonitor` (ntdll prologue baseline) + `ScriptExecutionMonitor.CheckAmsiIntegrity` (Event 4104). | - |
| `HoneypotDllMonitor` | **v2.2.0 registered.** Decoy DLLs in `{install}\honeypot\` only (never next to Gnyida.exe) | FSW + 60s replant |

#### Group 2: CoreDetection (2s start delay, max 5 restarts)

| Component | Mechanism | Interval |
|-----------|-----------|----------|
| `RansomwareIoMonitor` | Rename bursts checked for a file-damage pattern (many types funnelled into one new extension, or user documents losing their type); a bare burst is Tier2 LogOnly (3.9.5) | continuous |
| `BeaconingDetector` | Statistical CV analysis of connection intervals per (PID, Remote, Port) | 30s |
| `BehavioralBaselineService` | Learns normal processes, paths, parent-child, network destinations | continuous |
| `FileVerdictScanner` | Automatic file-arrival inspection and unattended volume walks are disabled to prevent installer/download sharing violations. Process-start inspection and explicit user-started scans remain available; CIRCL contributes neutral known-file context only | No automatic content watcher or walk |
| `ConsultantSignalIngestor` | Tails external consultant signal JSONL under ProgramData; owner-checked. Emits via `SubmitConsultantSignalAsync` (sticky **Tier2 + LogOnly** - never kill/isolate) | continuous |
| `GhostProcessMonitor` | Detects PIDs with network connections but empty/unresolvable process names | 15s |
| `EphemeralProcessMonitor` | Catches short-lived processes via Prefetch + Event 4688 polling | 5s |
| `ModuleValidationMonitor` | Scans critical process modules for unsigned/tampered DLLs (baseline + detect) | 30s |
| `RuntimeModuleIntegrityMonitor` | Per-process module baseline; detects new suspicious DLLs appearing post-baseline | 60s |
| `DllEntropyAnalyzer` | Shannon entropy analysis on loaded DLLs; flags packed/encrypted (>=7.2) | periodic |
| `DllLoadFailureMonitor` | Event Log ID 7 + SideBySide errors for failed DLL hijack attempts | periodic |
| `DiskWideDllScanner` | Scans all drives for unsigned/suspicious DLLs at relaxed intervals | periodic |
| `PersistentConnectionMonitor` | Detects long-lived connections (webhooks, C2 pairing) and failover on drop | 10s |
| `DataExfiltrationMonitor` | Host-wide outbound volume spikes; **torrent/P2P/aria2 bulk transfer = observe-only** (never Exfil terminal) | 15s |
| `AdsDataStagingMonitor` | Detects non-standard NTFS Alternate Data Streams (>1KB) in Temp/Downloads | periodic |
| `ScriptExecutionMonitor` | PowerShell Event 4104, parent-child anomalies, AMSI bypass, SAM extraction, script drops | 10s |
| `UpdateServicingMonitor` | Update/servicing-surface abuse: servicing actors (`TrustedInstaller`/`wusa`/`dism`/`expand`/`extrac32`/`pkgmgr`) spawning shells/LOLBins/cred tools, CAB/MSU extraction to abnormal paths (CVE-2021-40444 `..\` class), non-Microsoft/HTTP WSUS source, unsigned/oddly-signed servicing binaries. All signals Tier2/LogOnly (never self-authorizes a kill); composes with `RegistryMonitor` service-drop + `FileActivityMonitor` writes | 12s |
| `ScriptHardeningMonitor` | PS history integrity, SBL enforcement, downgrade, obfuscation scoring, profile persistence | 8s |
| `NamedPipeMonitor` | Polls `\\.\pipe\` for C2/lateral movement patterns; GetNamedPipeServerProcessId attribution | 15s |
| `RpcLateralMonitor` | Detects outbound lateral movement via RPC/DCOM/WMI/WinRM (ports 135/445/5985/5986) | 10s |
| `TokenTheftMonitor` | Detects non-service SYSTEM tokens and SeImpersonatePrivilege from user-writable paths | 20s |
| `CloudSyncExfilMonitor` | Monitors cloud sync directories for burst file staging; detects rclone/megasync | 15s |
| `LnkShortcutMonitor` | Real-time FileSystemWatcher on Desktop/Start Menu/Taskbar/Startup (all profiles); UNC/protocol/LOLBin remote launch | FSW + startup scan |
| `AgenticProcessMonitor` | AI coding agents / MCP toolchains spawning shells, LOLBins, credential tools; burst recon patterns | 8s |
| `PackageRuntimeMonitor` | Package-manager postinstall LOLBins, exe under package trees, AI agent config poison (CLAUDE.md/Cursor/MCP) | 10s + FSW |
| `LpeScaffoldMonitor` | Potato-class tools and elevated staging PEs (Phase A) | periodic |
| `InitialAccessMonitor` | Browser/Office -> LOLBin, staging LOLBins | periodic |
| `PersistenceSurfaceMonitor` | IFEO, accessibility, Winlogon, COM hijack | periodic |
| `DreamJobCampaignMonitor` | **v2.2.3.** Lazarus Dream Job: SecurityPDF / FudModule / libmupdf sideload / Temp\\new.exe / C2 IOCs (not afd.sys) | 15s |
| `EdrKillerDetectionMonitor` | **v2.2.0 registered.** Known EDR-killer **process names** - LogOnly observe fuel (rename bypasses) | 5s |
| `DecoyPipeMonitor` | **Retired in 3.7.4.** Creating Cobalt Strike default pipe names made AV flag the service as a beacon. `NamedPipeMonitor` still detects those names on other processes' pipes | n/a |
| `CveClassCoverageMonitor` | **v2.2.4.** Generic kernel-EoP / MSI / winget / VS Code / ClickFix / MIDI / RDP-client userland shape | 18s |
| `MotwBypassMonitor` | **v2.2.4 / v2.3.5.** MOTW-strip PE **and script droppers** (`.hta`/`.js`/`.vbs`/`.wsf`/`.ps1`/`.lnk`/`.chm`), ISO/VHD, VSIX, .rdp, AppInstaller in Downloads/Desktop/Temp | 40s |
| `ContainerIsolationTamperMonitor` | **v2.2.4.** unionfs/wcifs/bindflt staging (CVE-2026-72971); AlwaysInstallElevated | 30s |
| `WpadProxyMonitor` | **v2.3.5.** WPAD / PAC auto-proxy config (`AutoConfigURL`) - rogue DHCP Option 252 / MITM proxy hijack (CVE-2026-62755 class). Composite `WPAD Proxy Hijack Chain` | 45s |
| `SensitiveFileAccessMonitor` | **v2.5.9.** FileSystemWatcher on user profiles for browser credential/session stores + developer/cloud secrets + document archives; Restart Manager owning-process attribution. LSASS-free infostealer coverage. Raw legs Tier2/LogOnly; kill only via composites `Infostealer: Credential Access + Outbound` / `Data Staging + Exfiltration` | FSW (event-driven) |

#### Group 3: CredentialProtection (4s start delay, max 3 restarts)

| Component | Mechanism | Interval |
|-----------|-----------|----------|
| `CanaryFileMonitor` | Deploys decoy files in ransomware-target directories; any access triggers alert | 10s |
| `BrowserCredentialGuard` | Monitors Chromium + Firefox credential files (Login Data, Cookies, key4.db, logins.json) | 30s |
| `BrowserC2Guard` | Headless chrome-as-proxy detection, CDP session hijacking, extension manifest integrity scanning | 30s |
| `NativeMessagingHostGuard` | **v2.7.1.** Baselines browser native-messaging host registrations (registry + on-disk manifests); new host with unsigned/user-writable target -> Tier1, else Tier2. Closes page->extension->native-host->local-app bridge | 60s |
| `LocalControlChannelMonitor` | **v2.7.1.** Non-browser, non-ancestor local process connected to a loopback listener owned by a GUI/browser-like app -> control-channel pairing. Script-host/user-writable client -> Tier1, else Tier2 | 20s |
| `MicrosoftAccountGuardMonitor` | TokenBroker cache, PRT extraction, Azure AD token theft tool detection | 30s |
| `NullSessionGuard` | Enforces LimitBlankPasswordUse, RestrictAnonymous, EveryoneIncludesAnonymous; optional FCM TCP 5228 block when `BlockFcmPushChannel=true` | 60s |
| `BuiltinAdminGuard` | Monitors built-in Administrator account (RID 500); disables if found active | 15s |
| `RemoteLogonHardeningGuard` | **v2.7.6.** Denies network + RDP logon for local admin-class accounts (SeDenyNetworkLogonRight / SeDenyRemoteInteractiveLogonRight via secedit); clears auto-logon leak (AutoAdminLogon=0, Winlogon DefaultPassword, LSA DefaultPassword secret). Never touches passwords. Posture-gated | 5 min |
| `RemoteSessionGuard` | WTSEnumerateSessions; force-logoff non-console remote sessions (RDP etc.); never session 0 / console | 5s |
| `TokenPrivilegeAuditMonitor` | **v2.2.0 registered.** SeDebug/SeImpersonate from user-writable paths | 20s |

#### Group 4: NetworkIntegrity (6s start delay, max 3 restarts)

| Component | Mechanism | Interval |
|-----------|-----------|----------|
| `ArpSpoofMonitor` | GetIpNetTable P/Invoke; detects gateway MAC change, ARP poisoning, virtual OUI | 15s |
| `WifiSecurityMonitor` | Polls Wi-Fi state via netsh; detects deauth flood, open network, encryption downgrade | 15s |
| `LanDeviceInventoryMonitor` | **3.7.4.** Reports a new device in the ARP table (Tier2 / LogOnly) | 2m |
| `CaptureDeviceUseMonitor` | **3.7.4.** Reports camera/microphone use by an app outside Program Files/System32 (Tier2 / LogOnly). **3.9.2:** also screen capture recorded by Windows (`graphicsCaptureProgrammatic`, `graphicsCaptureWithoutBorder`), correlated with the capturing process's established outbound TCP connections and its signature (Tier2 / LogOnly, weak observe seed). Desktop Duplication and GDI capture leave no consent-store record and are not covered | 20s |
| `ScheduledScanService` | **3.7.4.** Runs `ScanEngine` daily; no response action | 24h |
| `BrowserRedirectGuard` | **3.7.4.** Reports Chrome/Edge home, search, proxy policy and default http/https handler changes (Tier2 / LogOnly) | 30s |
| `LookalikeDomainDetector` | **3.7.4.** Brand look-alike check called from `DnsQueryMonitor` (Tier2 / LogOnly) | per query |
| `NetworkInterfaceGuard` | Removes bridges via SetupAPI, restores disabled adapters, observes IPv4/IPv6/effective DNS drift as Tier2 LogOnly; administrator-approved DNS repair is separate | 15s |
| `VpnTunnelLeakMonitor` | **3.6.8.** Observe-only (Tier2/LogOnly, no mutation) VPN tunnel state and bypass: tunnel connected/disconnected, public IPv4 outside the tunnel, physical IPv6 next to an IPv4-only tunnel, resolvers left on physical adapters. OS state only; never reads a VPN client's user-writable log | 20s |
| `RasPhonebookMonitor` | **4.2.8.** Observe-only (Tier2/LogOnly, never edits) dial-up/VPN phonebook watch: machine-wide and per-user `rasphone.pbk`. Reports entries present at start once, then new entries, with server, type and device. Pairs with `RemoteDialToolRule`, which reports every rasdial/rasphone/rasautou/mstsc start from process telemetry | 30s |
| `WindowsProjectionMonitor` | **4.2.9.** Observe-only (Tier2/LogOnly) Windows projection watch: TCP listeners on 7236/7250 (Miracast / MS-MICE receiver), an up Wi-Fi Direct virtual adapter, `WFDSConMgrSvc` running. Present-at-start reported once, then new states. Complements `CastDeviceGuard` (browser Cast 8008/8009) | 15s |
| `WinsockLspIntegrityMonitor` | **v2.6.5.** Walks Winsock2 protocol/namespace catalogs; flags non-Microsoft/unsigned LSP provider DLLs, missing providers, and chain gaps. Tier1 LogOnly (never rewrites the catalog) | 10min |
| `AppDnsExfilMonitor` | Detects non-browser processes connecting to known DoH resolvers on port 443 | 500ms |
| `NetworkShareMonitor` | Monitors SMB shares, admin share access (C$/ADMIN$/IPC$), inbound sessions | 15s |
| `NetworkReinfectionDetector` | Monitors NIC state changes; flags new suspicious processes after network reconnection | on NIC event |
| `ReinfectionCorrelator` | Tracks killed/quarantined hashes across reboots; scans for reappearance | 60s |
| `TrafficVolumeBaseline` | NIC BytesSent spikes; bulk-transfer clients (torrent/P2P) -> observe-only, not Exfil | 30s |
| `OutboundConnectionWhitelist` | Monitors/enforces outbound connections against allowed IP subnets | periodic |
| `RemoteAccessMonitor` | Scans for 35+ remote access tools; TeamViewer/AnyDesk/cloudflared LogOnly; **v2.5.3** ngrok/chisel/frpc/tailcat kill-grade | 60s |
| `ThreatIntelFeedBlocker` | Retired offline compatibility component; no remote downloads; removes legacy proactive feed rules at startup | one-shot cleanup |
| `UdpFlowMonitor` | **v2.4.8.** `GetExtendedUdpTable` OWNER_PID + Kernel-Network UDP ETW. LOLBin/Temp/classic-port UDP. LogOnly | 2s |
| `IcmpAnomalyMonitor` | **v2.4.8.** `GetIcmpStatisticsEx` IPv4+IPv6 type counters: echo flood, inbound Redirect, unreachable storm. LogOnly | 5s |
| `WfpNetEventMonitor` | **v2.4.8.** `FwpmNetEventSubscribe0` (no callout driver). GRE/ESP/AH/SCTP/L2TP + drop bursts. Unknown-proto fallback | event / 15s |
| `VoipSessionMonitor` | **v2.4.8.** SIP/STUN/H.323/IAX/MGCP + RTP-like binds from unexpected processes. Discord/Teams/Zoom/Steam skipped | 3s |
| `CovertMeshMonitor` | **v2.5.2.** Userspace WG/DERP/STUN overlays (tailcat and copycats). Official Tailscale skipped. **Kill-grade C2** | 3s |
| `CovertWebhookMonitor` | **v2.5.2.** Webhook/bot-API exfil from script hosts / Temp. Discord.exe skipped. **Kill-grade C2** | 4s |

#### Group 5: SystemIntegrity (10s start delay, max 3 restarts)

| Component | Mechanism | Interval |
|-----------|-----------|----------|
| `FirewallIntegrityMonitor` | Polls firewall profiles via netsh advfirewall; detects disable/bulk rules | 60s |
| `SecureBootIntegrityMonitor` | Checks Secure Boot, test signing, kernel debug via registry+bcdedit | 5min |
| `SystemFileAclDriftMonitor` | **v3.8.1.** Walks System32, SysWOW64 and Program Files (skips reparse points) and reports loadable binaries (.exe/.dll/.sys/...) whose DACL grants write to a broad principal (Users, Authenticated Users, Everyone, Interactive, Guests, Network, Anonymous). Per-service SIDs are ignored. The finding is Tier2 LogOnly, one batched event per scan. Each finding under System32/SysWOW64 is handed to `SystemFileAclRepairer` (hardening, gated on `ProductPosture.AllowsProactiveHostLockdown`, not driven by the Tier2 event). Program Files is report-only. | 10min start, then 6h |
| `SystemFileAclRepairer` | **v3.8.1.** Removes standard-user write grants from OS binaries left writable by image-customization tools. Scope: existing binaries under System32/SysWOW64, no reparse points, explicit (non-inherited) ACEs only. Saves the DACL to `%ProgramData%\Gnyida\AclBackup` (SYSTEM/Administrators-only) before changing it, keeps the ACE's read/execute rights, re-reads the result and restores the backup if a broad write grant remains. `Restore` re-applies a backup (scope-checked). Owner is not changed. | per finding |
| `WindowsUpdateIntegrityMonitor` | WU service + AU policy + stale installs + **v2.2.3 KEV UBR (CVE-2026-68820 / KB5121003)** + **v2.2.4 missed Patch Tuesday** | 10min |
| `ScheduledTaskMonitor` | Polls scheduled tasks via schtasks; multi-indicator suspicious task analysis | 60s |
| `CriticalServiceGuard` | Monitors 15 critical services for crash storms via SCM events (7034/7031) | 10s |
| `RegistryMonitor` | WMI-based monitoring of Run keys, Services, CLSID COM hijacking | continuous |
| `WmiPersistenceMonitor` | **v2.2.8.** Filter + consumer + binding triple (`root\subscription` and `root\default`); hostile LOLBin consumers are a persistence terminal | 30s |
| `WmiPolicyRewriteMonitor` | **v2.2.8.** HKLM/HKU Policies hive fingerprint; attribute writes to WmiPrvSE/wmiadap/scrcons | 15s |
| `WmiProviderIntegrityMonitor` | Enumerates __Win32Provider objects; Authenticode on provider DLLs; module walk of **WmiPrvSE + wmiadap** | 5min |
| `WorkFoldersExfilMonitor` | Detects unauthorized Work Folders activation; active response: kills service | 15s |
| `PrivacyServiceOutboundMonitor` | **Observe-only:** optional OS services (DiagTrack, whesvc, ...) running + public remotes; never stop/kill/isolate | 15s |
| `ServiceProcessMap` | Service name <-> PID map (shared `svchost` attribution for privacy observe) | on demand |
| `TlsCertificateMonitor` | Monitors LocalMachine\Root + TrustedPublisher; baselines at startup. BYOVD follow-up: exact cert **thumbprint** match only -> stop service + delete SCM key (does **not** delete `System32\drivers\*.sys`) | 60s |
| `RootStoreGuard` | Inventories root stores. Missing trust markers are review-only. Exact machine Disallowed matches permit duplicate Root/CA removal. Explicit distrust separately authorizes blocking and file actions. | startup + 90s |
| `UacBypassSurfaceMonitor` | Detects COM AutoElevation vectors and manifest autoElevate + copy-drop | periodic |
| `HostsFileGuard` | Monitors hosts file for suspicious modifications (C2 IP redirects, security domain blocking); users may freely edit. Enforces a localhost/loopback baseline only. Only enforces FCM `mtalk.*` lines when `MitmDefense.Enabled` or `BlockFcmPushChannel=true` (appends missing lines, never overwrites). Enforces the **union** of `EnforcedDomainBlocks`/`EnforcedIpBlocks` (operator config) and `RuntimeBlocklistService` (runtime): domains via hosts line + wildcard NRPT (browser-authoritative via DoH-off), IPs via in/out firewall rules - self-healing, posture-gated. **v2.8.7:** un-blocking is deliberate - wildcard NRPT rules and firewall rules are torn down (`RemoveStaleDomainBlocks`/`RemoveStaleIpBlocks`) when an entry drops out of the desired set; the automatic startup `CleanupRetiredForumHrArtifacts` un-block was removed. Hosts-file sinkhole lines are NEVER cleared to ensure threats cannot auto-allow themselves. `forum.hr` is re-added as a default block seeded by `RuntimeBlocklistService` | FSW + 30s |
| `BrowserDnsPolicyGuard` | Disables DoH system-wide across all browsers; 15s self-healing | 15s |
| `BootIntegrityGuard` | Monitors BCD, boot drivers, EFI partition for bootkit indicators | 60s |
| `CveShieldHardener` | Reads a local/cached KEV catalog; asset matches are candidates without verified version applicability; no feed download | 4h |
| `ApplicationIntegrityMonitor` | Cuckoo Egg Detection - baselines protected apps (SHA-256 + Authenticode) | FSW + 30s |
| `PseudoSandbox` | Lightweight behavioral sandbox via restricted Job Objects | on-demand |
| `AcousticThreatMonitor` | Detects harmful audio frequencies via WASAPI loopback + Goertzel algorithm | continuous |
| `WfpIntegrityMonitor` | Scans WFP filters for BLOCK rules targeting Gnyida/EDR processes | 30s |
| `DriverLoadMonitor` | BYOVD via Event 7045 (PID when > 4), registry, **interactive user** .sys drops (not SYSTEM profile); cert-tracing | 15s |
| `MinifilterMonitor` (4.0.7) | File-system minifilter inventory (Instances/Altitude registration + Filter Manager `FilterFindFirst`): altitude collision, edited inbox altitude, loaded-without-registration, deleted image, unsigned / user-folder image, new filter. Tier2 LogOnly; never unloads a filter | 60s |
| `FeodoC2Monitor` (4.0.7) | NanoAV 0.0.4 import: bounded HTTPS Feodo Tracker botnet C2 list (6h refresh, 48h cache); established TCP to a listed IP = Tier2 LogOnly. No firewalling | 30s |
| `ExploitProtectionHardener` (4.0.7) | IFEO `MitigationOptions` image-load policies (no remote, no low-label DLLs) for document/archive/media apps and script hosts; merges only unset fields, journaled, reverted at uninstall | startup + 6h |
| `GpuProcessMonitor` | GPU helper sandbox-escape (child/net/post-ex DLL) + trojanized GPU .sys names | periodic |
| `KernelModuleAuditMonitor` | **v2.2.0 registered.** NtQuerySystemInformation module list; logs pre-existing RTCore64/WinRing0 | 30s |
| `LegacyHiveMonitor` | **v2.2.3.** HKU hive loaded for a user who is not logged on (CVE-2026-62832); custom HKU names | 20s |
| `CloudFilesHydrationMonitor` | **v2.2.3.** Unknown CfApi sync roots + Cloud Files placeholders in staging (ShieldBreak / CVE-2026-62713). Does not disable OneDrive | 30s |

#### Group 6: Peripheral (30s start delay, max 2 restarts)

| Component | Mechanism | Interval |
|-----------|-----------|----------|
| `BluetoothMonitor` | Monitors BT device registry and service state; detects BadBT HID pairing | 15s |
| `PhantomDeviceMonitor` | Passive ARP/device context; active port probes removed; authorized local containment remains | 45s |
| `DeviceInstallMonitor` | Baselines PnP devices/drivers; detects new device installs and BYOVD | 15s + WMI event |
| `MtpTransferGuard` | Blocks non-media file transfers to/from MTP devices (phones/tablets) | 5s |
| `VolumeMountMonitor` | Detects RAM disks, PMEM, VeraCrypt, VHD; extends FileActivityMonitor dynamically | 5s |
| `CastDeviceGuard` | Empty `TrustedCastDevices` = observe-only **unless** `MitmDefense.Enabled` (then auto-block rogue Cast IOCs / phantom spoof); non-empty = enforce allowlist + FW block | 5s |
| `MitmDefense` (config suite) | Post-incident: planted-cert remove + FCM Send-Tab-to-Self block + ghost->fake-Chromecast kill + rogue Cast FW | - |
| `WslMonitor` | Monitors WSL process spawns, suspicious commands, new distro installs | 10s |
| `RawDiskAccessMonitor` | Detects processes opening raw disk device paths via NtQuerySystemInformation handles | 20s |
| `PrintSpoolerMonitor` | Monitors print spooler for bulk spool file creation and XPS exfiltration | 15s |
| `SandboxEscapeMonitor` | Monitors Windows Sandbox, Docker, Hyper-V for escape indicators | 15s |
| `HardwareSecurityGuard` | Checks IOMMU/VT-d, Secure Boot, BitLocker encryption status | 60s |
| `UsbHidWhitelist` | Baselines present keyboard/mouse interfaces, groups them by physical USB parent, and immediately disables an untrusted newly connected USB device; internal non-USB collections are excluded and unresolved ancestry remains fail-closed | 2s |
| `PhysicalAccessMonitor` | Correlates idle periods with hardware changes on user return | on idle return |

### Service-Side Standalone Monitors (not in a MonitorGroup)

| Component | Mechanism | Notes |
|-----------|-----------|-------|
| `EtwProcessMonitor` | ETW kernel provider (Kernel-Process); IMonitor interface | Falls back to WMI |
| `EtwThreatIntelMonitor` | Microsoft-Windows-Threat-Intelligence ETW provider. The old full-system 5s EnumModules walk was removed (v2.4.6, LatencyMon fix); the monitor now scans only PIDs flagged on `InjectionSuspectBoard` (recent remote-TI activity) on an 8s loop: unmapped thread starts, unbacked RWX regions in high-value targets, and (v2.9.0) ETW-TI STACKWALK return-frame analysis for unbacked call frames. Heavy inspection stays off the ETW callback thread. | Requires elevation |
| `DnsQueryMonitor` | Microsoft-Windows-DNS-Client ETW provider; IMonitor | Requires elevation |
| `WmiProcessMonitor` | Win32_ProcessStartTrace WMI event subscription | Disabled when ETW active |
| `FileActivityMonitor` | FileSystemWatcher on user profile + dynamic paths. Live create/change/rename relevance uses path and extension metadata only; watcher callbacks never open file content while a downloader or installer may have an exclusive handle. Executable content is inspected when a process runs or through an explicit/on-demand scan | Singleton |
| `NetworkMonitor` | GetExtendedTcpTable/UdpTable P/Invoke, IPv4+IPv6 | Singleton |
| `LsassDumpCanaryMonitor` | Scans system-wide process handles for unauthorized lsass.exe read access | 30s |
| `RouteTableMonitor` | GetIpForwardTable P/Invoke; detects route injection, default route hijack | 15s |
| `MemoryBehaviorAnalyzer` | Module identity (path+signer): one EnumModules baseline then Kernel-Process ImageLoad; prune PID caches every 5s; foreign modules unloaded via DllUnloadEngine | 5s prune / ImageLoad |
| `TokenIntegrityMonitor` | GetTokenInformation(TokenIntegrityLevel); detects Medium->High without UAC | 45s |
| `CredentialCanaryMonitor` | Plants/monitors honeypot credentials in Windows Credential Manager | periodic |
| `LocalServerMonitor` | Detects suspicious processes listening on localhost (mounted ISO/VHD origins) | 20s |
| `AppNetworkPolicyMonitor` | Per-app network destination learning and enforcement (30-min learning phase) | 15s |
| `UsbDeviceFingerprinter` | Supervised USB device baseline and Tier2 connection observations; HID response belongs to audited `UsbHidWhitelist` | 30s |

### Agent-Side Monitors (user session)

| Component | Mechanism | Notes |
|-----------|-----------|-------|
| `TrayIconService` | System tray NotifyIcon; **Settings** / double-click opens native `AgentDashboardForm` with embedded browser. **No** `ShowBalloonTip` | WinForms STA |
| `AgentDashboardForm` | Thin browser shell hosting `http://localhost:19845` (WebDashboardService). **v3.0.6:** prefers Edge/Chromium `WebView2` (profile under `%LocalAppData%\Gnyida\WebView2`; DevTools/context-menu/new-window locked down); falls back to the legacy `WebBrowser` (IE11 Edge emulation) if the WebView2 Runtime is absent. **v3.8.4:** the IE11 fallback is removed; without WebView2 the form shows a native panel that installs the Evergreen Runtime per user (Microsoft bootstrapper, Authenticode-verified, random temp folder; `WebView2Installer`). **v3.2.6:** probes the runtime first (`GetAvailableBrowserVersionString`) and skips WebView2 entirely when absent ΓÇö no faulting `CreateAsync` task, no `UnobservedTaskException` spam ΓÇö logging one report to `agent_runtime.log` and marking the window title `(legacy browser)`. **v2.2.9+:** replaces the old WinForms sidebar panels | WinForms STA |
| `WebDashboardService` | Loopback HTTP dashboard + REST API + WebSocket on localhost:19845. Bearer token auth. Serves `DashboardHtml` at GET / | BackgroundService |
| `DashboardHtml` | Self-contained HTML/CSS/JS served by WebDashboardService - the full dashboard UI | Static class |
| `ScreenCaptureMonitor` | Detects DXGI desktop duplication + transparent overlay phishing windows | 15-25s |
| `WebcamMicMonitor` | Detects background camera/mic access via DLL analysis (Media Foundation, WASAPI) | 20s |
| `AudioHijackMonitor` | Module-based detection of output-to-mic redirection (virtual audio cables) | periodic |
| `MicSessionMonitor` | Standalone microphone session monitoring (defense-in-depth with WebcamMicMonitor) | periodic |
| `NeuroBehaviorVisualMonitor` | Focus steals, cursor jumps, brightness oscillations, large transparent topmost overlays | 1s sample |
| `BrowserExtensionMonitor` | Baselines extensions; detects new extensions with dangerous permissions | 30s |
| `PhantomKeystrokeGuard` | WH_KEYBOARD_LL hook; blocks software-injected keystrokes | continuous |
| `ClickjackingGuard` | Mouse hook; detects injected clicks, cursor teleport, fake UAC/credential prompts | continuous |
| `WebcamHijackMonitor` | Monitors ConsentStore for webcam/microphone access by new apps | periodic |
| `ShellWatchdog` | Monitors explorer.exe responsiveness via SendMessageTimeout; auto-restarts shell | 5s |
| `ScarewareWindowMonitor` | Window-title scareware / fake UAC / fake Defender dialogs (>=2 keywords) | 10s |
| `CursorTakeoverMonitor` | Low velocity-variance continuous cursor motion (bot/RDP-takeover style) | 3s sample |
| `CookieIntegrityMonitor` | SHA-256 integrity on Chrome/Edge/Brave cookie DBs (alert-only; no force-restore) | 5 min |

### Engines

| Component | Role |
|-----------|------|
| `MlThreatScorer` | Offline FastTree models (`MlModels/pe_model.zip`, `url_model.zip`) for PE static malware prior and lexical URL/host risk. Soft signal only; never sole kill. Trained via `tools/Gnyida.MlTrainer` from C/datasets. |
| `FileReputationEngine` | Multi-signal file score (hash TI + static PE + optional PE ML + signer + path context). Composite 0-100. |
| `DetectionEngine` | Runs all `IDetectionRule` instances against incoming telemetry. **Bounded** channel (10k, DropOldest). Tiered deduplication (10s Tier1, 30s Tier2). Consultant signals sticky Tier2/LogOnly. Records metrics via `GnyidaMetrics`. One drain loop serves the priority and normal lanes through `DualLaneWait`, which keeps at most one outstanding `WaitToReadAsync` per lane; never start fresh waits per idle pass and race them (3.7.7 leaked 15.8 M pending waits, ~5 GB; see `docs/MEMORY_LEAK_3.7.8.md`). |
| `AdvancedResponseEngine` | Enforces the unconditional Tier2 log-only gate and action-specific Tier1 responses. Authorized Tier1 signals can act immediately. Private/LAN IPs are never firewall-isolated. |
| `ResponsePolicy` | Tier1 response authorization classifier: terminal outcomes, benign System32 redistributable noise, multi-signal PID buffers, silent-observe gates. |
| `TelemetryFusionEngine` | Correlates raw telemetry across all sources into per-process event chains. Produces `FusedTelemetryContext` with behavioral metrics. |
| `EventGraph` | In-memory graph of processes, files, and network endpoints with temporal/causal edges. Supports incident timeline queries. |
| `MemoryBehaviorAnalyzer` | Scans mapped modules (permanent): startup EnumModules baseline + Kernel-Process ImageLoad. `ModuleIdentity` allow/deny on first sight of a path in that PID. Foreign modules unloaded immediately via DllUnloadEngine; detection stays Tier1. Count growth is not a signal. Missing image path remains Tier2 observe. |
| `ProcessAncestryCache` | `CreateToolhelp32Snapshot` refreshed every 5s (WMI fallback for Server Core/IoT). Provides parent name resolution. |
| `BehavioralCorrelationEngine` | Time-windowed (60s) multi-signal correlator. Fires composite `DetectionEvent`s via `IDetectionEngine.EmitAsync`. |
| `BeaconingDetector` | Statistical C2 beacon detection. Tracks inter-connection intervals. Fires when CV < 0.40 with 5+ observations. Multi-factor Authenticode trust verification. |
| `ScoringEngine` | Weighted multi-factor threat scoring with source weights, category base scores, corroboration bonuses. |
| `FileReputationEngine` | Local static PE/signer/ML plus bounded online SHA256 context. Static context and hashes cannot authorize process kills. |
| `DllUnloadEngine` | Unloads mapped modules that fail identity. Hijack-name plants quarantined on drop (file only, including steamapps). Temp modules the loading process tree extracted itself (`ModuleProvenance`, 4.0.6) are review-only, not killed. Never FreeLibrary lsass/csrss/wininit/DISM/NTLite. No VM_READ on games. |
| `ChainTracer` | Attack chain walker: kills non-critical processes in chain, quarantines binaries, removes persistence. |
| `IncidentResponseService` | Automated incident resolution: persistence removal, quarantine orchestration. Integrates with ChainTracer. |
| `VpnShieldEngine` | **v2.6.0.** Protective VPN-shield remediation for confirmed local network tampering. On the `Network Tamper: Local MitM Chain` composite (>=2 distinct tamper vectors: ARP/DNS/Route/Bridge/AdapterDown/WPAD/WiFiDeauth/WiFiEvilTwin), raises a userland RAS VPN tunnel (visible; `rasapi32`, no shell), asks `NetworkInterfaceGuard` to clean (unbridge / re-enable adapters / restore DNS), verifies clean for `CleanSweepsRequired` sweeps, then drops the tunnel. Fail-safe: holds the tunnel if not verified clean. Trusted `ProviderProfile` preferred; VPN Gate fallback only if opted in (logged as a tradeoff). Gated on `ProductPosture.AllowsVpnShield` (default off). New `ResponseAction.VpnShieldUp` (non-kill, ordered below KillProcess); never promoted to a process nuke on chain-confirm. |
| `IsolationResponseEngine` | Handles threats from isolated environments: ISO dismount, Docker stop+rm+rmi, Hyper-V/VM stop. |
| `DynamicRulesEvaluator` | Loads HMAC-signed JSON rules from `{BaseDirectory}/rules`. Install-entropy signing key; fail-closed if missing. Property allowlist + SecureCompare. |
| `ResponseCoordinator` | Per-PID semaphore-based response serialization. Prevents duplicate kills, supports escalation. |
| `ReinfectionCorrelator` | Tracks killed/quarantined hashes across reboots. Scans for reappearance of known-bad. |

### Orchestration Layer

| Component | Role |
|-----------|------|
| `GnyidaOrchestrator` | Central coordination: routes detections through incident grouping before response. Per-PID response locks. |
| `IncidentManager` | Groups detections into unified incidents by PID/parent/hash. Lifecycle: Open -> Active -> Responded -> Closed. |
| `MonitorRegistry` | Supervises all monitors with heartbeat tracking. Auto-restarts crashed monitors. Death fires anti-tamper. |
| `StartupSequencer` | Phased dependency-ordered boot: Infrastructure -> Engines -> Monitors -> Validators. |
| `ContextBus` | Thread-safe pub/sub for cross-monitor enrichment signals. Bounded channels, TTL-based expiry. |
| `MonitorGroup` | Infrastructure class grouping monitors with staggered startup, restart policies, health checks. |

### Infrastructure & Utilities

| Component | Role |
|-----------|------|
| `JsonlEventLogger` | JSONL output to events.jsonl. Thread-safe, rate-limited, size-rotated, self-healing. |
| `SecureCacheStore` | DPAPI machine-scope encryption + HMAC integrity for persisted cache files. |
| `HashReputationService` | Service-only bounded online SHA256 context with Unknown fallback; no runtime trust or reporting. |
| `QuarantineManager` | DPAPI machine-scope quarantine under `%ProgramData%\Gnyida\Quarantine`. Production path: SYSTEM+Admins FullControl (inherit) + Interactive this-folder-only List/Traverse (UAC-safe Explorer). Sample blobs stay unreadable to Users. Max 128 MB/file. Restore path-validated (no OS-critical write). Agent never creates the folder. |
| `SignerTrustService` | Centralized Authenticode verification (WinVerifyTrust + catalog fallback). Per-path verdict cache keyed on a size/timestamp/head-tail-hash fingerprint, bounded at 20,000 entries (evicted paths are re-verified). |
| `AllowlistService` | User/dev/gaming/publisher allowlists. President's Law rules never suppressed. |
| `SecurityValidation` | Input validation, Authenticode (embedded + catalog), process image path, OS-critical paths, private IP classification, constant-time `SecureCompare`. |
| `GnyidaMetrics` | Performance counters with histograms (P50/P90/P95/P99) for detection and response. |
| `GnyidaHealthCheck` | Structured health checks: process, memory, handles, log file, quarantine, thread pool. |
| `StartupSelfTest` | Verifies ETW, DPAPI, quarantine, log file, and rule loading before activating monitors. |
| `ThreatReportService` | Retired compatibility facade; performs no outbound reports. |
| `AutoIncidentReporter` | v1.7.7/1.7.8/1.9.3/1.9.4: Reportable-grade evidence packs, integrity seal (SHA-256+HMAC), victim affidavit, local ZIP export and national portal references; no automatic TI sharing. Chain-confirmed / composite nukes always write a pack. Coercion-toolkit packs add honest technical scope + optional harm checkboxes. Does not file police reports. |
| `CoercionAbusePolicy` | v1.9.4: Platform-agnostic classification of remote-control / surveillance / session-theft toolkit signals; pack + toast wording. Not chat moderation. |
| `GnyidaEventLogWriter` | v1.9.5: Critical-only Windows Event Log trail (Application/Gnyida). Self-disables on stripped Windows; JSONL remains primary. |
| `GnyidaEventLogHeartbeatService` | v1.9.5: Optional low-frequency Event Log heartbeat for SIEM gap detection. |
| `LawEnforcementPortals` | Country -> cybercrime portal directory (IC3, Action Fraud, MUP, ...); INTERPOL info-only. |
| `IoCScanner` | Loads threat intel indicators from DPAPI-encrypted external cache. |
| `InstallerHeuristics` | Installer name / Inno extractor / benign prefetch + **`IsLikelyInstallerPath`** (Downloads/Desktop/Program Files; not AppData\Roaming or bare Temp). Used for HighRisk demotion. |
| `HardeningModule` | Native C# hardening: service disabling, registry security settings, LGPO policy, ACL enforcement. |
| `UnifiedEtwSession` | Single real-time ETW session subscribing to 9 kernel/system providers via raw P/Invoke. |
| `EtwEventDispatcher` | Routes raw ETW events by provider GUID to typed telemetry objects. |
| Config integrity | `AntiTamperGuard` hashes `config.enc` + own binary. Disk JSON is not a config source. |
| `ProxyAuthHelper` | HMAC-SHA256 of `{timestamp}.{path}.{body}` with `ThreatReporting:ProxySharedSecret` (server-side secret; **not** install entropy). Headers: `X-Gnyida-Timestamp`, `X-Gnyida-Signature` only - never send the secret. |
| `ParentPidSpoofDetector` | Detects PPID spoofing via CreateToolhelp32Snapshot parent-child validation. |
| `SafeProcessExemptionRegistry` | Tracks processes confirmed safe by VerdictGateRule to prevent redundant scanning. |
| `FileVerdictAds` | Reads/writes ADS-based verdict tags on scanned files to avoid re-scanning. |
| `ToastService` | System toast notification delivery for user-visible alerts (Agent-side). |

---

## Detection Rules

### Tier 1 - Behavioral (active response allowed via President's Law)

| Rule | Category | Key Signals | Confidence Range |
|------|----------|-------------|-----------------|
| `LsassAccessRule` | CredentialDump | LSASS-targeting cmdline tokens, dump file names. Script-block text (4104) is observe-only (`PowerShell Script Text: Memory Dump Keywords`, Tier2) | 0.85-0.92 |
| `RansomwareDetectionRule` | Ransomware | Shadow copy deletion, bulk renames, I/O rate, 100+ extensions | 0.68-0.99 |
| `ReverseShellRule` | ReverseShell | PowerShell/pwsh encoded or inline TCP socket command loop; ordinary encoding stays LogOnly. See scope ([CHANGELOG.md](CHANGELOG.md), record "EXPLOIT_PAYLOAD_PROTECTION" in 3.3.9). | 0.85 terminal / 0.50 observe |
| `ThreatIntelInjectionRule` | ProcessInjection | Kernel-observed VirtualAllocEx, VirtualProtect RWX, APC, SetThreadContext | 0.72-0.93 |
| `PrivilegeEscalationRule` | PrivilegeEscalation | UAC bypass, token manipulation, named pipe impersonation, DLL hijacking | 0.80-0.95 |
| `AttackToolsRule` | SecurityEvasion | C2 frameworks, credential tools, AD tools, LOLBin abuse (60+ patterns) | 0.75-0.97 |
| `CampaignIocRule` | CampaignIoC | Known malicious hashes, domains, IPs, campaign patterns | 0.78-0.92 |
| `CampaignDetectionRule` | CampaignIoC | Multi-indicator campaign matching (CobaltStrike, QBot, Emotet, TrickBot) | 0.70-0.90 |
| `ClickFixDetectionRule` | ReverseShell | Paste-and-run / FakeCAPTCHA exploits from explorer/browser | 0.78-0.92 |
| `NpmSupplyChainRule` | SecurityEvasion | node/npm/yarn/pnpm spawning shell with download/encode patterns | 0.75-0.90 |
| `ChromeRemoteDebuggingRule` | CredentialDump | Browser launched with --remote-debugging-port by non-browser parent | 0.85 |
| `DllSideloadingDetectionRule` | ProcessInjection | Signed Microsoft utilities executing from user-writable paths | 0.80-0.90 |
| `VerdictGateRule` | AntiTamper | On-execute reputation check; blocks Malicious/HighRisk binaries | 0.80-0.95 |

### Tier 2 - Corroborating Signals (log only, feeds correlation engine)

| Rule | Key Signals | Confidence Range |
|------|-------------|-----------------|
| `UnsignedBinaryRule` | Unsigned binary outside system paths, staging path boost | 0.50-0.68 |
| `DynamicRulesEvaluator` | HMAC-signed JSON rules from install `rules/`; allowlisted fields only | varies (rule-defined; still Tier2-enforced at response) |

### Composite Detections (BehavioralCorrelationEngine)

Emitted as Tier1 `DetectionEvent`s directly via `EmitAsync`. Requires signals from different sources within a 60s window on the same PID.

| Composite | Confidence | Trigger Combination |
|-----------|-----------|---------------------|
| Active Ransomware Chain | 0.99 | 2+ distinct ransomware signals from different rules |
| Injected C2 Beacon | 0.98 | Kernel-observed injection + C2 network |
| Credential Dump + Exfiltration | 0.96 | LSASS/credential access + outbound network |
| In-Memory Implant Active | 0.96 | Memory anomaly (injection/RWX) + network callback |
| Named Pipe C2 + Network Beaconing | 0.95 | Suspicious named pipe + C2 network beaconing on same PID |
| Fileless Attack Chain | 0.95 | AMSI/ETW/security evasion + shell or C2 |
| DGA + C2 Beaconing | 0.94 | High-entropy/rapid DNS + periodic beacon |
| Token Theft + Lateral Movement | 0.93 | Token manipulation + RPC/SMB/pipe lateral movement on same PID |
| Dropped Payload Active | 0.93 | Unsigned/staged binary + C2 communication (catch-all) |
| Confirmed C2 Beacon: Unsigned Process | 0.88-0.93 | Unsigned binary + periodic beaconing pattern (staging path boost) |
| Spoofed Process Phoning Home | 0.92 | PPID spoofing + network communication |
| Evasion + Persistence Install | 0.91 | Security evasion + persistence mechanism |
| Covert C2: Unsigned + Sustained Connection | 0.90 | Unsigned binary maintaining 60s+ outbound connection |
| Escalation + C2 Channel | 0.90 | Privilege escalation + outbound C2 |
| Covert RAT: Unsigned + Hidden + Network | 0.88-0.92 | Unsigned from staging path + C2 network (recon activity boost) |

---

## Telemetry Types

| Type | Source | Consumed by |
|------|--------|-------------|
| `ProcessTelemetry` | `EtwProcessMonitor`, `WmiProcessMonitor` | All Tier1 rules, `TelemetryFusionEngine` |
| `NetworkTelemetry` | `NetworkMonitor`, `UnifiedEtwSession` (Kernel-Network) | `ReverseShellRule`, `BeaconingDetector` |
| `FileActivityTelemetry` | `FileActivityMonitor`, `UnifiedEtwSession` (Kernel-File) | `RansomwareDetectionRule` |
| `ThreatIntelTelemetry` | `EtwThreatIntelMonitor`, `EtwEventDispatcher` (ETW-TI events; stashes captured STACKWALK frames on `InjectionSuspectBoard`) | `ThreatIntelInjectionRule`; `EtwThreatIntelMonitor.ScanOneProcessStack` (off-thread unbacked-frame analysis) |
| `RegistryTelemetry` | `UnifiedEtwSession` (Kernel-Registry) | `RegistryMonitor` |
| `DnsTelemetry` | `UnifiedEtwSession` (DNS-Client) | `DnsQueryMonitor` |
| `FirewallTelemetry` | `UnifiedEtwSession` (Firewall) | `FirewallIntegrityMonitor` |
| `TaskSchedulerTelemetry` | `UnifiedEtwSession` (TaskScheduler) | `ScheduledTaskMonitor` |
| `DetectionEvent` (direct) | `NamedPipeMonitor`, `WmiPersistenceMonitor`, other monitors | Direct emission to `DetectionEngine.EmitAsync` |

---

## Response Actions

| Kind | When |
|------|------|
| `LogOnly` | Always for Tier2; consultant signals; Tier1 when `ActiveResponse=false` (lab/observe); allowlist demotion; IDE host protection |
| `NetworkIsolate` | Tier1: firewall block of **public** C2 IP (COM `INetFwPolicy2`); DNS flush (`DnsFlushResolverCache`); ARP entry purge (`DeleteIpNetEntry`). Skips private/LAN/link-local/multicast/CDN resolvers. Rate-limited (`MaxNetworkIsolatesPerMinute`, default 10). |
| `KillProcess` | Tier1 with kill authority, confidence gate, via ChainTracer / direct kill; budgets (`MaxKillsPerMinute`, default 15) |
| `KillProcessTree` | Same as above but walks and kills entire process tree |
| `Quarantine` | DPAPI-encrypted file quarantine to `%ProgramData%\Gnyida\Quarantine` (<=128 MB; OS-critical paths refused; Interactive browse-only on the folder) |
| `QuarantineAndKill` | Kill process + quarantine binary + place lock file |
| `RemoveRegistryEntry` | Removes malicious autorun/service/COM entries, only at the exact roots in `RegistryRemovalPolicy` and only while the live value still matches the observation (3.7.1) |
| `DismountVolume` | Dismounts ISO/VHD drives hosting threats; the backing `.iso`/`.img` is moved to the vault, not deleted (3.7.1). SUBST drives are dismounted by `VolumeMountMonitor`, which reports creator/persistence candidates as Tier2 and kills nothing |
| `RemoveCert` | Removes explicitly distrust-listed certificates, subject to authorization and store outcome verification |
| `RemoveCertAndKillAdder` | Removes planted certificate + kills the process that installed it (BYOVD cert-trace) |

### ActiveResponse model (current)

`AdvancedResponseEngine.HandleAsync` returns a `ResponseExecutionResult`. Each effect
records its action, target, status and verification detail. `response_result` log records
carry the final receipt; existing `response` records include it in `Execution`. A normal
Task return, an action name or traversal completion is not evidence of successful mutation.

The same receipt is passed to automatic evidence generation and included as
`response_execution.json` under the pack's integrity manifest. Human-readable reports and
affidavit templates distinguish authorized/requested actions from recorded outcomes;
absence of a receipt is explicitly unverified. Tray success notifications require a
verified receipt matching the pending detection PID. Reinfection tracking requires a
verified process-exit effect for the target, independently of other cleanup outcomes.

`ResponseCoordinator` marks `Verified` only when a completed receipt verifies every
required effect for the requested action. It caches that exact action for deduplication;
other action kinds and unsuccessful attempts remain eligible for execution. The orchestrator
passes the incident ID explicitly, including for host-wide detections without a process PID.

DLL executors attach their already completed receipt through an internal, non-serialized
field. These report-only outcomes bypass action deduplication/locking and do not execute
the remediation again. Serialized telemetry and metadata dictionaries cannot supply that
receipt or acquire response authority from it.

Incidents expose `ResponseStatus`, `LastResponse` and up to 16 recent `ResponseAttempts`.
`Responded` means the requested response effects were verified, not that the host is clean.
Failed, refused, attempted and partial responses remain active; a later log-only observation
does not erase their state. New actionable evidence reopens a previously responded incident.

Read-back verifies process exits, vault/source presence, firewall rule configuration and
active profile state, registry absence and certificate absence in each inspected store.
It does not establish end-to-end network isolation or independently validate encrypted
vault contents. VPN/ISO/container/VM APIs that provide no final-state receipt are explicitly
reported as attempted, never inferred successful from Task completion. Windows execution
of these native paths remains a required validation step.

High-confidence, authorized Tier1 detections may act immediately. Tier2 is always LogOnly.
Correlation remains available for composite detections and explanations; it is not a
configurable waiting mode. Action-specific checks, protected-process exclusions and response
budgets continue to apply.

| Source | Behavior |
|--------|----------|
| `Gnyida:ActiveResponse` | Always armed; the compatibility setter cannot disable response |
| `Gnyida:ChainConfirmMinSignals` / `ChainConfirmWindowSeconds` | Correlation settings; not a prerequisite for every Tier1 response |
| `Gnyida:SilentObserve` | Controls existing notification/evidence behavior; does not disable authorized response |
| DLL remediation | Identity failure on a mapped module can trigger process containment and quarantine; a disk plant alone never authorizes killing its writer |
| Process containment | Snapshot and rescan descendants, pin native process handles, reject reused parent identities and protect each target individually. Verify observed exits; report incomplete discovery or failures explicitly |
| DLL containment report | Separate detected, quarantined, already absent, deferred and failed files. Successful process containment requires verified root/descendant outcomes, independently of disk cleanup |
| Central checks | `ResponsePolicy` classification, `AdvancedResponseEngine` Tier2 gate and action-specific policies |

---

## Key Design Rules

- **Dependency Injection** - all components receive dependencies via constructor injection
- **No static mutable state** - `ConcurrentDictionary`, `Channel<T>`, `SemaphoreSlim` for shared state
- **Cancellation preferred** - prefer `Task.Delay(ct)` / async loops. Some short `Thread.Sleep` remain in Agent STA paths, USB PnP settle delays, and Service main keep-alive (`Timeout.Infinite`)
- **No silent failures** - all exceptions caught and logged; monitors fail independently
- **Graceful degradation** - ETW -> WMI fallback; ThreatIntel ETW unavailable -> continue without
- **Startup self-test** - Verifies ETW, DPAPI, quarantine, log file, and rule loading before activating monitors
- **Tier2 enforcement** - `AdvancedResponseEngine` hard-codes `LogOnly` for all `Tier2Indicator` events regardless of configuration
- **Consultant signals never escalate** - `DetectionEngine` refuses Critical re-promotion when `Metadata.ConsultantSignal=true`
- **Deduplication** - `DetectionEngine` suppresses identical `(RuleName, ProcessId)` pairs within 10s (Tier1) / 30s (Tier2)
- **Bounded telemetry** - detection queue capacity 10_000, `DropOldest` under flood
- **All file reads use `FileShare.ReadWrite | FileShare.Delete`** - Gnyida observes, never obstructs
- **Monitors are grouped by function and priority** - critical self-protection first, peripheral last
- **Response path: prefer native APIs** - kill/firewall/DNS/ARP use COM/P-Invoke. **Exceptions still present:** installer `sc.exe`/`takeown`/`icacls`; hardening/LGPO/`secedit`; some monitors still call `netsh` (WFP export, IPSec show, Cast allow rules). Goal is no LOLBins on the kill hot path
- **No offensive deception tactics** - removed to avoid AV heuristic false positives on the Gnyida binary

---

## Logging

`JsonlEventLogger` writes service events to `%ProgramData%\Gnyida\events.jsonl` and agent events to `%LocalAppData%\Gnyida\Agent\events.jsonl` by default. Each destination has its own audit directory; dashboard and tray readers consume both sources.

- Thread-safe via `SemaphoreSlim`
- `System.Text.Json` only - no string-built JSON
- Size-based rotation at 20 MB, up to 5 rotated files
- Rate-limited: max 1000 entries/second, burst of 5000
- Writers use `FileShare.Read | FileShare.Delete`: readers remain permitted and competing writers are rejected.
- Self-healing: retries opening after failures and counts dropped events; never renames an active writer's file.

---

## Unified ETW Session Architecture

Single real-time ETW trace session replacing per-monitor polling:

```

                    UnifiedEtwSession                                  
   Single real-time trace session (GnyidaUnifiedTrace)              
   64 buffers x 256KB, QPC timestamps, AboveNormal priority          
                                                                      
   PROVIDERS:                                                         
   1. Microsoft-Windows-Kernel-Process     -> ProcessTelemetry        
   2. Microsoft-Windows-Kernel-File        -> FileActivityTelemetry   
   3. Microsoft-Windows-Kernel-Registry    -> RegistryTelemetry       
   4. Microsoft-Windows-DNS-Client         -> DnsTelemetry            
   5. Microsoft-Windows-Threat-Intelligence-> ThreatIntelTelemetry    
   6. Microsoft-Windows-PowerShell         -> ProcessTelemetry (4104) 
   7. Microsoft-Windows-Firewall           -> FirewallTelemetry       
   8. Microsoft-Windows-TaskScheduler      -> TaskSchedulerTelemetry  
   9. Microsoft-Windows-Kernel-Network     -> NetworkTelemetry        
  10. Microsoft-Windows-WMI-Activity       -> WMI persistence (5861)  

```

- **P/Invoke only**: Raw Win32 ETW APIs. No TraceEvent NuGet (embeds AV-triggering strings).
- **Single thread**: ProcessTrace blocks on a dedicated background thread.
- **Graceful degradation**: If ETW session fails, all monitors continue with poll-based implementations.
- **WMI deduplication**: When ETW is active, `WmiProcessMonitor.Disable()` prevents duplicate events.

---

## v1.6.8 Additions

### New Monitor: BrowserC2Guard (Group 3: CredentialProtection)

Full browser-based C2 detection expanding `ChromeRemoteDebuggingRule`:

| Detection Mode | Confidence | Response |
|----------------|-----------|----------|
| Headless Chrome-as-proxy (debug port + non-browser parent) | 0.78-0.90 | KillProcessTree |
| CDP session hijacking (non-browser WebSocket to debug port) | 0.88 | NetworkIsolate |
| Extension manifest: dangerous permissions (debugger, nativeMessaging, proxy) | 0.55-0.78 | LogOnly |

### Expanded Monitors

| Monitor | What was added |
|---------|----------------|
| `EtwThreatIntelMonitor` | VirtualQueryEx-based detection of unbacked RWX regions in high-value targets (ALLOCVM_REMOTE + PROTECTVM_REMOTE effects). Runs every 3rd cycle. Provider GUID `{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}`. |
| `SyscallStubMonitor` | Indirect syscall / Hell's Gate table detection via ReadProcessMemory. Scans non-image executable memory for well-formed `mov r10,rcx; mov eax,SSN; syscall; ret` or copied ntdll prologues. Fires at 3+ distinct SSNs (0.92). Name-based JIT skips are not used. |
| `PrintSpoolerMonitor` | PrintNightmare-class exploitation: baselines printer driver DLLs, detects new unsigned DLLs in spool\drivers, catches spoolsv.exe spawning unexpected child processes. |
| `WslMonitor` | Container-to-host lateral movement: (1) WSL writing to sensitive host paths via /mnt/c/, (2) WSL interop spawning security-sensitive Windows .exe, (3) Docker overlay filesystem processes accessing host resources. |

### New Composite Detections (BehavioralCorrelationEngine)

| Composite | Confidence | Trigger Combination |
|-----------|-----------|---------------------|
| Named Pipe C2 + Network Beaconing | 0.95 | Suspicious named pipe + C2 network beaconing on same PID |
| Token Theft + Lateral Movement | 0.93 | Token manipulation + RPC/SMB/pipe lateral movement on same PID |

### ContextBus Integration (v1.6.8)

| Monitor | Signal Published | Consumed By |
|---------|-----------------|-------------|
| `NamedPipeMonitor` | `NamedPipeSignal` | BehavioralCorrelationEngine, ChainTracer |
| `TokenTheftMonitor` | `TokenTheftSignal` | BehavioralCorrelationEngine, ChainTracer |

---

## v1.7.0 Additions

### Enhanced Monitor: DriverLoadMonitor - BYOVD Certificate Tracing

Full cert-revocation chain for BYOVD attacks. When a vulnerable/suspicious driver is detected, Gnyida now traces back to the signing certificate and revokes it if planted.

| Capability | Description | Confidence | Response |
|------------|-------------|-----------|----------|
| Cert extraction | Authenticode cert extracted from detected .sys binary | - | - |
| TrustedPublisher plant detection | Checks if signing cert is in TrustedPublisher store (not a known public CA) | 0.95 | RemoveCertAndKillAdder |
| Root CA plant detection | Checks if cert issuer is a planted Root CA (fake Chromecast/IoT CA pattern) | 0.95 | RemoveCertAndKillAdder |
| Cross-driver scan | After cert revocation, scans System32\drivers for other .sys files signed by same cert | 0.93 | Disable+Delete service |
| CurrentUser store coverage | Also checks CurrentUser\TrustedPublisher and CurrentUser\Root | 0.95 | RemoveCertAndKillAdder |

**Attack chain closed:**
```
1. Attacker plants fake cert in TrustedPublisher
2. Attacker signs driver with that cert -> Windows DSE validates
3. Gnyida DriverLoadMonitor detects new kernel driver (Event 7045 / registry / .sys drop)
4. Cert-trace: extracts Authenticode cert -> finds it in TrustedPublisher -> NOT a public CA
5. Fires RemoveCertAndKillAdder -> cert removed from store
6. Scans System32\drivers -> disables all services using that cert
7. Driver cannot be reloaded (DSE will now reject it)
```

**Public CA protection:** Well-known vendor and CA certs (DigiCert, Microsoft, NVIDIA, Intel, Realtek, etc.) are never revoked - only non-public planted certs trigger revocation.

---

## v1.7.4 Additions (historical; current policy takes precedence)

### ThreatIntelFeedBlocker (historical v1.7.4; retired in 3.2.3)

The table below records the former implementation, not current runtime behavior.

| Item | Value |
|------|--------|
| Feeds | Spamhaus DROP, Feodo Tracker recommended, EmergingThreats block list |
| Refresh | Startup (+45s delay) then every 4h |
| Firewall | COM `HNetCfg.FwPolicy2` batch rules (100 IPs/rule, IN+OUT), max 5000 rules / 2000 IPs per feed |
| Connection check | Every 30s against active established TCP remotes; Tier1 + `NetworkIsolate` on hit |
| CIDR policy | Prefix /8-/32 only (rejects /0-/7) |

### LnkShortcutMonitor (Service - CoreDetection)

| Item | Value |
|------|--------|
| Mechanism | FileSystemWatcher `*.lnk` + full initial scan |
| Paths | All `C:\Users\*\Desktop|Start Menu|Taskbar|Startup` + Common Desktop/Programs/Startup |
| Resolution | COM `IShellLink` + binary UNC fallback |
| Detections | UNC target, `search-ms:`/`ms-msdt:`/`http(s):`, LOLBin+remote args |
| Response | Tier1 + Quarantine (delete fallback) |
| Note | Sole LNK guard - poll-based `LnkUncGuard` heuristics folded in; not dual-registered |

### Agent user-session ports (from PowerShell Detection/)

| Monitor | Interval | Response |
|---------|----------|----------|
| `ScarewareWindowMonitor` | 10s | Tier1 + KillProcessTree (scareware >=2 keywords / fake system title) |
| `CursorTakeoverMonitor` | 3s sample | Tier2 LogOnly (low velocity variance + motion) |
| `CookieIntegrityMonitor` | 5 min | Tier2 LogOnly (Chrome/Edge/Brave cookie DB hash change) |

---

## v1.8.1 Additions

### Security audit remediations + doc/code parity

| Item | Value |
|------|--------|
| Proxy auth | `ProxyAuthHelper` / Worker: HMAC only; **no** cleartext `X-Gnyida-Auth` |
| Telemetry queue | `Channel.CreateBounded` 10k DropOldest |
| Dynamic rules | Property allowlist; SecureCompare HMAC; async reload debounce |
| Consultant | Sticky Tier2 + LogOnly (no scoring kill escalation) |
| BYOVD neutralize | Exact thumbprint only; stop service + SCM key; **no** `System32\drivers` file delete |
| NetworkIsolate | Private/LAN/multicast denied; ARP entry flush restored via `DeleteIpNetEntry` (native) |
| Quarantine | Production ACL SYSTEM+Admins; Agent never mkdir; 128 MB cap; restore path guards |
| Diagnostics | ProgramData\Gnyida ACL locked before early service traces |
| Installer demotion | `IsLikelyInstallerPath` required for HighRisk->Tier2 demotion |
| Tests | `V181SecurityHardeningTests`; full suite ~945 |

### Restored capability (ARP flush)

| Item | Detail |
|------|--------|
| Original | v5.9.0 (`4e92102`, **Gorstak**): NetworkIsolate = firewall + `arp -d` + DNS flush |
| Dropped | During LOLBin-free rewrite of `AdvancedResponseEngine` (`8d47e14` chore:update / COM firewall era) - shell `arp.exe` removed, native replacement not added |
| Restored | v1.8.1: `FlushArpEntry` via `iphlpapi!DeleteIpNetEntry` (no process spawn) |

### Not missing (clarifications)

| Design name | Reality | Who |
|-------------|---------|-----|
| `ConfigIntegrityMonitor` | Never a standalone class; logic in `AntiTamperGuard` | Doc naming only (clarified v1.7.0, Gorstak) |
| Tray `ShowBalloonTip` | Intentionally removed - WpnService hardening deadlocks STA | Gorstak (v1.4.x / tray rewrite); use Settings UI + event log |
| `BrowserCredentialTheftRule` | Never implemented as `IDetectionRule`; covered by `BrowserCredentialGuard` | Backlog only |

## v1.8.0 Additions

### TokenTheft false-positive hardening

| Item | Value |
|------|--------|
| Problem | Built-in `Memory Compression` / `Registry` (SYSTEM token, empty image path) treated as potato/token theft -> kill-grade + police packs every cooldown |
| Fix | Expanded OS allowlists; empty path not suspicious; empty path + OS name skipped; unknown empty path LogOnly 0.55 only |
| Cooldown | Per-PID/rule alert cache 60 minutes (was 5) |
| Packs | `AutoIncidentReporter.IsTokenTheftOsFalsePositive` blocks LE packs for those FPs; Token Theft pack cooldown >= 1 hour |
| Tests | `V180FeatureTests` |

## v1.7.9 Additions

### Agent Settings UI

| Item | Value |
|------|--------|
| Entry | Tray **Settings** (bold) / double-click |
| Form | `AgentDashboardForm` - WebView2 shell hosting the embedded dashboard on localhost:19845 (no IE11 fallback since 3.8.4) |
| Page | `src/Gnyida.Agent/Dashboard/dashboard.html`, an embedded resource served by `DashboardHtml.GetHtml()`; light and dark theme follow Windows unless chosen in the sidebar |
| Pages | Protection: Overview, Activity, Scan, Quarantine - Tools: Program inspector, Personal safety, Report to police - System: Protection health, Diagnostics, About |
| Filing | Edit affidavit in web UI -> Save Affidavit API call -> Send Report opens national portal link; pack folder path shown |
| Prefs | `%LocalAppData%\Gnyida\user_report_prefs.json` |
| Not exposed | ActiveResponse toggle (service-only); balloon tips |

## v1.7.8 Additions

### Reportable-grade evidence quality

| Item | Value |
|------|--------|
| Policy | `ReportableGradeOnly` (default true); MinConfidence 0.85; kill floor 0.80 |
| Seal | `MANIFEST.sha256` + machine-bound `MANIFEST.hmac` + `evidence_manifest.json` |
| Affidavit | `victim_affidavit.txt` (post-seal fill; excluded from hash list) |
| Custody | `chain_of_custody.txt` (timeline + handoff table; excluded from hash list) |
| Export | `.zip` + `.zip.sha256` |
| Verify | `AutoIncidentReporter.VerifyPackIntegrity` |

## v1.7.7 Additions

### Automatic attack incident reporting

| Item | Value |
|------|--------|
| Hook | `GnyidaOrchestrator.ProcessDetectionAsync` after response (async, non-blocking) |
| Pack root | `%ProgramData%\Gnyida\IncidentReports\AUTO_*` |
| TI share | Removed in 3.2.3; packs remain local and legacy settings cannot enable uploads |
| LE filing | Human: national portal URL embedded in pack + toast |
| Not supported | Direct INTERPOL / police API auto-file (does not exist for consumers) |

Config section: `AutoIncidentReporting` (see CHANGELOG 1.7.7 / 1.7.8).

## v1.7.6 Additions (superseded in v2.6.9)

### Forum.hr policy: removed in v2.7.6, RE-ADDED as a default block in v2.8.7 (history)

The forum.hr hosts-file block and wildcard NRPT rule (restored in v2.6.9 after the v1.7.6
`ForumHrWatchMonitor` was deleted) were **removed entirely in v2.7.6**, then **re-added in v2.8.7**
as a default block - this time through the generic `RuntimeBlocklistService` rather than a
hardcoded special case. Current state:

| Item | Value |
|------|--------|
| Hosts baseline | `HostsFileGuard` enforces the localhost/loopback header only (`HostsBaselineLines`). No external domain is baked into the baseline |
| Runtime blocklist | `RuntimeBlocklistService` is the shared runtime block surface (`BlockDomain`/`UnblockDomain`/`BlockIp`/`UnblockIp`, persisted). `forum.hr` is seeded as a default block on first run (guarded by a persisted seed marker so an explicit unblock survives restarts) |
| Enforcement | `HostsFileGuard.EnforceConfiguredBlocks` enforces the **union** of `RuntimeBlocklistService` and the operator `EnforcedDomainBlocks`/`EnforcedIpBlocks` arrays: domain = hosts line (apex + `www`) + wildcard NRPT (`.domain` -> `0.0.0.0`); IP = in/out firewall rules. Posture-gated (`MayEnforceConfiguredBlocks`), self-healing on the 30s scan |
| Un-block (deliberate) | A block is torn down only when it drops out of the desired set (wildcard NRPT rule and firewall rules deleted; hosts-file sinkhole lines are never cleared to prevent threats from auto-allowing themselves). The old automatic startup `CleanupRetiredForumHrArtifacts` un-block was **removed in v2.8.7** - machines are no longer blindly un-blocked |
| Reusable capability | `BuildDomainNrptRule(ruleGuid, domainSuffix, sinkhole)` builds the wildcard NRPT rule; `NrptRuleGuidForDomain` derives its stable GUID |
| Behavioral pairing | The forum.hr *behavior* (a page taking control of a browser) is caught by `LocalControlChannelMonitor.ClassifyPairing` regardless of domain; `GnyidaConfig.RiskyPairingOrigins` (seeded with `forum.hr`) is an aggravator only, never a verdict |

## v1.7.5 Additions

AV-safe PowerShell residual ports. **Not** included (high AV heuristic risk): KeyScrambler keyboard injection, FocusLock network lockdown, Preferences JSON mutation, mass browser kills.

### HardeningModule (install / ApplyOrFail)

| Capability | Source | Mechanism |
|------------|--------|-----------|
| Defender ASR | Windows administrator policy | Gnyida neither writes nor relies on Defender ASR configuration; local registry state cannot prove enforcement |
| Credential residual | `Creds.ps1` | `RunAsPPL=1`, `DisableDomainCreds=1`, `CachedLogonsCount=2`, WDigest off |
| Browser residual | `Browsers.ps1` | WebRTC localhost IP handling policy (Chrome/Edge/Brave); CRD remote-access host policies off; disable `chrome-remote-desktop-host` / `chromoting` |

### RemoteSessionGuard (Service - CredentialProtection)

| Item | Value |
|------|--------|
| Source | `Credentials/ES.ps1` |
| Mechanism | `WTSEnumerateSessions` + `WTSLogoffSession` (no qwinsta/rwinsta shell) |
| Interval | 5s |
| Terminate | Non-console Active/Connected/Disconnected remote sessions |
| Never | Session 0, active console session id, WTSListen/Init/Down/Reset stubs |
| Response | Force logoff + Tier1 LogOnly (0.92) |

---

## Hardening at install (HardeningModule.ApplyOrFail)

Applied once at service start (best-effort, non-fatal failures):

1. DLL search path restriction (`SetDllDirectory` / `SetDefaultDllDirectories`)
2. **IPSec GSecurity (v1.8.3):**
   - **Default:** attack-only ports (Telnet, rsh/rlogin/rexec, TFTP, RPCBind, classic RAT ports 666/1337/4444/31337/...). **Not** SSH/RDP/SMB/SOCKS/Docker/DB.
   - **`RestrictivePortHardening: true`:** also blocks the broader service set (SSH, RDP, SMB, WinRM, DBs, discovery, ...).
   - **3.9.0:** the always-on inbound set also covers services Windows PCs commonly expose once an app or firewall prompt adds an allow rule: web servers (80, 443, 8080, 8443), printing (515, 631, 9100), media streaming (554, 10243), PPTP server (1723), Hyper-V VMConnect (2179), network discovery (3702/udp, 5357, 5358), Connected Devices (5050/udp), Delivery Optimization LAN peers (7680), direct VNC/TeamViewer/AnyDesk (5800, 5901, 5938, 7070), Windows Admin Center (6516) and WinRM compat (47001). These are inbound only; outbound use, replies and loopback are untouched.
3. Safe Mode registration + inbound RPC dynamic block (lateral movement). **3.9.0:** the RPC dynamic range 49664-49699 is a compiled `PortBlockSpec` range (`Gnyida-PortBlock-6-1-49664-49699`), blocked from every remote address and verified/repaired with the other owned port rules. The v1.4.2 `Gnyida-Block-Remote-RPC-Ephemeral` rule (LocalSubnet only, never repaired) is removed only after the compiled range is verified in place.
4. **Service disable (v1.8.3):** always Telnet + Remote Registry; RDP/SSH/WinRM/TeamViewer/UPnP only if restrictive
5. Registry security (LSA, TLS 1.3, SEHOP, Spectre/Meltdown, AlwaysInstallElevated, SMB signing, LLMNR off, firewall profiles). SMB and DNS-client settings apply only when the corresponding Windows service is installed. Remote WMI/WinRM registry clamps only if restrictive
6. DEP AlwaysOn (`bcdedit /set nx AlwaysOn`)
7. LGPO import of embedded `GSecurity.inf` (only remaining intentional shell-out for policy template)
8. Credential hardening residual, browser/CRD policy hardening

Self-heal loops: `IPSecIntegrityGuard` (30s, rebuilds current profile), plus various integrity monitors. Defender ASR remains under Windows administrator policy control.

### Response posture (v1.8.3)

| Class | Behavior |
|-------|----------|
| Confirmed attack (LSASS, ransomware, injection, BYOVD, SYSTEM token, composites) | Authorized kill/quarantine/isolate when `ActiveResponse` |
| Weak user-activity heuristics (shell+port, Downloads net, SeImpersonate alone, rclone, unusual subnet) | **LogOnly** at emit + `AdvancedResponseEngine.IsObserveOnlyUserActivityHeuristic` safety net |

---

## v2.2.5 Additions

Module identity is the PE-map backbone. Count is not a signal.

| Item | Reality in 2.2.5 |
|------|------------------|
| `ModuleIdentity` | Path tree + Microsoft signature allow/deny. Keep: Windows/Edge WebView/GPU/.NET/WebView2 user-data, process image, app dir except unsigned sideload names, Microsoft-signed Program Files, exact-hash `ApprovedBundledModules` |
| `DllUnloadEngine` | Unloads mapped modules that fail identity. Hijack-name plants quarantined on drop (file only). explorer/svchost scanned. Never FreeLibrary lsass/csrss/wininit/DISM/NTLite |
| `MemoryBehaviorAnalyzer` | 5s identity scan. "Module Count Growth" removed |
| `EtwThreatIntelMonitor` | Ceprkac/WebView2/browsers high-value. MZ or compact unbacked RWX -> strip execute. Large non-MZ JIT ignored |

## v2.2.4 Additions

Generic CVE-class coverage. Does not patch kernel races. Folder `Monitors/` is file layout; types live in `namespace Gnyida.Core`.

| Item | Reality in 2.2.4 |
|------|------------------|
| Kernel EoP loaders | `CveClassCoverageMonitor` - exploit/CVE/Device\\Afd shape from staging. Composite `Kernel Exploit Loader Chain` |
| Installer / winget | MSI from staging; ms-appinstaller; AlwaysInstallElevated. Composite `Installer / Package Manager EoP Chain` |
| MOTW / ISO / ClickFix | Delivery-folder sensors (PE **and script droppers** missing MOTW, v2.3.5); game ISOs LogOnly. Composite `MOTW Bypass Execution Chain` |
| WPAD / PAC proxy hijack | `WpadProxyMonitor` - rogue `AutoConfigURL` / DHCP Option 252 (v2.3.5). Composite `WPAD Proxy Hijack Chain` |
| VS Code SFB | Encoded shell from Code/Cursor. Composite `VS Code Workspace Abuse Chain` |
| unionfs | User-writable isolation-filter .sys (CVE-2026-72971) |
| CveShield | Windows OS-class KEV matches WorkstationOs; no synthetic PoC hashes |
| Patch Tuesday | Toast if last CU is before the latest second Tuesday (7-day grace) |
| Namespace | `V217Hardening.cs` is `Gnyida.Core` - there is no second monitor type universe |

## v2.2.3 Additions

August 2026 Patch Tuesday userland coverage. Does not patch kernel races.

| Item | Reality in 2.2.3 |
|------|------------------|
| Dream Job | `DreamJobCampaignMonitor` + campaign/IOC rules + SHA-256 seed. Composite `Lazarus Dream Job Chain` |
| KEV posture | Win11 26100/26200 UBR below 9168 -> LogOnly + critical toast. Never auto-patch |
| LegacyHive | Loaded HKU for a user who is not logged on; hive-path reparse. Composite with token/UAC |
| Cloud Files / ShieldBreak | Unknown CfApi sync roots; staging placeholders. OneDrive placeholders are not junction kills |
| `IoCScanner.AddHashes` | Union; CveShield dummy salts no longer wipe campaign hashes |

---

## v2.2.0 Additions

Honest remediations. Several 2.1.8 "fixes" were not in force until this version.

| Item | Reality in 2.2.0 |
|------|------------------|
| Dashboard auth | `LoopbackDashboardAuth` - Authorization Bearer for `/api/*`; `?token=` only for `GET /` and `/ws/events`. Referer is ignored. 3.7.1: the token is never embedded in HTML; a bare `GET /` gets a secret-free bootstrap page. `DashboardRequestGuard` pins `Host`/`Origin` and supplies the CSP. Tray opens `DashboardLaunchUrl`. |
| V217 monitors | Registered in MonitorGroups (see inventory above). Dead code until 2.2.0. |
| Honeypot DLLs | `{install}\honeypot\` only - never `version.dll` next to Gnyida.exe |
| EDR-killer names | LogOnly observe fuel, not President's Law |
| Game reputation skip | `ShouldSkipReputationForGamePath` - user profile / Temp / Desktop cannot skip |
| ChainTracer | System32 / SysWOW64 only (`Windows\Temp` is quarantinable) |
| AgentWatchdog | Install-dir image path; `lpApplicationName`; same Authenticode publisher; unsigned pair Debug-only |
| DriverLoadMonitor | Interactive user profile roots; Event 7045 PID; pre-existing RTCore logged |
| BrowserC2Guard | Per-user LocalAppData extension trees, not SYSTEM profile |
| GSecurity.inf | Password length 12 + complexity; audit on; FIPS not touched |
| Worker | `RATE_LIMITER.limit` after HMAC; MB `/report/hash` is lookup+comment |
| EncryptedConfigStore | `SCFG2` HMAC envelope; leftover JSON cannot disable compiled response policy |
| President's Law | No DnsAnomaly / NetworkAnomaly |
| Tests | `V220SecurityHardeningTests` |

## v2.1.8 Additions

### New Components (previously undocumented)

| Component | Location | Role |
|-----------|----------|------|
| `WebDashboardService` | Gnyida.Agent | Local HTTP dashboard (`http://localhost:19845`); CSRF + bearer from tray `?token=` (Referer is not auth) |
| `DashboardHtml` | Gnyida.Agent | Static HTML/CSS/JS generator for the web dashboard |
| `ScanEngine` | Gnyida.Core | On-demand file/directory scan engine; powers `/api/scan` from dashboard and `scan` IPC command |
| `GpuProcessMonitor` | Gnyida.Core/Monitors | Detects crypto-mining via GPU compute usage patterns (non-gaming, non-video processes) |
| `LegacyVerdictSidecarPurgeService` | Gnyida.Core | Cleanup service for deprecated verdict sidecar files from pre-ADS versions |
| `BulkTransferNoise` | Gnyida.Core | Noise suppression for legitimate bulk transfer clients (torrent, P2P, aria2) |
| `EnrichmentSignals` | Gnyida.Core | Cross-monitor enrichment signal types for ContextBus pub/sub |

### Security Fixes (v2.1.7)

| Fix | Description |
|-----|-------------|
| RT-2026-H1/H3 | Binary integrity hash verification before Agent launch (AgentWatchdog + self-restart + AntiTamperGuard) |
| RT-2026-M1 | Worker: nonce consumed AFTER HMAC verification (prevents DoS via pre-consumption) |
| RT-2026-M3 | WebDashboard: bearer from tray launch URL; Referer never grants access (closed in 2.2.0) |
| RT-2026-M4 | Worker: input validation on /report/hash, /report/url, /report/ip before upstream forwarding |
| RT-2026-M5 | Worker: removed X-Forwarded-For IP fallback, error message leak, updated to v2.1.7 |

### New Detection Capabilities (v2.1.7)

| Component | Category | Description |
|-----------|----------|-------------|
| `AmsiIntegrityCheck` | Anti-Tamper | Verifies AmsiScanBuffer/AmsiOpenSession prologues against startup baseline (detects VEH/breakpoint/patch AMSI bypass) |
| `EdrKillerDetectionMonitor` | Observe (v2.2.0) | Name-only LogOnly on known EDR-killer process names. Rename bypasses. Wired in 2.2.0. |
| `KernelModuleAuditMonitor` | SystemIntegrity | NtQuerySystemInformation(SystemModuleInformation) enumeration; detects stealth driver loads bypassing SCM events |
| `TokenPrivilegeAuditMonitor` | CredentialProtection | Enumerates processes holding SeDebugPrivilege/SeImpersonate from non-admin paths (potato attacks, token theft) |
| `HoneypotDllMonitor` | Anti-Tamper | Plants decoys in `{install}\honeypot\` (v2.2.0). Not next to Gnyida.exe. |
| `DecoyPipeMonitor` | Anti-Tamper | Retired in 3.7.4 (see CHANGELOG) |
| Critical response budget | Response | Chain-confirmed multi-signal detections bypass per-minute rate limit (separate unlimited budget) |

---

## Remaining Backlog

- [x] **Agent-side monitor documentation** - Inventory complete as of 1.7.5 (includes 1.7.4 PS ports).
- [x] **design.md <-> code parity (1.8.1)** - ActiveResponse model, proxy auth, NetworkIsolate ARP, quarantine ACL, BYOVD neutralize, consultant sticky LogOnly.
- [x] **NetworkIsolate ARP flush** - Restored as native P/Invoke (was shell `arp -d` in v5.9.0).
- [ ] **BrowserCredentialTheftRule** - Never a removed type; optional standalone rule (monitor already covers).
- [x] **Authenticated Service<->Agent IPC** - v2.0 HMAC-SHA256 auth with nonce replay prevention on named pipe (`ServiceAgentIpcHost`).
- [ ] **Installer per-file ACL race** - Upgrade still broad `takeown`/`icacls` window.
- [ ] **LSA/TPM third factor for entropy** - Cache/rule HMAC still MachineGuid + `.install_entropy`.
- [ ] **ThreatIntelFeedBlocker PID attribution** - `IPGlobalProperties` lacks PID; connection hits currently alert without owning process kill.
- [x] **Online reputation retired (3.2.3)** - CIRCL/MB/VT transport removed; there is no live client pinning task.
- [ ] **KeyScrambler / FocusLock** - Intentionally not ported (AV heuristics / high operational cost).
- [ ] **Further unit tests** - More coverage still welcome for NamedPipe/RpcLateral/CloudSync/EtwProvider/BrowserC2 (partial coverage exists in V16x-V18x suites).


## Reliability and offline investigation additions

The product and diagnostic CLI target Windows/.NET Framework 4.8. `SensorProgress`
tracks successful collection cycles; `MonitorGroup` reports task liveness separately.
ETW session health uses read-only ControlTrace queries and provider-enable results;
`TelemetryQueue` counts actual DropOldest evictions and stamps enqueue time with a
monotonic clock. Metrics expose queue depth, age and wait P95 through both IPC and disk.
`VisibilityGapTracker` coordinates subsequent module and host-inventory reconciliation
at their existing bounded cadences (five and two minutes respectively).

`EvidenceLedger` writes a daily chained companion to the original audit. Optional
incident-summary checkpoints can be anchored by the Worker in KV. `DetectionReplay`
reuses weighted correlation with an injected historical clock and no response engine.
`RestoreTransaction` journals explicit restores and retains the vault. The diagnostic
CLI verifies chains/manifests, inspects interrupted restores and exports allowlisted,
redacted investigation copies. See `tools/Gnyida.Diagnostics/README.md` for contracts.


## Log-derived reliability corrections

The service owns its events and audit directory. The interactive agent writes its own events and audit chain under LocalAppData/Gnyida/Agent (or an agent subdirectory of the configured log destination). Dashboard and tray readers combine these event sources. Event destinations reject competing writers rather than renaming a live file. Missing markers are review-only. Exact live machine Disallowed matches may remove duplicate Root/CA entries without file actions. Kernel-reported current-process PID attribution excludes own decoy inspection from pipe alerts. CVE product matches are candidates without version applicability proof.

In 3.2.5, the legacy RegistryMonitor proxy-change path is Tier2 LogOnly and no longer writes/deletes proxy values to restore startup observations. This does not add a manual proxy repair workflow or complete interactive-user/WinHTTP policy coverage.



## Audit-driven dispatch and collection integrity (3.2.9)

See audit fixes ([CHANGELOG.md](CHANGELOG.md), record "AUDIT_FIXES_2026-10-18" in 3.2.5) for the common dispatch policy, generation-validated ancestry, ETW native ABI correction and operational metric semantics.

## Read-only investigation audit (3.3.1)

`SecurityAuditService` is injected into the on-demand `ScanEngine`; its
`ISecurityAuditSource` implementation uses local registry, Event Log and optional WMI
providers. `ScanResult.SecurityAudit` travels over the existing authenticated service
IPC to the dashboard. The report is independent of detection/response and contains
explicit collection states. The user may download collected JSON locally, with a
privacy notice. See coverage and status semantics ([CHANGELOG.md](CHANGELOG.md), record "SECURITY_AUDIT" in 3.3.1).


## Early credential-theft containment (3.3.2)

The existing suspect-PID memory scanner can supply `UnbackedPePayload=true` only
after reading PE headers from unbacked executable RWX memory (MZ, bounded PE offset,
PE signature, supported machine/optional-header magic, section count and image size).
MZ bytes alone and ordinary executable/JIT memory never supply this marker. Its
PE-inspection cooldown is independent from stack/thread alerts.

The behavioral correlator combines this specific scanner evidence with an attributed
Kernel-File credential-store read. Both observations must be fresh within 15 seconds,
refer to the same PID and carry the same positive Windows process creation time.
Unknown identities, delayed reads predating process creation, weak/consultant signals,
watcher write/create observations and unrelated processes are refused. The resulting
credential-theft composite uses the existing Tier1 authorization and response pipeline;
individual reads remain Tier2 LogOnly. No network or upload-volume leg is required.
The image-path resolver is injectable for portable correlation regression tests.

This is a narrow corroborated theft-risk rule, not proof of exfiltration or universal
browser-exploit prevention. Headerless, image-backed, RX-only, missed/expired,
inaccessible or unobserved payloads remain outside this rule. The suspect-PID trigger,
scan/cooldown intervals and Kernel-File read coverage still limit detection. Legitimate
manual-mapping software accessing credentials needs Windows false-positive validation.

Kernel-File read admission (3.8.8). Read (ID 15) fires for every file read on the system, and
`CredentialReadTracker` is its only consumer. `UnifiedEtwSession` reads the fixed-offset FileKey on
the ETW callback and queues a Read only when that key is a known credential-store name, or when a
NameCreate/NameDelete for the key is queued but not yet observed (the file lane is FIFO, so the tracker
sees the name first). Other reads are counted as `FileReadsNotQueued`, not as dispatch loss. Matching is
unchanged; reads of names the tracker never saw could not match before either.

Host-wide upload spikes are compared with the previous baseline before learning the
current sample. Spikes do not train the baseline. These observations remain Tier2,
have no process attribution, and cannot authorize a response. Warmup and quiet
low-volume HTTPS exfiltration remain limitations.

## Installer and relay chains (3.4.0)

`RawSocketRedirectRule` reuses the PowerShell decoded-code checks and adds `PythonSocketShellHeuristics` for a narrow inline socket-to-shell pattern. `BehavioralCorrelationEngine` accepts actual ETW credential-store reads plus confirmed C2/reverse-shell evidence only when the read creation time still identifies the live PID. Raw store-read observations cannot fall through to the broader session-theft chain. File creation remains metadata-only; automatic content watchers and unattended volume walks are disabled. Process-start reputation and explicit user-started scans remain. No new monitor, content capture or online transport is added. Limits and native acceptance ([CHANGELOG.md](CHANGELOG.md), record "INSTALLER_RELAY_COVERAGE" in 3.4.0).

### Private PE targets and scoped response (3.4.0 follow-up)

Recent remote-API callers/targets enter bounded off-thread inspection regardless of host name. Suppressed browser observations queue PE-only inspection, preserving legacy thread/stack authority boundaries. `UnbackedPeScanner` inspects private executable regions and their allocation headers/section tables; its generic Tier2 observation cannot authorize response alone. The credential-read composite verifies the current victim lifetime and carries it to `InjectedVictimResponse`, which uses the existing verified tree terminator with an expected creation time. This route bypasses ancestor tracing, file quarantine, environment upgrades and victim-hash reinfection registration. Architecture, budgets and limits ([CHANGELOG.md](CHANGELOG.md), record "LOADER_PAYLOAD_COVERAGE" in 3.4.0).


### Standalone scope, posture and attributed cleanup (3.4.0)

The product target is standalone userland endpoint protection; optional Defender
integration does not supply an assumed detection dependency. Implementation gaps and
validation boundaries live in [CAPABILITY_MATRIX.md](CAPABILITY_MATRIX.md).
`ProtectionPosture` interprets provider values separately from registry configuration.
`WindowsSecurityAuditSource` queries VBS/individual running services and query-only,
verified-image LSASS protection; Credential Guard carries domain applicability context.
`PersistentConnectionMonitor` keys histories by PID plus birth time and exposes collector
progress/failure. `RunKeyCleanup` limits deletion to typed, unchanged direct-launch values
for verified quarantine targets, with read-back and explicit residual registry race limits.
Victim composites request process-only response, matching actual containment receipts.


### Runtime-log remediation (3.4.1)

Filename/command-based kernel-loader indicators and classic port observations are
context-only at emission, classification, correlation and dispatch, including legacy
family/chain fields. TCP snapshots cannot identify initiation direction. Port hardening
uses owned modern Windows Firewall filters and explicit configuration read-back, replacing
legacy English IPSec output parsing; domain policy and packet enforcement remain distinct.
ETW subscriptions filter consumed IDs without dropping credential name/read events;
protected-provider denial and new event loss are reported independently. Watcher overflow
recovery requires a fresh content walk, with inaccessible enumeration kept degraded.
Process-only chain responses do not request quarantine. See validation details ([CHANGELOG.md](CHANGELOG.md), record "LOG_REMEDIATION_3.4.1" in 3.4.1).


### Report-based coverage and collection safety (3.4.2)

Reported RAT marker pairs, Vault reads and loaded-user persistence observations do not
independently authorize destructive response. Process-tree termination refuses critical
or unqueryable targets using pinned-handle queries; no critical flag is cleared. ETW
payload pointers are copied into bounded owned storage before callback return, with
queue loss/busy handlers disclosed. File walks avoid unconditional settling delays for
stable files, skip reparse directories and retain incomplete-coverage evidence. The
summary-first dashboard keeps full sensor details searchable behind explicit controls
that need no native `<details>` element. See scope and tests ([CHANGELOG.md](CHANGELOG.md), record "RELEASE_3.4.2" in 3.4.2).


## Detection and ETW reliability (3.4.3)

Installer heuristics accept validated path hints only; prose evidence is never used as
a path. Rule evaluation and downstream policy/dispatch failures have separate diagnostic
phases. Token privilege possession is explicitly context-only in shared response policy.

ETW uses five FIFO workers: process/image, file, registry, Kernel-Network and remaining providers
(the network lane was split out in 3.9.5). Each reserves up to 2,048 events and 4 MiB of payload
before copying native data; the file lane is 8 times and the network lane 4 times larger. Repeat
UDP datagrams to an endpoint already analysed this second are skipped before any lookup and counted
as `UdpDatagramsCoalesced`, not as loss. Provider
order is retained; cross-provider scheduling order is not a causal guarantee. Genuine
rejections retain aggregate and per-lane counters. The managed header filter mirrors
consumed native event IDs; unused IDs are counted separately. File scope checks precede
live name lookup. Path-less registry events only refresh a weak WMI host hint; these
refreshes resolve a PID at most once per second, with a separate coalescing counter.
Neither live response identity validation nor credential file-name/read ordering is
coalesced. Worker stalls still degrade coverage; no finite queue promises zero loss.

A completed file walk with errors schedules another incremental walk after 15 minutes
without disposing subscriptions. Successful indexed files are skipped. The coverage
error includes up to three path/type/HRESULT examples and current walk/retry details.
Persistent permission failures remain partial coverage. Offline firewall application
inventories duplicate reserved names once per adapter, removes only verified owned
collisions when that rule is recreated, and thereafter verifies matching objects in
place. New application objects are added only for absent or mismatched owned rules.
See log evidence and validation ([CHANGELOG.md](CHANGELOG.md), record "LOG_REMEDIATION_3.4.3" in 3.4.3).


## Startup and status separation (3.4.4)

The offline-isolation and local firewall policy hosted services schedule their work
on background workers before entering native reconciliation or WMI subscription.
Their initial synchronous work cannot hold the host startup chain. Native calls
can still be slow; policy failures and stale verification remain explicit.

The dashboard reads SCM state independently of the IPC health reply. `serviceRunning`
retains its health-reply meaning for older clients; `ipcReachable`, `serviceState`
and `serviceControllerState` provide the distinct observations. The client deadline
covers connect, write and response reading, with a larger bounded reply allowance
than the unauthenticated request cap. Existing HMAC and per-operation authorization
remain in force. A client timeout does not undo accepted server mutations.


## Network policy integrity and approved DNS reconciliation (3.4.5)

`NetworkPolicyInventoryMonitor` reads bounded local legacy IPsec, modern connection-security, DNS policy and persistent-route registry trees, hashing contents in memory and emitting only changed scopes. It does not upload/export policy blobs, certificates, secrets or addresses. Missing/unreadable/budget-limited collection is explicit. A successful hash cycle proves configuration collection, not active IPsec SAs or packet enforcement. The historic `IPSecIntegrityGuard` actually reconciles compiled Windows Firewall port blocks and must not be described as a second filtering stack.

The local/GPO firewall reconciler also reapplies a previously verified administrator-selected DNS profile on eligible unmanaged adapters. It rechecks the protected policy transaction under the operation gate, current adapter fingerprint and audit/snapshot acceptance; native verification and rollback remain required. Reconciliation preserves the original pre-policy DNS rollback snapshot. Restoration revokes that policy; pending/failed/managed/VPN states are not blindly overwritten. No initial DHCP configuration is deemed trusted merely because Gnyida started.

Hosts/NRPT/browser DNS guards retain their existing compiled-policy scope. Arbitrary host routes and groups of /32 routes are observed, not deleted on shape/count alone. No general autonomous route or arbitrary IPsec rewrite is claimed without an approved target policy. DNS-answer authenticity, router safety and local/kernel injection prevention are separate limits.


The Agent's targeted overlay proof inspector queries only a reported unexpected overlay owner, through bounded local WMI metadata reads. It checks the same process lifetime before/after, requires supported socket-shell structure, and emits the privacy/terminal composite in Agent; Service/Agent telemetry is not assumed to share a correlation buffer. Ordinary Discord/OBS commands, input recipients, consultant signals and unavailable reads cannot promote the hint. At most two native reads remain in flight even after timeouts, and these reads do not block the terminal telemetry queue. No keyboard/media recording is added.


### 3.4.6 maintenance boundary

Unverified foreign-path DLL identity alone now produces a Tier2 review event, not process containment or a runtime trust grant. Explicit writable-drop and sideload-plant checks remain separate. MalwareBazaar and ThreatFox integrations are removed because their current feeds require Auth-Keys; CIRCL supplies known-file context only. Duplicate per-PID registry hints coalesce before queue admission; all other event and loss semantics remain unchanged. Owner-created GSecurity IPsec policy is preserved during uninstall. See 3.4.6 release scope and limits ([CHANGELOG.md](CHANGELOG.md), record "RELEASE_3.4.6" in 3.4.6).

## GnyidaAutoRotate (standalone opt-in tool, 3.5.4)

`tools/Gnyida.AutoRotate` is a standalone net48 executable with no project reference to the EDR. It is not a monitor and is not registered in any `MonitorGroup`. The installer offers it as an unchecked task. Its modes are `--install` (run as administrator from the target account's desktop), `--boot` (SYSTEM scheduled task at startup: blanks the password, then rotates it the moment the account signs in), `--session` (target account logon task: rotates at once if still blank, then every ten minutes) and `--uninstall`. A machine-wide named mutex serializes password writes. State is non-secret JSON in the protected `%ProgramData%\Gnyida\AutoRotate` directory. Passwords are never stored or logged. Password changes are administrative sets, so DPAPI-protected data may become unreadable; see the owner-approved exception in `constraints.md` and the residual risks in `THREAT_MODEL.md`.

## Requirements (formerly docs/requirements.md)
### Gnyida - Requirements

**Version: 3.7.1**

##### ETW collection scope (4.0.1)

- The unified ETW session excludes Microsoft-Windows-Kernel-File Read (event 15), which can fire for every system file read and overwhelm the callback on busy hosts. Kernel-File name create/delete and the other configured ETW event sources remain enabled.
- Sensitive credential-store read observations from `SensitiveStoreReadRule` are unavailable because their ETW source is excluded. This signal was Tier 2 / LogOnly; Tier 1 response authorization and execution are unchanged.

##### Bulk deletion response evidence (4.0.1)

- A burst of 100 or more deletes in 10 seconds is not sufficient for Tier1. It is reported once as Tier2 / LogOnly unless at least 100 sampled file paths show 80% or more recognized user-data extensions across at least four directories and four extensions. If the pattern emerges later in the same sliding window, Tier1 may be emitted then.
- The decision uses file-event paths only and never opens files. Process names, image paths and signers do not grant trust. A mass deletion limited to a database file type or one directory is observe-only; separate ransomware extension, ransom-note, shadow-copy and rename-pattern detections retain their existing policy.

##### Process identity lookup contention (4.0.1)

- Operating-system process identity reads must happen outside the shared ancestry-cache lock. Cache mutation stays serialized and must revalidate process creation time so a delayed result cannot replace a newer process that reused the PID. Unknown or stale identity cannot authorize a response.

Primary audience: a standalone home/gaming PC owner, including a potentially targeted individual. Preserve normal browsing, games, downloads and user-initiated streaming/media use; do not assume another antivirus or corporate infrastructure. Security decisions must remain explainable under a source-aware attacker.

##### Red/blue audit remediation (3.7.1)

- No unauthenticated dashboard response may contain the bearer token. `GET /` without `?token=` returns a secret-free bootstrap page. Requests must carry a loopback dashboard `Host` and, when present, the dashboard `Origin`. The query token is accepted only for `GET /` and the WebSocket upgrade. Pages send a restrictive CSP and `Referrer-Policy: no-referrer`. Request bodies are size-capped and errors do not return exception text.
- The service must not register or start from an install directory that a non-administrator can write to (`InstallDirectoryPolicy`). Setup installs only under Program Files and does not run a recursive ACL reset on any other path.
- `%ProgramData%\Gnyida` and its `Secure` directory are re-owned, re-ACLed and verified before an IPC key is stored. A key file that is not SYSTEM/Administrators-owned, or that another principal can write, is discarded. The pipe name is claimed with `FILE_FLAG_FIRST_PIPE_INSTANCE` and a standing instance. The client sends a signed request only to a session-0 server whose image is the installed `Gnyida.Service.exe`.
- A SUBST drive (creatable by any user) shall be dismounted and reported. It shall not authorize killing any process, its parent, or "recently started" processes, and shall not delete autostart entries, scheduled tasks or WMI subscriptions on a substring match. Those outcomes are Tier2 / LogOnly reports.
- An ancestor-chain kill must not target an ancestor solely because it is a parent. An ancestor with unresolved identity, a valid Authenticode signature, an image under Windows/Program Files (excluding default-writable drop folders), or a known security/VPN product name under Program Files is preserved. Protected-process name checks are case-insensitive.
- `RemoveRegistryEntry` deletes only (a) a value under the exact HKLM/HKCU Run/RunOnce or browser extension-forcelist roots, (b) a Win32 service subkey under `System\CurrentControlSet\Services` that is not a protected service, or (c) an exact `CLSID\{guid}\InprocServer32` entry. The live value/image must still match what the monitor observed, and service/COM targets must point at a user-writable location. Anything else is refused and recorded.
- Path-based quarantine refuses a file with a reparse point in its path or more than one hard link. The `takeown`/`icacls` fallback is removed. ISO containment moves a plain `.iso`/`.img` into the vault instead of deleting it.
- Name/path heuristics (installer, DirectX/redist, ancestry-root names) demote a detection only with a non-attacker-controlled anchor: the real Windows system directory, a Program Files image, or a valid signature. "Microsoft-signed" means an exact known Microsoft common name, not a substring. Signature-cache entries are keyed on size, timestamps and a content fingerprint.
- Cast-device firewall blocks share the MitM posture gate and never target the gateway, DNS/DHCP servers, multicast or link-local addresses.
- Self-protection additionally hashes every `Gnyida*` binary next to the service and checks that the registered service `ImagePath` names the running executable. ETW session enumeration uses the native `EVENT_TRACE_PROPERTIES` layout. `NtTraceEvent` prologue changes are reported. All three are Tier2 / LogOnly.
- `LGPO.exe` runs only when it has a valid Microsoft Corporation signature.
- The shipped security template must not weaken password policy (minimum length, complexity, history) or force FIPS off. Only an opted-in GnyidaAutoRotate install may lower the local minimum password length to 0, and it must restore the recorded original on uninstall or failed install.
- `SlidingWindowMassDeletionRule` must not count deletions inside `\AppData\Local\Temp\` or `\Windows\Temp\` toward its threshold. The exclusion is keyed on the deleted object's location, never on the deleting process's name or image. Release CI pins third-party actions to commit SHAs, pins Inno Setup and checks its signature, requires signing when a signing secret is configured, flags unsigned installers in the release notes, and accepts a manual publish only from main/master.

##### Integrated NanoAV coverage (3.4.5)

- Port useful scanning/reputation/socket-shell coverage into Gnyida's policy pipeline; do not run the archived autonomous engine or import its unsigned=false verdict database.
- Preserve old recovery data and migrate only owned startup/runtime artifacts; do not target unrelated names or trust a PID file.
- Online file context never grants runtime trust or process-kill authority. Exact current malware hashes may invoke only the separate audited pinned-file containment policy.

##### Sensor collection and supervision (3.3.7)

- Process DNS query events using the provider's query schema and event IDs. Real-time collection must not depend on the Operational channel being available; report unavailable fallback and query loss explicitly.
- Continuous file watching must remain supervised after an initial walk completes. Observe worker/subscription failures and retain the group restart/reconciliation path.
- A supervisor heartbeat must not prove collection success or erase collection errors. Scheduling grace must be bounded and preserve the last observed heartbeat.
- Completed startup tasks, standby fallback and unavailable sources must remain distinct from Running. The dashboard must retain the registered roster, expose per-sensor reasons, and keep failed or unverified collection visible.
- The local injection scanner must be started through the monitor collection without a placeholder online-feed dependency. Protected-provider access denial and an empty suspect board must not be presented as full injection telemetry coverage.
- Validate release commits on Windows and document target-machine telemetry limitations; CI success alone does not prove a modified Windows image retains every required source.

##### Log reliability (3.3.4)

- Windows Event Log failure must not escape a generic service log call; keep an independent bounded diagnostic trail and the guarded critical Event Log writer.
- Coverage failures must remain visible without generating an incident on every loss poll. Require stable recovery and retain separate native/dispatch counters.
- Coalesce only weak observations from verified live fixed-management children. Missing identities and behavioral detections retain normal processing; no helper name or script text grants trust.
- Native driver paths must resolve against the actual Windows root, with traversal and sibling-directory safeguards. Unknown process images must not establish token theft.
- Preserve original process-rule command/image/parent evidence. Deduplication must be atomic and must not let a weaker tier/action suppress a stronger response.
- Full Windows Framework, signature/ACL, ETW and service/installer tests remain release gates. Portable tests do not establish those native guarantees.

##### Incident lifecycle safety (3.3.3)

- Inactivity must not resolve an incident with actionable evidence when its response receipt is missing or incomplete. Fresh actionable evidence must reopen a previously responded incident without inheriting the earlier success.
- Closing an older incident must not remove a PID mapping owned by a newer incident. PID-routed receipts must continue to reach that newer incident.
- Observation-only expiry must remain distinct from verified response. Reopening and closure must update lifecycle timestamps.
- These requirements govern current-process state; durable incident restoration and process-generation-aware grouping remain separate engineering gates.

---

#### Project Overview

Userland-only defensive IDS/EDR for monitoring Windows systems.  
Focus: transparency, safety, real-world threat detection, and blue-team education.

---

#### Intended Use & Scope

**Designed for:**
- Personal system visibility and monitoring
- Blue-team education and security research
- Real-world detection of malware, ransomware, C2 beacons, and post-exploitation activity

**Not designed for:**
- Offensive security or red-team tooling
- Evasion or stealth monitoring
- Deployment as a managed enterprise agent (no managed fleet / PPL kernel component)

---

#### Functional Requirements

##### FR-1: Detection Tiers

The system must implement two detection tiers with strictly enforced response contracts:

- **Tier 1 (Behavioral):** Active response allowed when `Gnyida:ActiveResponse` is true (default **true**). `EnforceActiveResponse` (default **false**) - when true, treats disabling ActiveResponse as tampering and force-re-enables it. Default false allows lab/observe installs to stay passive.
- **Tier 2 (Indicator):** Log only - response action is **never** permitted regardless of configuration.

##### FR-2: Tier 1 Detection Rules

The system must detect the following behavioral threats:

| ID | Threat | Key Technique |
|----|--------|--------------|
| T1-01 | LSASS credential dumping | Known dumper names, LSASS-targeting command patterns, dump file names |
| T1-02 | Reverse shell / C2 callback | Encoded PowerShell, LOLBin abuse, C2 framework indicators, suspicious ports |
| T1-03 | Process injection / hollowing | Known injection tools, hollowing APIs, suspicious parent-child process relationships |
| T1-04 | Ransomware activity | Shadow copy deletion, backup destruction, file renames with a damage pattern (funnel into one new extension, or user documents losing their type), ransomware extensions |
| T1-05 | Security tool evasion | AMSI bypass, ETW patching, event log clearing, AV/EDR process termination |
| T1-06 | Kernel-observed injection | VirtualAllocEx, VirtualProtect RWX, NtMapViewOfSection, APC injection, SetThreadContext (ETW Threat Intelligence provider) |
| T1-07 | C2 beaconing | Statistical detection via coefficient of variation on connection intervals |
| T1-08 | Process hollowing | Memory vs disk image path mismatch via GetMappedFileName |
| T1-09 | Persistence mechanisms | Registry Run/RunOnce keys, scheduled tasks, WMI event subscriptions, service creation |
| T1-10 | Privilege escalation | UAC bypass (COM, manifests), token manipulation, named pipe impersonation, DLL hijacking |
| T1-11 | Known attack tools | C2 frameworks, credential tools, network attack tools, AD attack tools, LOLBin abuse |
| T1-12 | Campaign IOCs | Known malicious hashes, domains, IPs, file names, threat campaign patterns |
| T1-13 | Phantom keystrokes | Injected keystrokes detected via `LLKHF_INJECTED` flag and blocked via `WH_KEYBOARD_LL` |
| T1-14 | Network: Unauthorized Network Bridge | Virtual bridge detection and active SetupAPI uninstallation |
| T1-15 | Network: Primary Adapter Disabled | Baselined physical adapter disabled state detection and active restoration |
| DNS review | Adapter Configuration Changed | IPv4/IPv6/effective resolver drift is Tier2 LogOnly; no startup-baseline DNS restoration |
| T1-17 | BYOVD / planted driver certs | Driver load + cert-trace; neutralize via service stop/SCM key remove (no System32 driver mass-delete) |
| T1-18 | Token theft / potato-class impersonation | Non-service SYSTEM tokens from user-writable paths (OS false positives suppressed) |
| T1-19 | Digital coercion / surveillance toolkit | Covert surveillance + remote channel, remote-control abuse toolkit, session theft + abuse channel, stalkerware persistence chain (host-tool composites only; no chat moderation) |
| T1-20 | AI agent / MCP abuse | Coding agents spawning shells, LOLBins, credential tools; burst recon patterns |
| T1-21 | Package supply-chain runtime | Package managers spawning LOLBins; executables under package trees; AI agent config poison (CLAUDE.md, .cursorrules, MCP configs) |
| T1-22 | Indirect syscall / Hell's Gate | Non-image executable memory containing a well-formed stub table: `mov r10,rcx; mov eax,SSN; syscall; ret` or a copied ntdll SharedUserData prologue, with 3+ distinct SSNs (loose JIT `0F 05` bytes are not a hit) |
| T1-23 | MitM attack chain | Explicit-thumbprint-authorized root removal only; ghost process -> rogue Cast kill, FCM Send-Tab-to-Self block, rogue Cast firewall block (when `MitmDefense.Enabled`) |
| T1-31 | Local network path MitM (v2.6.0) | >=2 distinct local-network tamper vectors (ARP poisoning, DNS hijack, route injection, adapter bridging, rogue WPAD/PAC proxy, Wi-Fi deauth flood / evil-twin BSSID) within the correlation window -> `Network Tamper: Local MitM Chain` composite: confirmed Tier1 report, LogOnly (3.6.8: VPN shield retired; VPN/overlay tunnel observations never count as legs - see FR-21) |
| T1-24 | Lazarus Dream Job (CVE-2026-68820 campaign) | SecurityPDF / FudModule names, libmupdf sideload in staging, Temp\\new.exe from PDF parent, published C2; does **not** patch afd.sys |
| T1-25 | LegacyHive (CVE-2026-62832) | Another user's HKU hive loaded while not logged on; hive-path reparse; custom HKU names |
| T1-26 | Cloud Files / ShieldBreak (CVE-2026-62713) | Unknown CfApi sync roots; Cloud Files placeholders in staging; OneDrive exempt |
| T1-27 | Generic kernel-EoP / isolation-FS loaders | Staging unsigned PE matching exploit/CVE/Device\\Afd shape; unionfs/wcifs drops (not afd.sys patch) |
| T1-28 | Installer / Package Manager EoP | msiexec MSI from staging; ms-appinstaller / winget HTTP source; AlwaysInstallElevated |
| T1-29 | WMI persistence + policy rewrite | Filter/consumer/binding triple; hostile CommandLine/ActiveScript consumers; WmiPrvSE/wmiadap module walk; StdRegProv Policies hive attribution; WMI-Activity ETW 5859-5861 |
| T1-30 | Infostealer credential access + collect/package/exfil | Non-owning process reads browser credential/session stores (Login Data, Web Data, Cookies, Local State, key4.db, logins.json) or developer/cloud secrets (`.ssh`, `.aws`, `.azure`, gcloud, `.kube`, `.docker`, `.npmrc`, `.netrc`, `.git-credentials`, GnuPG) with Restart-Manager PID attribution; archive of user document trees; kill only when correlated with outbound (composites C-28/C-29). Raw file-access legs are Tier2 observe (LSASS-free stealer coverage) |

##### FR-3: Tier 2 Detection Rules

The system must detect the following indicators (log only):

| ID | Indicator |
|----|-----------|
| T2-01 | Unsigned binary execution outside trusted system paths |
| T2-02 | High-entropy process names (Shannon entropy > 4.2) |
| T2-03 | Suspicious Win32 API names in command line, post-exploitation recon commands, persistence mechanism patterns |
| T2-04 | Dynamic rules (`DynamicRulesEvaluator`) and consultant JSONL signals (sticky LogOnly; never kill) |
| T2-05 | Optional OS service outbound activity (DiagTrack, whesvc, etc.) - observe-only, never stop/kill/isolate |
| T2-06 | Bulk transfer / torrent client traffic volume spikes - observe-only, never classified as Exfil terminal |
| T2-07 | KEV patch posture (CVE-2026-68820): Win11 UBR below 9168 or last CU before 2026-08-11 - LogOnly + toast, never force-patch |
| T2-08 | Missed Patch Tuesday: last CU before the latest second Tuesday after 7-day grace - LogOnly + toast, never force-patch |
| T2-09 | MOTW-strip PE / ISO / VSIX / .rdp / AppInstaller in Downloads - LogOnly (game ISOs never a kill seed) |
| T2-10 | ClickFix encoded Run, VS Code encoded shell, RDP client LOLBin spawn - LogOnly observe fuel |
| T2-11 | Update/servicing-surface abuse (`UpdateServicingMonitor`): a servicing actor (`TrustedInstaller`/`tiworker`/`wusa`/`dism`/`dismhost`/`expand`/`extrac32`/`pkgmgr`) spawning a shell/LOLBin/credential tool; CAB/MSU extraction to a path outside WinSxS/servicing/Temp staging (CVE-2021-40444 `..\` class); an unsigned or non-Microsoft-signed binary named as a servicing actor; a plain-HTTP or non-Microsoft WSUS/`AutoConfigURL`-style update source - all LOLBin/servicing observe fuel, never a solo kill (composes with `RegistryMonitor` service-drop + `FileActivityMonitor` writes) |
| T2-12 | Content smuggling in a container during process-start reputation or an explicit user-started scan (`ArchiveContentInspector` via `FileReputationEngine`): bounded, bomb-safe inspection of `.zip`-family archives and shallow scan of `.iso`/`.img` disk images for decompression-bomb ratios, nested archives, and embedded PE / script-host members. Automatic file-arrival and unattended volume content scans are disabled to avoid racing installers and downloads. LogOnly `WeakObserveSeed` (file contents + names are attacker-controlled -> never a solo kill); seeds correlation so a later extract-and-detonate terminal completes a respondable chain. Fail-closed and hard-capped (container/total-decompressed <=512 MB, <=4096 entries, depth <=3, 8 s budget) |
| T2-13 | Cross-filesystem execution (`CrossFilesystemExecutionMonitor`): unsigned binary loaded from network shares (SMB/UNC), WSL (`\\wsl$\`), container mounts, or mapped network drives - LogOnly observe fuel with confidence 0.35-0.65 (legitimate for development/shared builds; attacker ceiling: staging on remote system is visible once payload executes locally). Never a solo kill trigger; pairs with C2/injection/exfil for composite chains |
| T2-14 | Stdin-staged PowerShell (`StdinStagedPowerShellRule`, 3.7.4): PowerShell whose command line runs code read from stdin/`$input` or ends in `-Command -`/`-File -` - LogOnly; a verified Gnyida management child is coalesced, never suppressed |
| T2-15 | Known-malware executable inside an archive (3.7.4): exact SHA-256 of bounded inner PE entries via `HashReputationService` - LogOnly, archive untouched |
| T2-16 | Redirect/privacy observations (3.7.4): brand look-alike DNS (`LookalikeDomainDetector`), browser home/search/proxy policy and default http/https handler changes (`BrowserRedirectGuard`), camera/mic use and (3.9.2) Windows-recorded screen capture outside admin-only install roots, with outbound-connection correlation (`CaptureDeviceUseMonitor`), new LAN device (`LanDeviceInventoryMonitor`) - all LogOnly |

##### FR-4: Composite Detections

The system must implement two correlation engines that fire composite detections:

**BehavioralCorrelationEngine** - hand-authored, 60-second window:

| ID | Composite | Min Confidence |
|----|-----------|---------------|
| C-01 | Active Ransomware Chain | 0.99 |
| C-02 | Injected C2 Beacon | 0.98 |
| C-03 | Credential Dump + Exfiltration | 0.96 |
| C-04 | In-Memory Implant Active | 0.96 |
| C-05 | Named Pipe C2 + Network Beaconing | 0.95 |
| C-06 | Fileless Attack Chain | 0.95 |
| C-07 | DGA + C2 Beaconing | 0.94 |
| C-08 | Token Theft + Lateral Movement | 0.93 |
| C-09 | Dropped Payload Active | 0.93 |
| C-10 | Spoofed Process Phoning Home | 0.92 |
| C-11 | Evasion + Persistence Install | 0.91 |
| C-12 | Escalation + C2 Channel | 0.90 |
| C-13 | Covert RAT: Unsigned + Hidden + Network | 0.88-0.92 |
| C-14 | Confirmed C2 Beacon: Unsigned Process | 0.88-0.93 |
| C-15 | Covert C2: Unsigned + Sustained Connection | 0.90 |
| C-16 | Covert Surveillance + Remote Channel | 0.94 |
| C-17 | Remote Control Abuse Toolkit | 0.93 |
| C-18 | Session Theft + Abuse Channel | 0.95 |
| C-19 | Stalkerware Persistence Chain | 0.92 |
| C-20 | Lazarus Dream Job Chain | 0.95 |
| C-21 | LegacyHive Privilege Escalation Chain | 0.92 |
| C-22 | Cloud Files Hydration Tamper Chain | 0.91 |
| C-23 | Kernel Exploit Loader Chain | 0.94 |
| C-24 | Installer / Package Manager EoP Chain | 0.92 |
| C-25 | MOTW Bypass Execution Chain | 0.91 |
| C-26 | VS Code Workspace Abuse Chain | 0.91 |
| C-27 | WMI Persistence + Policy Rewrite | 0.94 |
| C-28 | Infostealer: Credential Access + Outbound | 0.95 |
| C-29 | Data Staging + Exfiltration | 0.93 |

**WeightedCorrelationEngine (v2.0)** - explainable score cards:

- Category weights summed per PID within a 90s window (Credential=50, Injection=44, Persistence=31, Network=18, BYOVD=60, etc.)
- Emits `Weighted Correlation: Multi-Signal Threat` when total >= threshold (default 100), >=2 distinct categories, and independently corroborated terminal-family evidence; a high score alone is insufficient
- Every detection receives `ScoreCardTotal`, `ScoreCardBreakdown`, `ScoreCardExplanation` metadata
- Optional EventGraph diversity boost (0-25 pts) when `EnableGraphBoost=true`
- Config: `Gnyida:WeightedCorrelation` (`Enabled`, `Threshold`, `MinDistinctCategories`, `EnableGraphBoost`)

##### FR-5: Monitoring Sources

| Source | Mechanism | Fallback |
|--------|-----------|---------|
| Process events | ETW kernel provider (Kernel-Process) | WMI Win32_ProcessStartTrace |
| Injection API calls | ETW Threat Intelligence provider | None (log warning, continue) |
| Network connections | GetExtendedTcpTable / GetExtendedUdpTable (IPv4+IPv6 TCP+UDP) | None |
| File activity | FileSystemWatcher | None |
| Process memory | Process.Modules enumeration + module count tracking | None |
| Process ancestry | CreateToolhelp32Snapshot (~5s refresh) | WMI on constrained SKUs |
| Webcam/Mic access | Process module enumeration (camera/mic DLL detection); CapabilityAccessManager consent-store use (3.7.4) | None |
| Hash reputation | Service-only bounded HTTPS SHA256 lookups; no file uploads or reporting | Exact current malware/known-file context; failures Unknown, never runtime trust |
| Windows Event Log trail | Application log / source Gnyida (IDs 1000-1500) | Self-disables gracefully on stripped Windows |
| PE / URL ML scoring | Offline FastTree models (`MlModels/pe_model.zip`, `url_model.zip`) | Skipped if models absent; soft signal only |
| WMI-Activity ETW | Microsoft-Windows-WMI-Activity events 5859-5861 (permanent consumer / binding) | `WmiPersistenceMonitor` 30s poll of filter/consumer/binding |
| Sensitive file access | `SensitiveFileAccessMonitor` FileSystemWatcher on user profiles for credential/session stores + dev secrets + document archives; Restart Manager (`RmGetList`) owning-process attribution | None (event-driven) |
| Update/servicing surface | `UpdateServicingMonitor` polls servicing actors (`TrustedInstaller`/`tiworker`/`wusa`/`dism`/`dismhost`/`expand`/`extrac32`/`pkgmgr`) for anomalous children, CAB/MSU extraction outside WinSxS/servicing/Temp staging, and unsigned/non-Microsoft servicing binaries (`SignerTrustService`); WSUS/`AutoConfigURL`-style plain-HTTP or non-Microsoft update source. All Tier2/LogOnly observe fuel | `GetProcessCommandLine`/`GetParentProcessId` via WMI `Win32_Process`; degrades to process-name enumeration if WMI absent |

##### FR-6: Response Actions

| Action | Condition |
|--------|-----------|
| Log detection + log response (`LogOnly`) | Always for Tier2; consultant signals; ActiveResponse disabled (lab); allowlist demotion; IDE host protection |
| Kill process / process tree | Authorized high-confidence Tier1 with kill authority; no second signal is required; rate-limited (`MaxKillsPerMinute`, default 15) |
| Quarantine / QuarantineAndKill | DPAPI machine-scope under `%ProgramData%\Gnyida\Quarantine`; refuse OS-critical paths; max 128 MB; production ACL SYSTEM+Admins |
| NetworkIsolate | Public C2 IP only: firewall block (COM), DNS flush, ARP entry purge (native). Skip private/LAN/link-local/multicast/CDN resolvers. Rate-limited (`MaxNetworkIsolatesPerMinute`, default 10) |
| RemoveCert / RemoveCertAndKillAdder | Planted / high-confidence rogue certificates |
| RemoveRegistryEntry | Malicious autorun / service / COM persistence |
| DismountVolume (wired v2.8.4) | Authorized Tier1 kill whose process runs from a mounted ISO -> `IsolationResponseEngine.HandleIsoThreatAsync`: kill process tree, `Dismount-DiskImage`, delete backing `.iso`. ISO origin resolved from non-attacker-controllable anchors (OS-recorded mounted-image + process image path); degrades to plain kill (never dismounts an unrelated volume) if origin unconfirmed. Also drives Docker (`HandleDockerThreatAsync`, via `ContainerId`) and VM (`HandleVmThreatAsync`, via VM host PID) containment alongside the kill. VHD/SUBST fallback drives are dismounted by `VolumeMountMonitor` |
| VpnShieldUp (retired 3.6.8) | No longer executed. `[Obsolete]` slot kept so serialized enum numbers stay stable; treated as LogOnly. VPN tunnels belong to separate VPN clients (GVPN) |

**ActiveResponse model:**

| Source | Behavior |
|--------|----------|
| `Gnyida:ActiveResponse` | Default **true** in config and install |
| `Gnyida:ChainConfirmMinSignals` | Default **2** - distinct rules on same PID within window required |
| `Gnyida:ChainConfirmWindowSeconds` | Default **300** - rolling correlation window |
| `Gnyida:SilentObserve` | Default **true** - notify/report confirmed chains and immediate authorized kill-grade Tier1 detections; retain Tier2 observations in logs |
| `Gnyida:EnforceActiveResponse` | Default **false** - when true, AntiTamper force-re-enables ActiveResponse if flipped off |
| CLI `--active-response` | Optional force-enable at service start (legacy / override; not required for normal install) |

**Removed (not required):** pre-kill **DeceptionEngine** / attacker-hostile deception tactics. Removed for Defender / AV compatibility; design rule is "no offensive deception tactics."

##### FR-7: Logging

- Output format: JSONL (newline-delimited JSON), `System.Text.Json` only
- Service path: `%ProgramData%\Gnyida\events.jsonl`; agent path: `%LocalAppData%\Gnyida\Agent\events.jsonl` by default. Custom agent destinations use an `agent` subdirectory.
- Size-based rotation: 20 MB per file, up to 5 rotated files
- Each entry must include: `type`, `timestamp`, `data` (with `ruleName`, `evidence`, `reasoning`, `confidence`, `tier`, `processName`, `processId`, `metadata`)
- Rate limiting: max **1000** entries/second, burst of **5000**
- Writer sharing: `FileShare.Read | FileShare.Delete`; concurrent readers are permitted, competing writers are rejected.
- Graceful degradation: log file access failure must NOT crash the service
- Self-healing: writer must retry opening the file on each write if the initial open failed
- Contention handling: retain the active file, retry opening later and count dropped events; never rename a live writer's destination.
- **Windows Event Log trail (v1.9.5):** critical events additionally written to Application log / source `Gnyida` (IDs 1000-1500) when available. Self-disables on barebone Windows. Config: `Gnyida:WindowsEventLog`. Never replaces JSONL as primary.

##### FR-8: Explainability

Every `DetectionEvent` must include:
- `RuleName` - which rule fired
- `Evidence` - what was specifically observed
- `Reasoning` - why it is suspicious (human-readable)
- `Confidence` - 0.0-1.0 score calibrated per rule
- `Metadata` - key-value pairs with raw observable data
- `AttackTechniques` - MITRE ATT&CK technique IDs where applicable (v2.0)
- `ScoreCardTotal` / `ScoreCardBreakdown` / `ScoreCardExplanation` - weighted correlation score card fields when emitted by WeightedCorrelationEngine (v2.0)

##### FR-9: Configuration & CLI

- Primary configuration: compiled defaults in the binary. Optional DPAPI `config.enc` for Hardened Mode / victim identity only. Disk JSON is not loaded.
- CLI may support:
  - `--active-response` - force-enable Tier1 destructive actions (does not replace default-true config)
  - `--log <path>` - override log file path
  - `--verbose` - enable debug logging
- CLI flags override config when present

##### FR-9a: Agent Settings UI (v1.7.9+)

The user-session Agent must provide a Settings window (tray menu + double-click):
- Overview of protection / service status and recent detections
- Event log viewer (from `events.jsonl`)
- Report-to-police helper: load evidence packs, edit affidavit fields, open national portal, attach ZIP workflow
- Quarantine listing / open folder (**must not** create the quarantine directory as the interactive user)
- Safety page: plain-language scope of digital coercion toolkit defense (what it does / doesn't do)
- Ops page (v2.0): live metrics from IPC or `ops_metrics.json` fallback
- Must **not** expose any user-level ActiveResponse disable control
- Must not use balloon tips / Win32 notification APIs that deadlock under hardened WpnService removal

##### FR-10: Deduplication

- `DetectionEngine` must suppress identical `(RuleName, ProcessId)` detections within **10s (Tier1)** / **30s (Tier2)**
- Network / monitor-level secondary cooldowns may apply per monitor

##### FR-11: Online capability and least privilege (3.4.5)

- Enable fixed HTTPS hash reputation in the Service, without file uploads, arbitrary endpoints, embedded credentials or outbound reporting. Other monitoring remains local unless explicitly documented.
- Unavailable reputation is Unknown, never Safe/NotFound; local-only analysis must not reuse previous online composite results.
- The privileged service maintains program-scoped inbound-only non-loopback blocks for Service/Guard and Agent on all profiles, preserving localhost UI and local IPC. Failures must be visible and retried; uninstall removes only owned rules.
- The Agent runs without SYSTEM/admin authority, applies self-only mitigations, and requests privileged operations through the authenticated operation allowlist. An unavailable helper must not trigger automatic elevation or arbitrary-path remediation.
- Privileged IPC denies network logons, caps unauthenticated request input, and times out stalled readers. Privileged response decisions continue to enforce Tier1/Tier2 and action-specific policy.
- Monitor both local firewall and local computer GPO when supported, retain disabled inbound allow rules, and preserve outbound policy plus narrowly identified DHCP/essential IPv6 control rules. Re-disable new/re-enabled unapproved inbound exceptions; persistent approval requires an elevated administrator and is bound to the exact filter definition.
- Verify ActiveStore and firewall services; report domain-policy conflicts without writing domain GPOs. Journal before mutation and support guarded rollback. Registry notifications and 15-second fallback checks do not claim zero exposure between changes and reconciliation.
- Runtime exploit context must cover trusted/security/game process identities; weak port/network/script context remains Tier2 LogOnly and never alone grants response authority. Protected-process/game handle safety and sensor visibility limits remain explicit.
- The SYSTEM service still hosts privileged telemetry/response; a minimal broker split is not claimed in this release.

##### FR-12: Evidence packs (v1.7.7-1.7.8 / v1.9.3-1.9.4)

- Automatic local evidence packs under `%ProgramData%\Gnyida\IncidentReports` on every chain-confirmed nuke
- Reportable-grade defaults: integrity seal (SHA-256 + machine HMAC), victim affidavit, chain of custody, ZIP export, national portal helper
- Digital coercion toolkit detections add honest technical scope + optional LE-oriented harm checkboxes
- Does **not** auto-file with law enforcement

##### FR-13: Self-protection

- Service runs as SYSTEM; Agent is user-session UI/hooks only
- Binary / config integrity and ActiveResponse enforcement via `AntiTamperGuard`
- Safe Mode service registration
- Kill and isolate budgets with Tier1 budget-exhaustion visibility
- `SelfPathGuard` hardlink-aware self-exclusion checks in DetectionEngine and AdvancedResponseEngine (v2.0)

##### FR-14: Plugin architecture (v2.0)

- Interfaces: `IDetector`, `ITelemetryProvider`, `ICorrelationRule`, `IResponsePlugin`
- `PluginRegistry` DI singleton - register correlation rules without editing core files
- `RulePackLoader` - loads RSA-SHA256-signed `*.pack.json` packs from `%ProgramData%\Gnyida\rules\packs\` as `FragmentCorrelationRule` plugins; fail-closed on missing/invalid signatures; legacy HMAC packs are rejected
- See `docs/RULE_PACKS.md`

##### FR-15: Service<->Agent IPC (v2.0)

- `ServiceAgentIpcHost` named pipe `GnyidaIpc-v2` with HMAC token authentication
- Commands: `ping`, `ops`, `health` (read-only) plus `scan` / `scan_status` (on-demand audit). No ActiveResponse control over the pipe
- HMAC token stored under `%ProgramData%\Gnyida\Secure\.ipc_token` (SYSTEM + Admins full; **Interactive Users read** - not all Authenticated Users)
- Agent falls back to `ops_metrics.json` file when pipe is unavailable

##### FR-16: Ops metrics (v2.0)

- `OpsMetricsPublisher` writes `%ProgramData%\Gnyida\ops_metrics.json` every ~10s
- Metrics include: telemetry/sec, detections/sec, drops, composite/weighted counts, correlation latency percentiles
- Agent Settings -> Ops page displays live metrics (prefers IPC, falls back to file)

##### FR-17: Always-on privileged hardening (current since v2.5.5)

- Privileged Service startup applies the host hardening baseline; there is no work-first mode.
- `RestrictivePortHardening` and `ProductPosture.AllowsProactiveHostLockdown` remain always enabled.
- The standard-user Agent applies self-only process mitigations and delegates privileged work to the Service.
- Inbound exception enforcement, explicit administrator approvals and rollback follow FR-11; outbound policy is preserved except Gnyida's own self-blocks.
- The Defender ransomware ASR rule identified in `docs/constraints.md` must never be enabled in Block against the installer.

##### FR-18: MitM defense suite (v2.0.1)

- `Gnyida:MitmDefense` opt-in suite for post-incident MitM attack response
- Default `Enabled: false` on clean installs
- When enabled: certificate removal still requires explicit thumbprint distrust authorization; `GhostProcessMonitor` kills invisible/empty-name PID -> Cast without the normal 2-scan wait; `CastDeviceGuard` auto-blocks rogue Cast by IOC MAC prefix and known IPs; `NullSessionGuard` blocks FCM TCP 5228; `AdvancedResponseEngine` applies the MITM-specific authorization checks
- Config fields: `Enabled`, `RemovePlantedCerts`, `BlockFcmPushChannel`, `AutoBlockRogueCast`, `RogueCastMacPrefixes`, `KnownRogueCastIps`

##### FR-24: Root-store review and explicit distrust enforcement (3.2.2 / 3.2.3)

- `RootStoreGuard` inventories Root/CA stores on startup and every 90 seconds in the SYSTEM service.
- Missing Microsoft trust markers are Tier2 LogOnly review findings. Exact machine Disallowed matches may be removed from Root/CA after a live recheck, without file quarantine.
- Explicit thumbprint distrust separately authorizes blocking and file actions. Names and signature-chain shape alone cannot authorize either path.
- Existing protected-path, blast-radius and action-specific response safeguards still apply to associated files.
- On net48, chain-shape enrichment that could trigger AIA downloads is omitted. Signature verification uses cached URL data; the guard does not fetch certificate material.
- CurrentUser stores refer to the service's security context; do not infer inventory of every logged-on user's certificate store.

##### FR-21: Local network tamper report and VPN coexistence (v2.6.0, revised 3.6.8)

- **3.6.8: the VPN shield is retired.** Gnyida no longer raises, bundles or installs a VPN. GVPN is a
  separate project with its own installer; any VPN client may run next to Gnyida. `VpnShieldEngine`,
  `VpnShieldConfig` and `ProductPosture.AllowsVpnShield` are removed; a stale `VpnShield` key in an older
  `config.enc` is ignored. `ResponseAction.VpnShieldUp` is kept only as an `[Obsolete]` numeric slot so
  serialized enum values (events.jsonl, audit, replay) stay stable; nothing emits it and the response
  engine treats it as LogOnly
- Trigger (unchanged): the `Network Tamper: Local MitM Chain` composite fires when **>= 2 distinct**
  local-network tamper vectors (`ARP`, `DNS`, `Route`, `Gateway`, `NewAdapter`, `Bridge`, `AdapterDown`,
  `WPAD`, `WiFiDeauth`, `WiFiEvilTwin`) resting on independent observations occur within the
  correlation window. A single vector never self-confirms; WPAD also feeds `WPAD Proxy Hijack Chain`
- The composite is a confirmed Tier1 **report** authored `LogOnly` with
  `TerminalOutcome = NetworkTamper`. `ResponsePolicy.IsReportOnlyNetworkTamper` keeps it LogOnly through
  `EnforceDispatchPolicy`, `ApplyTierLaw` and `PromoteChainConfirmedFields` (PID 0-4 only, so a
  process-attributed detection cannot use the tag to shed its response). Process-level threats (C2,
  DoH exfil, covert mesh/webhook) are still answered with kill/isolate
- **VPN coexistence** (`VpnTunnelClassifier`): VPN/overlay tunnel interfaces are identified by IANA
  interface type (PPP 23, PROP_VIRTUAL 53, TUNNEL 131) or the driver-supplied description - never the
  user-renamable connection name; Wi-Fi is never classified by description; Teredo/ISATAP/6to4/IP-HTTPS
  are not VPNs. For tunnel interfaces:
  - `RouteTableMonitor` does not take the Tier1 isolate path for tunnel routes; a full-traffic route
    (0/0 or 0/1 + 128/1) is recorded as Tier2 `VPN Tunnel: Full-Traffic Route Installed`. The LAN
    gateway and per-adapter gateways exclude tunnels
  - `ArpSpoofMonitor` baselines the LAN gateway, not a tunnel peer
  - `NetworkInterfaceGuard` records a new tunnel adapter but tags it
  - `TrafficVolumeBaseline` counts non-tunnel adapters only (no double counting)
  - Tagged observations (`TunnelAdapter=true`, PID 0-4 only) are never LAN MitM legs
- `VpnTunnelLeakMonitor` (NetworkIntegrity, 20 s, observe-only Tier2/LogOnly, no mutation): reports
  tunnel connected/disconnected, public IPv4 routed outside the tunnel, physical IPv6 path with an
  IPv4-only tunnel, and resolvers left on physical adapters while a full tunnel brings its own. Uses OS
  state only, never a VPN client's user-writable log
- `RasPhonebookMonitor` (NetworkIntegrity, 30 s, observe-only Tier2/LogOnly, never edits a phonebook):
  reports dial-up/VPN entries in the machine-wide and per-user `rasphone.pbk`, once at start and then
  as they appear. `RemoteDialToolRule` (Tier2/LogOnly) reports every start of rasdial, rasphone,
  rasautou and mstsc from process telemetry, so a short dialer run is still recorded; a copy outside
  System32/SysWOW64 is named and scored higher
- `WindowsProjectionMonitor` (NetworkIntegrity, 15 s, observe-only Tier2/LogOnly): reports listeners on
  TCP 7236/7250 (this PC accepting Miracast projection), an up Wi-Fi Direct virtual adapter and a running
  `WFDSConMgrSvc`, once at start and then as they appear
- `HiddenDesktopMonitor` (Agent, user session, 15 s, observe-only Tier2/LogOnly): reports desktops in the
  user's window station other than Default/Winlogon/Disconnect/Screen-saver, with the processes owning
  windows on them (hidden-VNC shape; a browser or Explorer there scores 0.85). Names are not allowlisted
- Payload scan (`EtwThreatIntelMonitor` / `UnbackedPeScanner`) also inspects executable views of
  page-file-backed sections and reports a PE there as `Memory Payload: Executable PE in Section View`
  (Tier2/LogOnly, `PayloadEvidenceSource=PagefileBackedSectionView`). File-backed views are not inspected.
  The credential-theft containment chain still accepts only `PrivateExecutableAllocation`

##### FR-19: Settings dashboard (v2.2.2)

- Tray **Settings** / double-click opens the **built-in** WinForms dashboard (`AgentDashboardForm`)
- Do not open a browser or `http://` URL for Settings
- The localhost web dashboard is not started
- (v2.2.0 leftover, if HTTP UI is ever re-enabled: bearer-only, no Referer auth, no secrets in `GET /`)

##### FR-20: Game-path reputation skip (v2.2.0)

- On-execute file reputation may skip known entertainment install trees
- Skip MUST refuse user-profile / Temp / Downloads / Desktop / Documents paths (`ShouldSkipReputationForGamePath`)
- Memory-inspect skip (`IsGameOrAntiCheatPath`) is not a reputation skip and is not a trust grant
- A fake `steamapps\common` under `%AppData%` must still be reputation-scanned

---

#### Non-Functional Requirements

##### NFR-1: Safety
- Active response is enabled by default; President's Law categories cannot be allowlist-suppressed into silent kill bypass
- The tool must not self-replicate or hide itself as malware would
- No kernel drivers required for core detection (userland EDR)
- Never quarantine OS-critical / WRP paths
- Never NetworkIsolate private/LAN addresses
- Weak single-signal heuristics (shell+port, Downloads network, SeImpersonate alone, bulk-transfer tools, System32 redistributable writes) must be LogOnly - never kill seeds
- DLL remediation (`DllUnloadEngine`) uses process-tree containment for mapped hostile modules and disk quarantine. A disk plant alone does not authorize killing its writer. Reports distinguish verified exits, actual quarantine, already absent sources, deferred removal and failure.

##### NFR-2: Reliability
- Monitors must fail independently - one monitor failure must not crash the service
- All exceptions must be caught and logged; no silent failures
- All `IDisposable` / `IAsyncDisposable` objects must be properly disposed
- Telemetry queue must be **bounded** (DropOldest under flood) to prevent OOM
- Optional features (ETW and Event Log) must fail soft and self-disable permanently after hard failure - JSONL and core detection continue

##### NFR-3: Performance
- Must not materially impact system performance during normal operation
- Detection deduplication must prevent log flooding
- Process ancestry snapshot must use atomic swap (no reader blocking)

##### NFR-4: Portability of Privilege
- Service requires SYSTEM for full detection/response
- Agent runs as logged-in user with reduced capability (UI / session hooks only)
- Degradation / missing elevation must be logged clearly

##### NFR-5: Testability
- Detection rules and response contracts must be unit-testable without live malware
- Tier2 response contract must be verified by automated test
- Composite detection logic must be testable with mock detection engine
- Security remediations covered by versioned suites (e.g. `V181SecurityHardeningTests`, `V200PlatformTests`)
- `ProductPostureTests` must verify all proactive host mutation defaults are deny

##### NFR-6: Response-path hygiene
- Prefer native APIs / P/Invoke / COM for kill, firewall, DNS, ARP
- Installer and some integrity helpers may still shell `sc`/`icacls`/`netsh`/`secedit`/`LGPO` (documented exceptions)
- Prefer cancellable async delays; short `Thread.Sleep` allowed only for documented settle/STA cases
- No async/await on Agent STA thread - all background work on dedicated `Thread` instances

##### NFR-7: Intentionally out of scope
- Pre-kill offensive deception (removed for AV compatibility)
- Kernel PPL / ELAM driver
- Online reputation/feed/report transports (removed in 3.2.3; the standalone legacy Worker does not reconnect the endpoint)
- Direct law enforcement API filing (no consumer EDR API exists)

---

#### Document history (parity)

| Version | Notes |
|---------|--------|
| 1.7.9 | Agent Settings UI requirements added |
| 1.8.1 | ActiveResponse defaults, response matrix, proxy auth, quarantine ACL, no DeceptionEngine, dedup windows, isolate private-IP deny |
| 1.8.3 | Observe-first: protect on confirmed attack; weak path/port/shell heuristics LogOnly; IPSec attack-only by default; `RestrictivePortHardening` opt-in full lockdown |
| 1.9.3 | Tier1 response authorization chain-confirm model; silent observe; chain-confirmed packs always; weak seed never chain-nuke |
| 1.9.4 | Digital coercion / surveillance toolkit composites; Safety UI page; platform-agnostic host-tool scope |
| 1.9.5 | Windows Event Log trail (critical only); graceful degradation on barebone Windows |
| 1.9.7 | Work-first posture law; ProductPosture gate; proactive host mutation default-deny |
| 1.9.9 | Privacy service observe-only; bulk transfer / torrent = T2 observe, never Exfil terminal |
| 2.0.0 | WeightedCorrelationEngine + score cards; MITRE ATT&CK mapping; plugin architecture + signed rule packs; ops metrics; Service<->Agent IPC; SelfPathGuard; EnforceActiveResponse default corrected to false |
| 2.0.1 | MitmDefense suite requirements (FR-18); planted-cert / ghost-Cast / rogue-Cast / FCM opt-in defense |
| 2.2.0 | FR-19 dashboard bearer (no Referer auth); FR-20 game-path reputation skip; V217 monitors registered; kiosk LGPO must not weaken the host |
| 2.2.3 | T1-24 Dream Job; T1-25 LegacyHive; T1-26 Cloud Files/ShieldBreak; KEV UBR toast; C-20-C-22 |
| 2.2.4 | T1-27/T1-28 generic CVE-class; T2-08-T2-10 MOTW/ClickFix/Patch Tuesday; C-23-C-26; CveShield Windows OS KEV |
| 2.2.5 | Module identity unload: foreign mapped PE FreeLibrary-APC immediately; count is not a signal; MZ/compact unbacked RWX execute-strip |
| 2.2.6 | Keep all of Windows except Temp; never kill host unless a user-writable drop failed to unmap; JIT RWX (no MZ) is not ALLOCVM_REMOTE |
| 2.2.7 | Module identity unload is permanent Tier1; hijack-name plants quarantined on drop (file only); no config flag may disable |
| 2.2.8 | T1-29 WMI triple + policy rewrite; C-27; WMI-Activity ETW provider #10; wmiadap module walk |
| 2.2.9 | Unified web dashboard in native window; WebDashboardService re-enabled; BrowserLauncher removed |
| 2.5.9 | T1-30 infostealer credential-access + collect/package/exfil; `SensitiveFileAccessMonitor` (browser cred/session stores + dev secrets + document archives, Restart-Manager PID attribution); composites C-28 Infostealer: Credential Access + Outbound, C-29 Data Staging + Exfiltration; raw file-access legs Tier2 observe, kill only via composite |
| 2.6.0 | T1-31 local network path MitM; FR-21 protective VPN-shield remediation; `VpnShieldEngine` + `VpnShieldConfig`; `ResponseAction.VpnShieldUp` (non-kill, `ProductPosture.AllowsVpnShield` default off); composite `Network Tamper: Local MitM Chain` (>=2 distinct tamper vectors incl. WPAD + Wi-Fi deauth/evil-twin); raise userland RAS tunnel -> clean -> verify clean -> drop, fail-safe holds tunnel |
| 2.6.3 | T2-11 update/servicing-surface abuse; `UpdateServicingMonitor` (CoreDetection group): servicing actors spawning shells/LOLBins/cred tools, CAB/MSU extraction to abnormal paths (CVE-2021-40444 `..\` class), unsigned/non-Microsoft servicing binaries via `SignerTrustService`, plain-HTTP/non-Microsoft update source; all Tier2/LogOnly observe fuel, composes with `RegistryMonitor` service-drop + `FileActivityMonitor` writes; never self-authorizes a kill |

Certificate purpose/private-key classification is not implemented by the current trust-marker guard; see certificate policy (Reference notes: certificates section of this file).

##### FR-35: Administrator-approved DNS repair (3.2.4)

Eligible unmanaged adapters support fixed public-resolver profiles and saved-state restoration through authenticated IPC with a real elevated administrator caller. A fresh configuration fingerprint, protected durable snapshot and accepted pre-action audit are required before mutation. Both enabled address families, effective resolver read-back and cache flushing contribute to verification; failure/cancellation attempts bounded rollback. Partial and refused outcomes remain visible. No external DNS queries, automatic Tier2 repair, router-clean verdict or commercial-product parity is implied. See DNS repair ([CHANGELOG.md](CHANGELOG.md), record "DNS_REPAIR" in 3.2.5) for platform validation and recovery limits.

##### FR-36: Interrupted DNS recovery (3.2.5)

Persist starting and intended states before each DNS mutation. After restart, an administrator may explicitly recover an unresolved transaction to its original snapshot using a fresh preview. Only static values within the saved family states, unchanged protocol support and no newer transaction permit recovery; legacy/missing plans and unrelated settings are refused. An unresolved transaction blocks stacking a new repair. Recovery failures roll back to the freshly approved state and retain the original recovery target. No startup auto-mutation is permitted. Native validation runs only under the guarded disposable Windows fixture, with independent emergency restoration.

In 3.2.5, the legacy RegistryMonitor proxy-change path is Tier2 LogOnly and no longer writes/deletes proxy values to restore startup observations. This does not add a manual proxy repair workflow or complete interactive-user/WinHTTP policy coverage.

#### Read-only audit requirements (3.3.1)

On-demand scans expose bounded recent investigation history and selected hardening
read-back through existing authenticated IPC/dashboard paths. Configuration and
runtime snapshots must be distinguished; missing or partial telemetry cannot produce
a clean-system verdict. Audit collection must not mutate configuration, terminate
processes, fetch external intelligence or emit containment-authorizing signals. Local
report download must disclose account/address/application-path exposure.

##### Installer, relay and secondary-volume coverage (3.4.0)

A matched Python socket/shell command may use the existing authorized reverse-shell response. Credential-read correlation requires actual Kernel-File read provenance, fresh evidence, a verified live process creation time, and independent confirmed C2 or reverse-shell evidence. Plain relay connections, watcher changes and game/installer names alone must not authorize containment. The file scanner includes ready fixed/removable volumes and reconciles changing drive roots. File-verdict observations do not acquire kill authority. See coverage and Windows acceptance checks ([CHANGELOG.md](CHANGELOG.md), record "INSTALLER_RELAY_COVERAGE" in 3.4.0).

##### DLL-loader payload corroboration (3.4.0 follow-up)

Private-PE inspection shall cover eligible remote-API targets without host-name restrictions, including RX code with non-executable allocation headers. It shall validate executable section layout within explicit query/read/time budgets, remain Tier2 LogOnly alone, and retain existing process-memory protections. A corroborated Kernel-File credential read shall match a verified live process creation time. The resulting response shall pin that lifetime, contain the victim/descendants only, and not quarantine a possibly clean backing EXE or mark its hash as malware. Tests and native acceptance limits ([CHANGELOG.md](CHANGELOG.md), record "LOADER_PAYLOAD_COVERAGE" in 3.4.0).


##### Standalone product target and 3.4.0 hardening

- Gnyida shall target standalone userland protection without assuming Defender or
  another antivirus supplies missing detection. Maintain the [capability matrix](CAPABILITY_MATRIX.md)
  with actual implementation, gaps and validation; do not claim universal product parity.
- Runtime VBS, Credential Guard, Memory Integrity and LSASS protection shall be distinguished
  from registry configuration and unavailable provider state. Credential Guard shall explain
  domain-account scope and exclusions for local/personal passwords and browser sessions.
- Persistent TCP/drop/DNS history shall not cross process lifetimes or unknown identity.
- Run-key removal shall require verified file quarantine, exact direct-launch attribution,
  unchanged typed value and absence read-back; argument substrings shall not authorize it.
- Injected-victim responses shall request only scoped process containment and accurately
  report verified exits without claiming backing-file quarantine.
- Native CI shall exercise owned-process response and unrelated-process survival, temporary
  registry attribution and explicit runtime-provider degradation, in addition to pure tests.


##### Runtime-log remediation (3.4.1)

Filename/command-based kernel-loader indicators and classic port observations are
context-only at emission, classification, correlation and dispatch, including legacy
family/chain fields. TCP snapshots cannot identify initiation direction. Port hardening
uses owned modern Windows Firewall filters and explicit configuration read-back, replacing
legacy English IPSec output parsing; domain policy and packet enforcement remain distinct.
ETW subscriptions filter consumed IDs without dropping credential name/read events;
protected-provider denial and new event loss are reported independently. Watcher overflow
recovery requires a fresh content walk, with inaccessible enumeration kept degraded.
Process-only chain responses do not request quarantine. See validation details ([CHANGELOG.md](CHANGELOG.md), record "LOG_REMEDIATION_3.4.1" in 3.4.1).


##### Report-based coverage and collection safety (3.4.2)

Reported RAT marker pairs, Vault reads and loaded-user persistence observations do not
independently authorize destructive response. Process-tree termination refuses critical
or unqueryable targets using pinned-handle queries; no critical flag is cleared. ETW
payload pointers are copied into bounded owned storage before callback return, with
queue loss/busy handlers disclosed. File walks avoid unconditional settling delays for
stable files, skip reparse directories and retain incomplete-coverage evidence. The
summary-first dashboard keeps full sensor details searchable behind explicit controls
supported by the legacy browser. See scope and tests ([CHANGELOG.md](CHANGELOG.md), record "RELEASE_3.4.2" in 3.4.2).


##### Detection and collection reliability (3.4.3)

- Evidence prose must never become a filesystem path or installer exemption. Malformed
  path metadata must not abort detection handling. Preserve the detection in local
  logging and distinguish evaluation from policy/dispatch diagnostic failures.
- File/registry overload must not consume process/image queue capacity. Keep copied
  payloads bounded and ordered within each provider. Report real overload separately
  from unused event IDs and intentionally coalesced path-less registry host hints.
- Continuing visibility gaps must remain visible without creating a new incident per
  alternating loss poll. Coalesce repeated requests for current-state reconciliation.
- Inbound firewall policy must retain one verified object per owned rule across
  repeated application, repair owned duplicates and preserve unrelated rules.
- Retry incomplete file walks without removing active watchers or changing filesystem
  ACLs. Keep access-denied/locked paths incomplete and display bounded error examples.
- Enabled privileges alone are context, never credential-dump or token-theft proof.


##### Service availability and observed false positives (3.4.4)

- Native firewall/WMI initialization must not block hosted-service startup. Preserve
  mutation verification and explicit failure status while startup proceeds.
- Bound connect, write and read with a common IPC deadline. Keep request/reply size
  limits distinct, preserve authentication and report SCM state independently.
- IPC failure must not imply Stopped; missing SCM evidence must remain Unknown.
- Hidden shell windows alone must not authorize ClickFix kill or seed a false
  reverse-shell composite. Do not exempt a task, process name or registry path.
- About must include the separate Guard process. Certificate-marker absence is
  review context, not attack proof or permission for mutation.


##### 3.4.6 maintenance boundary

Unverified foreign-path DLL identity alone now produces a Tier2 review event, not process containment or a runtime trust grant. Explicit writable-drop and sideload-plant checks remain separate. MalwareBazaar and ThreatFox integrations are removed because their current feeds require Auth-Keys; CIRCL supplies known-file context only. Duplicate per-PID registry hints coalesce before queue admission; all other event and loss semantics remain unchanged. Owner-created GSecurity IPsec policy is preserved during uninstall. See 3.4.6 release scope and limits ([CHANGELOG.md](CHANGELOG.md), record "RELEASE_3.4.6" in 3.4.6).

## Threat model (formerly docs/THREAT_MODEL.md, full text before the 4.3.0 merge)
### Gnyida - Threat Model

#### 4.0.7 boundaries

- **Script lockdown (Restrictions.reg) exempts elevated processes.** `PolicyScope=1` means Windows does not apply the Safer rules to a token with Administrators enabled, so installers (UAC-approved or SYSTEM, such as msiexec custom actions) can run the scripts they extract to `%TEMP%`. Malware that obtains an elevated token runs scripts unhindered, but it could already rewrite or delete the policy. Non-elevated scripts are refused before they start. The Script Kiddie Shield runtime layer mirrors this exemption only for its two location rules; its behaviour rules apply to every process.
- **Allow rules are path rules under admin-only folders.** `<Program Files>\*.ext` rules (six depths) are read from HKLM registry macros, not environment variables a parent process controls. Windows files are allowed by exact path only, so the user-writable folders inside Windows gain nothing. Constrained Language Mode and AllSigned still apply machine-wide, including to elevated installers that run unsigned PowerShell.
- **Exploit mitigations are Windows-enforced and narrow.** `ExploitProtectionHardener` sets no-remote and no-low-label image loading for document, archive and media applications. These stop DLL planting from network shares and low-integrity drops; they do not stop in-process shellcode, and they are not HVCI. An administrator can clear the IFEO values.
- **Minifilter inventory sees what the kernel reports.** A kernel attacker can hide a filter from both the registry and Filter Manager views; detection is Tier2 and Gnyida never unloads a filter.
- **Feodo Tracker list is untrusted input.** It can only produce Tier2 LogOnly findings on established connections. A poisoned or stale list cannot block traffic or kill processes; private and reserved ranges are discarded, and a malformed body never replaces a good list.
- **Response deduplication is identity-bound.** A repeated action is suppressed only for the same process (PID plus creation time); a reused PID gets its own response.
- **Self exemptions are path-bound.** `Gnyida.PolicyHost.exe` and `GnyidaAutoRotate.exe` are exempt from self-reports only under the install folder (final path); the PowerShell host-pipe exception additionally requires the PID in the pipe name to match the pipe owner. `conhost.exe` is exempt from the token-privilege audit only at the exact System32/SysWOW64 path with a Microsoft signature. Certificate, Cast, FCM and MitM defenses are unchanged.

#### Red/blue audit remediation (3.7.1)

A source-aware red/blue review found paths where an attacker-controlled signal could steer SYSTEM, or where a local user could reach a secret. Closed in 3.7.1:

- **Dashboard token disclosure.** Any local process could `GET http://localhost:19845/` and read the bearer token from the page. The token is no longer embedded. A request without the token gets a secret-free bootstrap page. `Host` and `Origin` are pinned against DNS rebinding, a CSP is sent, bodies are capped, and exception text is not returned. Residual: the token is still in the tray launch URL (stripped from the address bar after load), and a same-user process that can read the Agent's memory or the WebView profile can still obtain it.
- **SUBST as a kill trigger.** Any user can create a SUBST drive. Gnyida used to kill the creator, its parent, and every process started in the last 30 seconds outside Windows/Program Files. It also deleted Run values and scheduled tasks on substring matches. Now it only dismounts the drive and emits Tier2 reports.
- **Parent-PID steering.** Parent PIDs are attacker-selectable. Ancestor kills now refuse signed images, images under Windows/Program Files, unresolved identities, and known security/VPN products. Residual: an unsigned user-writable ancestor is still contained, which is the intended behavior for loaders.
- **Registry deletion from metadata.** The executor now deletes only allowlisted persistence shapes, bound to the observed value.
- **Link-following file mutation.** Path-based quarantine refuses reparse points and hard links. The `takeown`/`icacls` fallback is removed. ISO images are vaulted, not deleted. Residual: a check-then-act race on a plain path remains possible where the parent directory is user-writable. `ContainKnownHashAsync` is the pinned-handle reference design.
- **Writable install directory.** The service and setup refuse a non-Program Files or non-admin-writable install directory, because LocalSystem loads every DLL there.
- **Planted IPC key and pipe squatting.** The data and `Secure` directories are re-owned and verified. An untrusted key file is regenerated. The pipe uses a first-instance claim and the client verifies the server is the session-0 installed service. Residual: the HMAC key remains readable by interactive sessions by design; privileged operations stay gated on an elevated administrator token.
- **Name-keyed trust.** Ancestry-root names, installer/redist names and "Microsoft" substrings no longer grant demotion or trust without a trusted-root location, the real system directory, or an exact Microsoft signer identity.
- **Blind spots.** ETW session enumeration used a wrong struct offset and likely never read session names. It now uses the native layout. `NtTraceEvent` modification, companion-binary replacement and a rewritten service `ImagePath` are now reported (Tier2 / LogOnly).

- **Mass-deletion scope.** Temp-directory deletions no longer count toward the wiper threshold (this removes a kill on test runners and build tools). Tradeoff: a wiper confined to Temp is not detected by this rule. That is no loss of user data. Deletions elsewhere count as before, and Temp deletions do not dilute them.
- **Default password policy.** The shipped template no longer allows blank, simple or reused passwords machine-wide. Only an opted-in AutoRotate install lowers the minimum length, and it restores the original on uninstall.

Still not addressed (documented limits): process ghosting/herpaderping, direct/indirect syscalls and unhooking, reflective .NET loading, Kerberoasting, kernel attackers, and evasion that stays below the published Tier1 confidence floor or spreads activity across short-lived PIDs.

#### Pending automatic exploit maintenance

ExploitShield is a separate online SYSTEM task. Internet metadata is untrusted
selection input: it supplies CVE IDs only, while Windows Update/WSUS supplies
applicability and signed vendor security packages. Metadata cannot supply code,
commands, package URLs or new process-response authority. A compromised feed can
influence which otherwise-applicable approved security fix is selected; fixed
source URLs, restrictive task/install ACLs, bounded parsing, durable pre-action
audit and update revalidation limit that boundary. The task respects configured
update policy and does not request a reboot. Feed failure, manual requirements,
reboot-pending and failed/unverified installs remain explicit. No guarantee is
made for unknown/no-fix exploits or applications outside the update catalog.

Posture feed (3.8.3): the companion's `posture.json` reaches the Service as Tier2
LogOnly patch-posture events only. An attacker who could write it could hide or
invent missing fixes, so the Service ignores it unless the file and folder are
owned by Administrators/SYSTEM, grant no other writer and are not reparse points
(failing closed with an "untrusted" event). Its CVE lists come from internet
metadata, so posture events carry no `CVE` key and cannot become an exploit leg
in correlation or authorize any response. A no-CVE zero-day (for example SignDrop)
never appears in it.
See [operation and native validation gaps](../tools/Gnyida.ExploitShield/README.md).

#### Current runtime boundary (3.4.5)

Attackers are assumed to possess the source, compiled defaults, thresholds, exclusions and this threat model. No security claim depends on hiding them. A single supported complete socket-shell behavior can authorize Tier1 response without waiting for a second event. Direct socket-shell response is fresh, lifetime-bound and durably audited; it avoids ancestor/backing-file response and refuses a reused PID or missing identity. Existing critical/self/game handle-safety limits still apply and are not proof of process trust. Unsupported/custom payloads, observation gaps, short-lived activity and privileged/kernel attackers remain material limits.

NanoAV coverage runs under Gnyida policy, not the archived independent engine. Its unsigned-file cache bug is not imported. Service-only hash context is online; outbound self-blocks are removed and Service/Guard plus Agent retain inbound packet blocks. Hashes do not authorize process kills or grant runtime trust. A separate exact current malware-hash file policy requires bounded same-object revalidation, durable audit and encrypted recovery. A compromised reputation source could induce file containment; recovery copies, protected-path/refusal rules and the 16 MiB cap limit damage but do not authenticate vendor verdict correctness. Byte-range locks do not exclude every pre-existing writable mapping. Delete-pending is not immediate neutralization.

Raw privacy indicators are separate Tier2 observations. An unexpected non-game overlay warrants high-priority review, not an unsupported accusation of recording. Graphics DLLs do not prove capture; ConsentStore records can be stale and do not prove user intent or a current process owner. Foreground input recipients are not injected-input senders. The dedicated privacy composite requires a verified current overlay owner and independent terminal socket-shell proof in the same process lifetime. It does not delay that terminal response. Ordinary game streaming, microphone/webcam permission and overlays alone cannot authorize termination.

TLS heuristic emitters and the central executor both require explicit thumbprint distrust policy for autonomous certificate mutation. Expiry/EKU/trust metadata/event-log proximity cannot authorize removal or killing an inferred adder. Already absent certificates are not reported as another verified removal.

See pre-push red/blue review ([CHANGELOG.md](CHANGELOG.md), record "AUDIT_3.4.5" in 3.4.5) and source/migration limits ([CHANGELOG.md](CHANGELOG.md), record "NANOAV" in 3.3.8).

#### Running next to a VPN client (3.6.8)

Gnyida no longer raises, bundles or installs a VPN; GVPN is a separate project and any VPN client may run alongside. A VPN does not blind Gnyida's process/connection telemetry: ETW, the TCP/UDP owner tables and WFP net events observe sockets per process before the tunnel encrypts them. What changes with a VPN is the local path, so tunnel interfaces are classified (`VpnTunnelClassifier`) by IANA interface type or driver-supplied description, never the user-renamable connection name; Wi-Fi is never classified by description. Tunnel routes, gateways and adapters are recorded as Tier2 and tagged so they never become legs of the `Network Tamper: Local MitM Chain` composite, which is itself a LogOnly report. **Tradeoff:** a local administrator who installs a driver whose description looks like a VPN can make that interface's route/gateway/adapter observations count as tunnel context instead of LAN MitM legs (B1 ceiling - they could already change routes directly); ARP, DNS, bridge, WPAD and Wi-Fi legs are unaffected, and the tag is honoured only on host-wide PID 0-4 monitor events. `VpnTunnelLeakMonitor` reports, without mutating anything, a tunnel going down, public IPv4 routed outside the tunnel, a physical IPv6 path next to an IPv4-only tunnel, and resolvers left on physical adapters. It uses OS state only: a VPN client's log (for example GVPN's `vpn.log` under the user's AppData) is user-writable and is not read or trusted. Enforcement (a kill switch) belongs to the VPN client. Payload contents inside a tunnel and anything the VPN server does with the traffic remain outside Gnyida's view.

#### Firewall defaults, policy stores, and monitoring (3.2.3)

The service manages PersistentStore and, when the OS exposes it, the local computer Group Policy store (`localhost`). It mirrors Gnyida's own process blocks into local Group Policy and inspects ActiveStore, including rule filters, enforcement status, profile settings, and BFE/MpsSvc health. It never writes a domain GPO. Effective domain exceptions, disabled/overridden profiles, missing rules, or non-enforced filters produce visible conflicts and a dashboard attention state instead of a protected claim. A trimmed image without a local GPO store uses PersistentStore; missing NetSecurity/PowerShell means policy management is unavailable and is reported, while COM inbound-block reconciliation and local detection continue.

Inbound allow rules in both local stores are disabled and retained. Outbound allow rules and default outbound actions are preserved; Gnyida's old outbound self-blocks are retired. Firewall profiles are enabled and default inbound policy is Block in the two writable local stores. Exact DHCP-service UDP 68/67 and 546/547 rules are exempt. System-only ICMPv6 error/control types 1-4 and neighbour/router discovery 133-136 are exempt to preserve outbound IPv6; echo and arbitrary application ICMPv6 rules are not. The policy does not automatically enable an existing disabled essential rule.

Registry tree notifications trigger coalesced rechecks, with a 15-second polling fallback. These are detection/reconciliation intervals, not an atomic prevention guarantee: an unapproved exception may exist briefly before reconciliation. New exceptions and re-enabled unapproved exceptions are disabled again on refresh/restart. Windows changes cannot be reliably distinguished from manual changes from the Enabled flag, so opt-in is explicit. Approval is bound to the store, exact rule name, and complete filter identity; changed definitions lose approval. Privileged approval/revocation is not exposed over the user-session web/pipe API.

Administrators can approve an existing rule from an elevated terminal in the install directory:

```powershell
.\Gnyida.Service.exe --allow-inbound PersistentStore 'Exact-Rule-Name'
.\Gnyida.Service.exe --allow-inbound localhost 'Exact-GPO-Rule-Name'
.\Gnyida.Service.exe --deny-inbound PersistentStore 'Exact-Rule-Name'
```

The names are the rule `Name` identifiers, not translated display names or wildcard patterns. No new arbitrary rule or command is created by these operations. Windows Firewall UI can still disable an approved exception; enabling an unapproved exception there is temporary until the next reconciliation.

An ACL-protected, atomic rollback journal records original enabled/profile states before changing them, supports interrupted operations, and is serialized across service/administrator processes. Uninstall restores matching recorded original states and removes owned self-blocks; changed rule definitions are skipped and reported. `Gnyida.Service.exe --restore-firewall` is an elevated rollback command that first stops the service/watchdog. Starting Gnyida again resumes the baseline. Preserve the journal for recovery; a malformed/unsafe journal fails visibly rather than silently replacing the original state.

The fixed, embedded NetSecurity management script runs through an absolute Windows PowerShell path with no profile. Script text is embedded code; request/rule data travels as JSON, not command interpolation. Output, execution time, and pre-authentication pipe input are bounded. This management-only bridge is the reason PowerShell is used here: the firewall COM API does not offer the required policy-store selection. No online lookup is involved.

#### Runtime exploit observation (3.2.3)

Existing ETW process/module, credential-access, injection, script, file, DNS, and network sensors remain active. A new bounded, passive cross-process rule correlates recent non-loopback networking with an evasive script child for all process identities, including Defender/security software, browsers, games, and OS hosts. It handles expiry/PID-reuse reset and emits Tier2 LogOnly context, never exploit proof or kill authority. Classic-port observations now cover browsers/games too and remain Tier2; a port alone is not a kill reason. Persistent-connection follow-up no longer omits recognized application identities, and child-spawn analysis requires actual parentage rather than coincident process start times.

Game/anti-cheat memory-handle safety restrictions remain. Protected/PPL processes, missing/stripped ETW providers, inaccessible memory, event loss, and unobservable exploits limit userland coverage. A signed image or trusted install path does not establish runtime safety. This release does not claim detection of every exploit or a patch for application/OS vulnerabilities.

#### Offline operation and privilege boundary (3.2.3)

Gnyida does not query API-key-required malware reputation services or send threat/evidence reports. The Service may fetch the keyless Feodo Tracker C2 IP list for Tier2 network context; CIRCL hashlookup is used only for exact known-file context during execution-time or on-demand analysis. Neither source supplies a malware-free verdict. Local behavioral telemetry, static/ML analysis, local KEV catalogs, and local evidence packs remain available. Missing external context is Unknown, never clean. Legacy settings cannot re-enable removed transports.

The SYSTEM service installs and reconciles six fixed, executable-scoped Windows Firewall block rules: inbound and outbound for Gnyida.Service.exe, Gnyida.Agent.exe, and GnyidaAutoRotate.exe, on Domain/Private/Public profiles, for non-loopback IPv4/IPv6 traffic including LAN/link-local destinations. Loopback is excluded from the blocks because an allow rule cannot override a matching block. Rule identifiers remain stable across upgrades, and uninstall removes only these identifiers. Firewall failures or disabled profiles are logged as errors and retried every minute; local detection continues without falsely claiming network enforcement. The service must run with installation/admin privileges to manage these rules. Authenticode verification uses cached URL data only.

The Agent uses an explicit asInvoker manifest and refuses SYSTEM/elevated-administrator execution. The service watchdog checks the session token and selects its limited linked token where necessary; if no suitable token exists it refuses an elevated launch. The Agent applies only its own process mitigations, writes logs/restart state to user-owned storage by default, and delegates privileged operations to the service. Module UI requests schedule service inspection rather than directly quarantining a browser-supplied file path. Certificate requests retain the service's explicit distrust-list authorization. If the service is unavailable these operations fail without an elevated fallback. No generic command execution, arbitrary privileged file-write/delete, or response-disable operation is exposed.

The privileged service still contains system sensors and the response engine: this is not yet a minimal standalone privilege broker. Splitting ETW/native sensors and response execution from the rest of analysis is future work and requires its own protocol and authorization review. Agent-only operation has reduced visibility and response capability. The existing service IPC now denies network-logon access, bounds input to 16 Ki characters before JSON/auth parsing, and disconnects stalled request readers after five seconds; HMAC, freshness, replay checks, and the operation allowlist remain in place.

These controls reduce exposure; they do not confine an already-compromised SYSTEM process. Such a process can potentially alter firewall rules or use other processes/OS services. Malicious local files, telemetry, dependencies, and IPC remain attack surfaces. The localhost dashboard is still active and authenticated. There is no longer an off-host evidence mirror; administrators can destroy local evidence. No kernel/PPL boundary is claimed.


**Version: 3.0.4**

This document assumes the attacker has read the source code.

#### Historical implementation notes

Versioned subsections below record earlier behavior, not additional current response authority. In 3.2.2, certificate trust-marker absence became Tier2 review-only; only explicit thumbprint distrust authorizes certificate mutation. In 3.2.3, online transports and automatic off-host mirroring were removed. The current controls above and requirements (Requirements section of this file) take precedence.

##### Certificate-store observations and mutation authority (current)

A trusted-store certificate can affect TLS and signed-code trust, but its presence, Subject/Issuer strings or absent OS trust markers do not establish hostile installation or malicious use. `RootStoreGuard` inventories existing certificates as well as later changes. Missing AuthRoot/OS trust markers yield Tier2 LogOnly review findings.

Missing Windows root markers are review-only and cannot establish malicious use. Explicit thumbprint distrust authorizes blocking and associated file quarantine. Exact machine Disallowed matches permit duplicate Root/CA removal.

##### v2.8.2 - a new network adapter appearing ("attacker adds his network to mine")

Answers a direct user question: can an attacker just add their network to yours? The layer-2/3
variants (rogue DHCP, evil-twin, ARP, rogue PAC) were already covered by `ArpSpoofMonitor`,
`WifiSecurityMonitor`, `WpadProxyMonitor`, the DNS validators, and `RouteTableMonitor`. But the
*on-host* first step - a new network adapter appearing (USB Ethernet, a second Wi-Fi NIC, or an
overlay/VPN virtual adapter like WireGuard/Tailscale/OpenVPN) - was a silent gap: `NetworkInterfaceGuard`
baselined physical adapters only to re-enable one that went *down*, never diffed for **additions**,
and `RouteTableMonitor` deliberately excludes virtual adapters. Windows itself surfaces no
user-visible event for a new adapter, so nothing recorded it. Now `NetworkInterfaceGuard` baselines
the full adapter set (physical + virtual) at startup and emits **`Network: New Adapter Appeared`**
(Tier2 / `LogOnly` observe-fuel, confidence 0.45; since 3.6.8 a VPN/overlay tunnel adapter is recorded at 0.30
and tagged so it is not a MitM leg - see "Running next to a VPN client"; overlay/VPN flagged not
excluded) for any adapter added afterwards. It is **never auto-removed** - a new dongle is a
legitimate admin action. Its value is composition: the new-adapter signal and the pre-existing
`Network: Default Gateway Changed` signal are now `IsNetworkTamperFuel` with distinct vector labels
(`NewAdapter`, `Gateway`), so either one alongside an independent ARP/DNS/route tamper reaches the
`Network Tamper: Local MitM Chain` VPN-shield composite. **Honest ceiling:** a local admin can always
add an adapter (a legitimate OS operation needing exactly the privilege they'd already have, per B1);
Gnyida does not and cannot prevent it - it makes the addition visible, durably recorded, and able
to corroborate a MitM chain. Prevention for the LAN-side variants lives on the network (WPA3, 802.1X,
DHCP snooping), not in a userland host agent.

**v2.8.3 route/gateway follow-up.** Two `RouteTableMonitor` blind spots from the 2.8.2 audit are now
closed, both Tier2/observe-fuel: a new **non-default route** (previously only the `0.0.0.0/0` default
and `/32`-netmgmt host routes were recorded - a more-specific `/24` that shadows a subnet's path was
silently baselined) emits `Network: New Route Added`; and a gateway on a **secondary adapter**
(gateway detection formerly inspected only the first adapter, missing a rogue second-NIC gateway or
DHCP lease) emits `Network: Additional Gateway Appeared`. Both feed the MitM composite as independent
`Route` / `Gateway` vectors. Same ceiling: routes and gateways are added legitimately by DHCP / VPN /
multi-homing, so these observe and corroborate - they do not prevent or revert.

##### v2.6.8 - silent / user-directed harm, and state-baseline reconciliation

Addresses a threat class that every prior Gnyida defense structurally misses. Every terminal
family (credential theft, C2, ransomware, injection-then-exfil) is defined around harm to the
**system or its secrets**, and kill authority requires qualifying terminal behavior. Consider instead a module whose only purpose is to harm the **user**: it
emits an audio / hypnotic stream, flickers the screen, or otherwise degrades sleep and wellbeing.
It makes no network connection, touches no credentials, destroys no files, and may be signed with
a **stolen but validly-chaining** certificate. It produces *zero* terminal telemetry and it never
escalates - the steady state *is* the attack. behavioral terminal classification cannot establish malicious intent from that alone, and signature-based trust is defeated by the stolen cert. Neither of Gnyida's existing
axes - behavior, or provenance - is sufficient alone against an attacker who deliberately closes
both doors.

The one thing such a payload cannot avoid is **persisting somewhere** - it must be a module mapped
into some process. So v2.6.8 adds a third, **state-driven** axis: `StateReconciliationMonitor`
(SystemIntegrity group, 5-min cadence). It keeps a **reboot-durable** baseline
(`ModuleBaselineStore`, plain `System.Text.Json` under `%ProgramData%\Gnyida\baseline`, SYSTEM+
Admins ACL - deliberately NOT the boot-bound `SecureCacheStore`, which would re-flag every module
each reboot) of the loaded-module set of a fixed list of **long-lived, low-churn** processes
(`explorer`, `winlogon`, `services`, `lsass`, `csrss`, `dwm`, `sihost`, `taskhostw`,
`runtimebroker`). On each pass it diffs the live module set against the baseline and runs every new
module through **attribution** - the diff is cheap; attribution is the whole product. A delta is
suppressed if it has a trusted load position (`ModuleIdentity.Evaluate` - OS-servicing, keep-tree,
signed Program Files, Roslyn analyzer shadow-copy, GPU ICD, app-directory), if a Windows servicing
actor is/was recently active (`ServicingWindow`), or if its Authenticode signer CN was **already
accepted on this host** (a per-machine first-seen-publisher ledger - the one signal a *stolen* cert
cannot fully launder, because even a valid cert is "new to this host" the first time). Only a delta
that survives all of these is surfaced.

Attacker-relevant honesty (this is the honest ceiling, not a claim of coverage):

- Everything surfaced is **Tier2 / `ResponseAction.LogOnly`, `Family = null`** - observe-only,
  never auto-killed. Reconciliation introduces no new response action and no host mutation. `pid`
  inspection honors the `CanInspect` gate (PPL / anti-cheat skipped, never clobbering
  `MappedModuleCache`).
- The signal is worded for **review, not attribution of intent**. It says "an unexplained module
  appeared in a normally low-churn process; review it." It explicitly does **not** identify who
  placed the module, and it does **not** assert that anyone is monitoring or targeting the user - a
  userland tool sees a module, not an operator, and cannot confirm surveillance. Over-claiming here
  would be worse than silence.
- Reconciliation **raises the attacker's cost and shrinks the blind spot** - an unexplained module
  injected into a low-churn system/shell host is surfaced regardless of what harm it delivers - but
  it does **not** deterministically stop user-directed harm. A payload loaded into a **high-churn**
  host (a browser, a game, an Electron app that legitimately loads many third-party modules) can
  blend into that churn and is out of scope for surface #1. And a validly-signed module that never
  behaves terminally is surfaced for **human review**, not killed - because auto-killing on
  provenance alone is exactly the identity-based response the constraints forbid, and because a
  destructive false positive is a real cost. If the surfaced module later *does* something terminal,
  the durable "unexplained since X" observation is re-emitted on cadence so the correlation layer
  can chain it - it never self-confirms a kill on its own.

Also in v2.6.8: the local-network-tamper (VPN-shield) composite now counts **independent** tamper
vectors, not just distinct rule-name labels - a single root observation (e.g. one gateway MAC
change stamped with a shared `ObservationKey`) can no longer masquerade as two independent vectors
and self-confirm a MitM chain; the network monitors stamp `ObservationKey` so co-derived signals
collapse to one leg. And the Roslyn build-server analyzer shadow-copy path
(`VBCSCompiler\AnalyzerAssemblyLoader`) is recognized in `ModuleIdentity` - gated on the loading
host being a genuine Microsoft SDK binary - so ordinary .NET builds no longer trip foreign-path DLL
quarantine (a real false positive that was quarantining Microsoft/xUnit source-generator DLLs).

##### v2.6.3 - update/servicing-surface abuse observation

Addresses a user question that generalizes to a real threat class: "can something malicious ride in through the Windows update / CAB servicing path?" Gnyida deliberately does **not** try to validate whether an update is genuine - that is impossible from userland and, for a truly Microsoft-signed CDN-delivered payload (Flame-tier certificate forgery), invisible to any userland tool. Instead `UpdateServicingMonitor` (CoreDetection group, 12s poll) watches what the servicing surface *does*, honoring "behavioral signals only for kill authority": it flags a servicing actor (`TrustedInstaller`/`tiworker`/`wusa`/`dism`/`dismhost`/`expand`/`extrac32`/`pkgmgr`) spawning a shell / LOLBin / credential tool, CAB/MSU extraction to a path outside the legitimate WinSxS/servicing/Temp staging (the CVE-2021-40444 `..\` path-traversal class), a binary named as a servicing actor that is unsigned or not Microsoft-signed (`SignerTrustService.GetSignerName`, folded through `AdjustConfidence`), and plain-HTTP or non-Microsoft WSUS / `AutoConfigURL`-style update sources (the WSUSpect on-path class). Every one of these is emitted **Tier2 / `ResponseAction.LogOnly`** (`KillAuthorized` stays false, `Family` left null so `ResponsePolicy.ClassifyTerminalOutcome` never treats it as kill-grade); the monitor never self-authorizes a destructive action. Its value is composition: it does not re-observe file writes or service registration (that would duplicate `FileActivityMonitor` and `RegistryMonitor`, which already emit those and are servicing-path-aware via `IsServicingProcessActive()`), it contributes the servicing-context observe leg that the correlation layer chains with a `RegistryMonitor` driver/service drop or a subsequent beacon/credential-access leg to reach a confirmed composite. Attacker-relevant honesty: this catches malware *behaving* like post-exploitation once a servicing actor is involved (rogue WSUS, LOLBin extraction, a "signed" package that misbehaves, a BYOVD driver dropped around a servicing event - `TerminalFamily.Byovd`, terminal but never solo kill-grade). It does **not** and cannot catch a genuinely Microsoft-signed backdoor delivered over the real Windows Update CDN; that is out of scope for any userland IDS and would require Microsoft's own signing infrastructure to fail. Legitimate servicing - a clean cumulative update installing via `TrustedInstaller`, NTLite/DISM offline image work, a UUP dump conversion - produces no anomalous child, no abnormal extraction path, and Microsoft-signed binaries, so it emits nothing.

##### v2.6.0 - protective VPN shield for confirmed local-network MitM

Closes the *exposure window* during a local man-in-the-middle attack. Gnyida already detected and cleaned the individual tampers (ARP poisoning via `ArpSpoofMonitor`, DNS hijack via the DNS validators, route injection via `RouteTableMonitor`, adapter bridging + DNS lock via `NetworkInterfaceGuard`, rogue WPAD/PAC via `WpadProxyMonitor`, Wi-Fi deauth / evil-twin via `WifiSecurityMonitor`), but the user's traffic still rode the hostile path between detection and cleanup. `BehavioralCorrelationEngine` now correlates these PID-0 SYSTEM signals in a dedicated host-wide buffer and emits `Network Tamper: Local MitM Chain` when **>= 2 distinct tamper vectors** (`ARP`, `DNS`, `Route`, `Bridge`, `AdapterDown`, `WPAD`, `WiFiDeauth`, `WiFiEvilTwin`) land within the correlation window - a single vector never self-confirms, and WPAD (a `WeakObserveSeed`) still also feeds the existing `WPAD Proxy Hijack Chain`. The composite authorizes the new **`ResponseAction.VpnShieldUp`** (non-kill; ordered below `KillProcess` so `KillAuthorized` stays false). `VpnShieldEngine` raises a userland RAS VPN tunnel (`rasapi32` - `RasDial`/`RasEnumConnections`/`RasHangUp`; a visible Windows VPN connection, no kernel driver, no self-hiding, honoring the transparency constraint), asks `NetworkInterfaceGuard` to clean the path, verifies clean for `CleanSweepsRequired` consecutive sweeps, then drops the tunnel. **Fail-safe:** if the path cannot be *verified* clean the tunnel STAYS UP; on `MaxShieldSeconds` expiry the incident is escalated and the tunnel is held - never silently dropped. Attacker-relevant properties: the whole path is gated on explicit `VpnShield.Enabled` (`ProductPosture.AllowsVpnShield`, default off) and a confirmed multi-vector chain, so it is not a speculative trigger an attacker can weaponize into forced tunneling; chain confirmation never rewrites `VpnShieldUp` into a process nuke (`ApplyTierLaw` / `PromoteChainConfirmedFields` preserve it), so a spoofed PID-0 network signal cannot escalate into killing a process. A trusted `ProviderProfile` is preferred; VPN Gate public relays are a caveated last-resort fallback only when `UseVpnGateFallback` is set and no trusted profile exists - the incident log records that a volunteer relay replaces a local attacker with a remote unknown one and is not equivalent to a trusted tunnel. Process-level threats (C2 beaconing, DoH exfil, covert mesh/webhook) are deliberately NOT routed here - a tunnel would merely carry the malicious traffic; those remain kill/isolate.

##### v2.3.5 - script-dropper MOTW + WPAD/PAC proxy hijack (DHCP Option 252)

Two delivery-vector gaps closed. **(1) Script-class droppers.** `MotwBypassMonitor` previously only checked PE files in delivery folders for a missing `Zone.Identifier`. A drive-by or XSS-forced download that drops a `.hta`/`.js`/`.vbs`/`.wsf`/`.ps1`/`.lnk`/`.chm` detonates via WSH/mshta/batch without ever being a PE, so it slipped the PE-only check. The scan now also flags script-class droppers missing MOTW (`CveCoverageHeuristics.IsScriptDropperExtension`) as `CVE Class: Script Dropper Missing Mark-of-the-Web` (Tier2/LogOnly weak observe). Because the correlation engine keys `hasMotwDelivery` on `Contains("Mark-of-the-Web")`, the new signal feeds the existing `MOTW Bypass Execution Chain` automatically when it correlates with a LOLBin, script, or C2. **(2) WPAD/PAC.** DHCP does not deliver JavaScript, but DHCP **Option 252** delivers a *PAC URL*, and a PAC file is JavaScript (`FindProxyForURL`) that the WinHTTP/WinINET auto-proxy resolver executes to route traffic. A rogue DHCP server or malware that sets `AutoConfigURL` can MITM every browser and leak visited hosts even for HTTPS. `WpadProxyMonitor` baselines the current PAC config (a pre-existing corporate PAC does not fire), then emits on a post-startup PAC change, a remote/IP-literal PAC, or WPAD auto-detect + remote PAC - all Tier2/LogOnly. Correlated with C2/exfil it promotes to the `WPAD Proxy Hijack Chain` composite (0.9). Neither monitor reverts the proxy setting or kills - corporate PAC and game ISOs are legitimate; these are observe fuel that only escalate on a corroborating execution or callback leg. This is a userland delivery/observe sensor: it does not patch the DHCP client (CVE-2026-62755 class) and does not stop a PAC-engine memory-corruption RCE - patch the OS for that.

##### v2.3.4 - module identity spans all loadable extensions

`DllUnloadEngine` enumerates every mapped PE via `EnumProcessModules` (`NativeProcessMemory.EnumModules`) **regardless of file extension**, then runs each through `ModuleIdentity.Evaluate`. Identity is path + Microsoft-family signature, never extension. So a foreign / user-writable-drop / non-keep-tree module is unloaded whether it is a `.dll`, a managed `.winmd` (WinRT metadata that carries MSIL), an `.ocx`, `.cpl`, `.ax`, `.node`, `.drv`, `.acm`, `.tsp`, `.mui`, or `.efi`. System-provided `.winmd` is pure metadata and stays keep-tree. `ModuleIdentity.ModuleExtensions` / `IsModuleFileName` and `DllUnloadEngine.IsLoadableModuleFileName` make the filename-keyed helpers extension-aware so a non-`.dll` module is never silently treated as "not a module". Search-order hijack names (`dbghelp`/`version`/`winmm`/...) remain the classic `.dll` set (`SideloadTargets`); those specific names are only sideloaded as `.dll`. Ceprkac's in-process/child `InjectedModuleCleaner` mirrors this: `IsBundledFileName` now keeps bundled `Microsoft.*.winmd` / `System.*.winmd` (WinUI/WinRT), and `IsSideloadFileName` matches the hijack base name against any loadable-module extension. No change to the unload primitive (FreeLibrary-APC) or the protected-host / OS-servicing / game skips.

##### v2.2.8 - WMI triple + policy rewrite

Permanent WMI persistence is `__EventFilter` + EventConsumer + `__FilterToConsumerBinding`, not a consumer name. `WmiPersistenceMonitor` snapshots that triple in `root\subscription` and `root\default`. Hostile CommandLine/ActiveScript consumers are a `WmiPersistence` terminal. `WmiPolicyRewriteMonitor` attributes `SOFTWARE\Policies` hive changes to WmiPrvSE / wmiadap / scrcons (StdRegProv). WMI-Activity ETW 5859-5861 is the fast path. `wmiadap.exe` is module-scanned like WmiPrvSE. Name-only new consumers stay observe fuel.

##### v2.2.5 - module identity, not count

A remote inject is a mapped PE that does not belong. `ModuleIdentity` allow/deny and `DllUnloadEngine` FreeLibrary-APC immediately (permanent Tier1). Hijack-name plants (`dbghelp.dll` next to Chrome **or** a Steam game) are quarantined **on drop** so search order cannot bind them. The only exception is an exact SHA-256 match on a Microsoft-signed file in `ApprovedBundledModules` (KVRT's bundled `dbghelp.dll` 6.12); a name or folder never earns it, and a non-Microsoft `symsrv.dll`/`srcsrv.dll` beside it voids it. Module *count* is not a signal. Games are not VM_READ (Denuvo) - in-memory inject into a live game is a residual gap. Never FreeLibrary lsass/csrss/wininit/DISM/NTLite. **4.0.6:** a `user-writable-drop` module in a Temp folder whose creator (Kernel-File NameCreate PID + process creation time, `ModuleProvenance`) is the loading process, or one of its first four ancestors when the loader is not a Windows binary, is an installer self-extraction and is reported Tier2/LogOnly instead of killed. A DLL another process planted, a dropper's DLL run through rundll32/regsvr32, hijack names and unknown/expired/PID-reused provenance keep kill authority. Residual gap: an in-place overwrite of a self-extracted DLL by another process (no NameCreate) between extraction and load.

##### v2.1.2 - battle hackers, keep play/browse working

Work-first defaults: HID auto-disable is kiosk-only; Steam/Xbox/Store/DirectX/OBS are work surface; Hell's Gate and unmapped-thread scanners require a real stub table / compact shellcode page. Weak browse/play heuristics cannot complete a chain nuke. MitMDefense does not unlock arbitrary host mutation.

##### v2.2.4 - generic CVE-class (userland)

Named campaigns lag. New sensors hunt exploit-host / MOTW / MSI / winget / VS Code / isolation-FS *shape* so the next AFD sibling does not require a new Dream Job pack. Local/cached CISA KEV entries produce asset-match candidates, without verified affected-version applicability. Missing or stale catalogs are not proof of patch compliance. Kernel races still need the OS CU.

##### v2.8.6 - CLFS + token-integrity-jump LPE, kill-on-success

Adds two userland-observable local-privilege-escalation surfaces, wired to fire **only when the
escalation succeeds** - never on touching an interface or matching a signature (that would kill the
legitimate software an attacker hides behind, and an attacker controls the signature). Userland
cannot patch these kernel primitives; apply OS updates.

| Capability | Role | Not a substitute for |
|------------|------|----------------------|
| TokenIntegrityMonitor (integrity jump) | User-session process from a user-writable image now holding a **SYSTEM-integrity token** - the footprint of a completed LPE. Kill-grade `TokenTheft` (Tier1). | The kernel/driver LPE patch itself |
| ClfsExploitationMonitor | CLFS Base Log File (`.blf`) dropped in a staging path outside the legit CLFS/TxR trees (CVE-2025-29824-class). **Observe-only** (Tier2/WeakObserveSeed) - a drop is not proof. | The `clfs.sys` patch |
| ClfsExploitationMonitor (SignDrop, 3.8.2) | CLFS authentication companion file (`.cnpf`) outside the legit CLFS trees, scanned in staging folders and the `Common Files\microsoft shared\ink` folder, plus a posture event when the CLFS authentication Mode is 2 or 3. **Observe-only** (Tier2/WeakObserveSeed); kill-grade only through the same integrity-jump composite. Does not see the object-manager symlink or the Defender RPC call, and misses a `.cnpf` redirected to any other folder. | The Microsoft fix (none at 3.8.2) |

Composite: `CLFS Privilege Escalation Chain` / `CVE Exploit + Privilege Gain Chain` - a CLFS `.blf`
leg (or a confirmed integrity jump) correlated with a same-actor privilege gain / CVE-exploit leg
becomes an instant Tier1 `QuarantineAndKill`. Scoped so it does not intercept the pre-existing
`Kernel Exploit Loader Chain` / `Installer / Package Manager EoP Chain`. The token integrity level
is a fact the process cannot fake without actually holding the token - behavioral, not name/path.

##### v2.2.3 - August 2026 CVEs (userland, honest about the kernel)

Does **not** patch `afd.sys` (CVE-2026-68820). Coverage is the Lazarus Operation Dream Job chain around that bug, KEV patch toast, LegacyHive hive-load, and Cloud Files / ShieldBreak hydration.

| Capability | Role | Not a substitute for |
|------------|------|----------------------|
| DreamJobCampaignMonitor | SecurityPDF, libmupdf sideload, FudModule names, Troy C2 IOCs | KB5121003 / UBR 9168 |
| KEV posture toast | Win11 26100/26200 UBR below 9168 (LogOnly + toast) | Installing the cumulative update + reboot |
| LegacyHiveMonitor | Another user's hive loaded / custom HKU (CVE-2026-62832) | The User Profile Service patch |
| CloudFilesHydrationMonitor | Unknown CfApi sync roots; placeholders in staging (CVE-2026-62713 / ShieldBreak) | Cloud Files Mini Filter patch; does not disable OneDrive |

Composites: `Lazarus Dream Job Chain`, `LegacyHive Privilege Escalation Chain`, `Cloud Files Hydration Tamper Chain`.

##### v2.2.9 - Embedded web dashboard in native window

Tray Settings opens `AgentDashboardForm` containing an embedded `WebBrowser` control pointed at `WebDashboardService` (`http://localhost:19845`). Bearer token auth prevents other local processes from accessing the API. The HTTP listener binds only to localhost. No external browser is launched.

##### v2.2.2 - Settings was native WinForms (reverted in v2.2.9)

Tray Settings opened `AgentDashboardForm` (WinForms panels). No browser, no `http://localhost`. The web dashboard listener was not started.

##### v2.2.1 - tray opens a real browser

Windows 11 with a broken `http` protocol association showed "We can't open this 'http' link" when Settings was clicked. The tray launched Edge/Chrome/Firefox instead of ShellExecute on the URL. Superseded by v2.2.2 native Settings.

##### v2.2.0 - advertised controls actually run

Dashboard bearer is no longer bypassed by a spoofed Referer. V217 monitors (AMSI integrity, honeypot DLLs in a dedicated folder, decoy pipes, kernel module audit, token privilege audit, EDR-killer **name observe**) are registered. Game-path reputation skip refuses user-profile trees. ChainTracer does not treat `Windows\Temp` as OS-critical. Hardened-mode LGPO no longer turns audit and password quality off.

##### v2.1.8 - red team audit hardening + dirty tricks

Security fixes: binary integrity verification before agent launch (Authenticode + SHA-256 baseline); AntiTamperGuard detects binary replacement (not just deletion); Worker nonce consumed after HMAC verification; WebDashboard bearer token auth (**completed in 2.2.0** - 2.1.8 Referer shortcut was not auth); Worker input validation; chain-confirmed detections bypass kill rate limit.

New detection capabilities (code existed in 2.1.8; **wired in 2.2.0**):

| Capability | Role | Bypass requires |
|------------|------|-----------------|
| AmsiIntegrityCheck | Detects AMSI/ETW function prologue patching | Kernel-level memory modification (BYOVD) |
| EdrKillerDetectionMonitor | **Name-only observe fuel** (LogOnly, not President's Law). Catches default tool names. | Rename the binary (always) |
| HoneypotDllMonitor | Decoy DLLs in `{install}\honeypot\` (never next to Gnyida.exe) | Not touching that folder |
| DecoyPipeMonitor | Retired in 3.7.4: creating C2-default pipe names looked like a beacon to AV behavior shields. `NamedPipeMonitor` covers real pipes | n/a |
| KernelModuleAuditMonitor | NtQuerySystemInformation detects stealth BYOVD loads; logs pre-existing RTCore64/WinRing0 | Already having kernel control to hide from NtQSI |
| TokenPrivilegeAuditMonitor | SeDebugPrivilege/SeImpersonate from user-writable paths | Running from a non-user-writable path (Program Files) |

##### Phase A coverage expansion (v2.1.0)

Additional **userland** sensors for campaigns that use local privilege escalation after foothold:

| Capability | Role | Not a substitute for |
|------------|------|----------------------|
| LpeScaffoldMonitor | Potato-class tools, elevated staging PEs | Kernel LPE patches (e.g. afd.sys CVE) |
| InitialAccessMonitor | Browser/Office -> LOLBin, staging LOLBins | Email/web content filtering |
| PersistenceSurfaceMonitor | IFEO, accessibility, Winlogon, COM hijack | Full registry integrity product |
| WU posture | Disabled AU / stale updates / **KEV UBR** (LogOnly + toast) | Installing the cumulative update |

Composites: `LPE Campaign Scaffold`, `Initial Access Execution Chain`, `Persistence + Abuse Channel` (chain-confirmed with corroboration).

##### Audience (v2.0.8+)

- **Gamers / creators:** Always-on hardening; game and anti-cheat paths are not reputation-kill fuel; memory handles skipped on known game trees. Real terminal chains (C2/exfil/token/cred-dump/BYOVD) still authorize response.
- **High-profile targets:** Dual audit trail + sealed incident packs. Userland limits still apply: local admin / novel kernel implants can win. Use supported OS hardening (Secure Boot/HVCI) and operator-controlled independent/offline evidence copies; another antivirus is optional; no endpoint proxy connection remains.
- **Honest battle stance:** Gnyida is meant to fight real operators on real desktops - not to market "unhackable."

---

#### Digital coercion / surveillance toolkit (v1.9.4)

**Mission:** Protect users from **endpoint tools** commonly used to control, watch, or take over a PC in online harassment, sexual coercion, stalkerware, account takeover, and remote blackmail.

**In scope (host behaviour):**

| Toolkit | Examples of signals | Composite / response |
|---------|---------------------|----------------------|
| Covert surveillance | Screen capture, webcam, keystroke-class monitors | + remote/C2 -> `Covert Surveillance + Remote Channel` |
| Remote control | Reverse shell, RDP abuse, AnyDesk/TeamViewer-class from staging | + network -> `Remote Control Abuse Toolkit` |
| Session / account theft | Browser/OS credential stores, token theft, CDP/extension abuse | + network/exfil -> `Session Theft + Abuse Channel` |
| Stalkerware | Surveillance + autorun/persistence | `Stalkerware Persistence Chain` |
| Classic malware | C2, ransomware, BYOVD, injection | Existing composites (unchanged) |

**Out of scope (explicit):**

- Reading Discord / social / email message content  
- Identifying a person as a "rapist" or sexual offender  
- Moderating speech or ban-list scraping  
- Proving offline sexual assault  
- Stopping abuse that never touches the victim's Windows host  

**Platforms:** Platform-agnostic. Messaging, social, email, browsers, games, voice/video, remote-support - anything that leaves process, file, registry, or network traces on Windows.

**Evidence:** Coercion-tagged packs include a technical section stating what Gnyida asserts vs does not assert, plus optional affidavit checkboxes the **victim** completes (remote control, recording, session theft, threats/coercion). Gnyida never auto-files with police.

**Honesty for users:** Settings -> **Safety** page. Product language must not overclaim.

---

#### Windows Event Log + barebone Windows (v1.9.5)

| Capability | Full Windows | Stripped / custom image |
|------------|--------------|-------------------------|
| JSONL `events.jsonl` | Primary trail | Primary trail (required) |
| Windows Event Log Application/Gnyida | Secondary trail (critical IDs) | **Auto-disabled** if create/write fails |
| Unified ETW | ~50 ms sensors | Falls back to WMI/poll |
| User alerts | Local dashboard/tray state; no Win32 toast calls | Local JSONL/dashboard where available |
| Online TI proxy / feeds | Removed in 3.2.3 | Removed; local/cached data only, potentially stale |

Attacker wiping only Event Log does not erase JSONL packs. Attacker wiping JSONL may still leave Event Log IDs 1100/1200 if the service was up. Neither is a substitute for offline backups of packs.

---

#### Trust Boundaries

```

 KERNEL (ring 0)                                         
   - Gnyida has NO kernel component                    
   - Active driver can suppress userland (but Gnyida   
     detects the ENTIRE chain leading to driver load:    
     priv esc -> cert plant -> .sys drop -> service create) 
   - v1.7.0: Planted signing certs are auto-revoked     

                          

 SYSTEM (ring 3, highest userland privilege)              
   - Gnyida service runs here                          
   - ETW providers, full process access                  
   - SecureCacheStore, quarantine, firewall rules        

                          

 ADMINISTRATOR (ring 3, elevated)                        
   - Can stop/delete services via SCM                    
   - Can take ownership of SYSTEM files                  
   - Can load drivers (BYOVD)                            

                          

 STANDARD USER (ring 3)                                  
   - Cannot touch Gnyida service or files              
   - Gnyida agent (watchdog) runs here                 
   - Limited telemetry (WMI fallback, no ThreatIntel)    

```

---

#### Monitor Coverage Summary (v2.2.0)

See design.md (Design section of this file) for the full component inventory (all MonitorGroups + Agent). Key additions since v1.4.5:

- **DriverLoadMonitor** (v1.5.0) - BYOVD detection + cert-tracing (v1.7.0)
- **BrowserC2Guard** (v1.6.8) - Headless Chrome proxy, CDP hijacking, extension integrity
- **NativeMessagingHostGuard + LocalControlChannelMonitor + DangerousBrowserFlagRule** (v2.7.1) - Site-to-local-app hijack/pairing: native-messaging bridge planting, loopback control-channel driving of browser-like apps, dangerous launch flags on any process
- **EtwThreatIntelMonitor expanded** (v1.6.8) - Unbacked RWX region detection
- **EtwThreatIntelMonitor call-stack analysis** (v2.9.0) - ETW-TI STACKWALK capture on the Threat-Intelligence provider; flags return frames in committed, executable, non-image (unbacked) memory at a sensitive syscall (T1055). Catches in-memory / living-off-the-land execution that leaves no file artifact, even when every loaded module is signed. Off-thread classification (no callback-thread cost); emits Tier1/LogOnly evidence into the correlation chain.
- **SyscallStubMonitor expanded** (v1.6.8) - Hell's Gate / indirect syscall detection
- **PrintSpoolerMonitor expanded** (v1.6.8) - PrintNightmare-class exploitation
- **WslMonitor expanded** (v1.6.8) - Container-to-host lateral movement
- **WfpIntegrityMonitor** (v1.6.8) - WFP filter tamper detection
- **WmiProviderIntegrityMonitor** (v1.6.6) - Malicious WMI provider DLLs
- **EtwSessionGuard** (v1.6.1) - Self-healing ETW session
- **EtwProviderTamperMonitor** - EtwEventWrite patch detection
- **ThreatIntelFeedBlocker** (v1.7.4) - Spamhaus/Feodo/ET IP blocklists
- **LnkShortcutMonitor** (v1.7.4) - Real-time malicious shortcut guard
- **AgenticProcessMonitor** (v1.8.2) - AI coding agent / MCP toolchain abuse
- **PackageRuntimeMonitor** (v1.8.2) - Package-manager runtime + AI config poison
- **RemoteSessionGuard** (v1.7.5) - Force-logoff unauthorized RDP/remote sessions
- **HostsFileGuard forum.hr block** (v2.6.9) - forum.hr + subdomains blackholed at hosts-file level plus a wildcard NRPT rule (`.forum.hr` -> 0.0.0.0) covering all subdomains (reinfection vector); `ForumHrWatchMonitor` removed
- **Observe-first posture (v1.8.3)** - Weak path/port/shell heuristics LogOnly; IPSec attack-only by default; `RestrictivePortHardening` for full lockdown
- **MitmDefense suite (v2.0.1)** - Opt-in post-incident: planted root cert remove, FCM Send-Tab-to-Self block, ghost process -> fake Chromecast kill, rogue Cast FW (subject to MITM-specific response authorization)
- **GpuProcessMonitor** (v2.1.5) - GPU sandbox escape + crypto-mining detection
- **WebDashboardService** (v2.1.3) - Local web-based settings UI replacing WinForms
- **ScanEngine** (v2.1.3) - On-demand comprehensive system security scan
- **AmsiIntegrityCheck** (v2.1.8 code / **registered v2.2.0**) - AMSI/ETW function prologue integrity monitoring
- **EdrKillerDetectionMonitor** (v2.2.0) - Known EDR-killer **process-name observe** (LogOnly; rename bypasses)
- **HoneypotDllMonitor** (v2.2.0) - Decoy DLL tripwires in `{install}\honeypot\` (not the exe directory)
- **DecoyPipeMonitor** (v2.2.0, retired 3.7.4) - C2 honeypot named pipes
- **KernelModuleAuditMonitor** (v2.2.0) - NtQuerySystemInformation stealth driver detection; logs pre-existing BYOVD-capable modules
- **TokenPrivilegeAuditMonitor** (v2.2.0) - Dangerous token privilege enumeration
- **WebDashboardService** (v2.2.0, hardened 3.7.1) - Bearer header for `/api/*`; tray `?token=` only for `GET /` and `/ws/events`; Referer is not auth; token never embedded in HTML; `Host`/`Origin` pinned; CSP

##### Group 1: Critical (Self-Protection)
| Monitor | Purpose |
|---------|---------|
| SyscallStubMonitor | Detects ntdll unhooking/tampering |
| IPSecIntegrityGuard | Detects IPSec policy tampering |

##### Group 2: Core Detection
| Monitor | Purpose |
|---------|---------|
| DiskWideDllScanner | Finds DLLs planted outside trusted directories |
| DllEntropyAnalyzer | Detects packed/encrypted DLLs |
| DllLoadFailureMonitor | Watches event log for suspicious load failures |
| ModuleValidationMonitor | Checks loaded DLL integrity via hash |
| RuntimeModuleIntegrityMonitor | Verifies loaded module paths |
| ScriptExecutionMonitor | PowerShell/WMI/AMSI bypass/SAM extraction/script drops |

##### Group 3: Network Integrity
| Monitor | Purpose |
|---------|---------|
| ArpSpoofMonitor | Detects ARP cache poisoning |
| DnsResponseValidationMonitor | Retired in 3.2.3; no active DNS validation |
| PublicIpMonitor | Retired in 3.2.3; no public-IP queries |
| WifiSecurityMonitor | Detects open/WEP networks |
| RemoteAccessMonitor | Detects RAT indicators (RDP, VNC, etc.) |
| PhantomDeviceMonitor | Detects unauthorized network devices |

##### Group 4: System Integrity
| Monitor | Purpose |
|---------|---------|
| FirewallIntegrityMonitor | Detects firewall rule tampering |
| SecureBootIntegrityMonitor | Checks Secure Boot state |
| ScheduledTaskMonitor | Detects new/modified scheduled tasks |
| TlsCertificateMonitor | Detects unauthorized root CA installations |
| RootStoreGuard | Reviews missing markers without removal. Exact machine Disallowed matches permit duplicate Root/CA removal. Explicit distrust separately authorizes blocking and file actions. |
| UacBypassSurfaceMonitor | Detects autoelevate binary abuse |

##### Group 5: Credential Protection
| Monitor | Purpose |
|---------|---------|
| CanaryFileMonitor | Honeypot files in sensitive directories |
| BrowserCredentialGuard | Chrome/Edge/Firefox credential theft detection |
| MicrosoftAccountGuardMonitor | Watches for MS account token access |
| NullSessionGuard | Detects null session enumeration |
| BuiltinAdminGuard | Detects enabled/exploited built-in Administrator |
| RemoteLogonHardeningGuard | Denies network/RDP logon for local admin accounts; clears auto-logon leak (v2.7.6) |

##### Group 6: Peripheral & Environmental
| Monitor | Purpose |
|---------|---------|
| BluetoothMonitor | Detects new unknown Bluetooth devices |
| PhantomDeviceMonitor | Detects unauthorized network peripherals |
| DeviceInstallMonitor | New device driver installations |
| MtpTransferGuard | Blocks non-media writes to portable devices |
| VolumeMountMonitor | RAM disks, SUBST, VHD, VeraCrypt mounts |
| CastDeviceGuard | Blocks unauthorized Cast/screen-share devices |
| WslMonitor | WSL execution evasion detection |
| RawDiskAccessMonitor | Direct disk I/O bypass detection |
| PrintSpoolerMonitor | Print spooler exfiltration detection |
| SandboxEscapeMonitor | Container/sandbox escape detection |
| HardwareSecurityGuard | TPM, Secure Boot, BitLocker, Credential Guard |
| UsbHidWhitelist | BadUSB/Rubber Ducky defense |
| PhysicalAccessMonitor | Post-idle hardware change correlation |

##### Standalone Monitors (not grouped)
| Monitor | Purpose |
|---------|---------|
| FileActivityMonitor | Real-time file system change tracking |
| EtwProcessMonitor | Process creation/termination via ETW |
| EtwThreatIntelMonitor | Kernel-level API observation |
| GhostProcessMonitor | Detects orphan/invisible processes |
| NetworkMonitor | TCP connection tracking and C2 detection |
| RegistryMonitor | Registry change monitoring |
| BeaconingDetector | Statistical C2 beacon detection |
| RansomwareIoMonitor | Rename bursts with a file-damage pattern (funnel into one new extension, or user documents losing their type); bare bursts are Tier2 |
| TokenIntegrityMonitor | Privilege escalation detection |
| MemoryBehaviorAnalyzer | RWX/shellcode pattern detection |
| DataExfiltrationMonitor | Large outbound data transfer detection |
| NetworkInterfaceGuard | Bridge/adapter tampering detection |
| AcousticThreatMonitor | Microphone access monitoring |
| WebcamHijackMonitor | Camera access monitoring |

---

#### Bypass Scenarios (Known)

##### B1: Attacker has local admin

**Attack:** `sc stop "Gnyida"` or `taskkill /f /im GnyidaService.exe`

**Mitigation:**
- Agent watchdog detects stale heartbeat and attempts restart
- Service registry key ACL'd to deny Administrators delete (partial)
- ServiceProtectionMonitor detects SCM tampering

**Durable-evidence-survival additions (v2.5.8):**
- **Stop classification (alert-before-suppression).** `ShutdownContext` records whether the
  process is stopping for a legitimate reason (cooperative SCM stop via `StopAsync`, OS shutdown
  via `IHostApplicationLifetime.ApplicationStopping`, upgrade, uninstall). The `AntiTamperGuard`
  exit hook (`WriteLastGasp`) reads it: an **expected** stop is recorded as a normal lifecycle
  event; an **unexpected** exit (e.g. `taskkill`, or an SCM stop that never routed through the
  cooperative path) is recorded as `SERVICE_STOP_SUSPECTED` in the append-only audit trail plus a
  Tier1 `AntiTamper` **LogOnly** detection when the engine is still reachable. The coverage gap
  becomes evidence instead of silence.
- **Offline evidence only (3.2.3).** Automatic off-host mirroring has been removed. Local evidence packs and the audit chain remain, but no off-host survival is claimed.

**Residual risk:** HIGH. A local administrator can suppress the service and delete local evidence. Firewall self-blocks do not prevent an already-compromised SYSTEM process from changing host policy.

**Honest assessment:** If the attacker has admin and knows Gnyida is running, they can kill it.
The watchdog adds seconds of delay, not a security boundary. Unexpected stops can leave local tamper evidence, but 3.2.3 does not mirror it off-box. An administrator can erase every local copy.

---

##### B2: BYOVD (Bring Your Own Vulnerable Driver)

**Attack:** Load a signed vulnerable driver, use it to kill Gnyida from kernel.

**Mitigation:**
- `DriverLoadMonitor` detects Event 7045 (service install), registry service creation, and .sys drops in user-writable paths every 15s
- Embedded blocklist of 35+ known vulnerable driver hashes (Microsoft WDBL + LOLDrivers)
- Known vulnerable driver filenames flagged even without hash match
- High-confidence matches (hash or name+non-standard-path) -> `KillProcessTree` + service disable/delete via native SCM
- **v1.7.0 cert-tracing:** Extracts Authenticode cert from detected driver -> checks if cert was planted in TrustedPublisher/Root stores -> if NOT a public CA, fires `RemoveCertAndKillAdder` (revokes cert, kills installer chain, scans for other drivers signed by same cert)
- Prerequisite monitoring: privilege escalation, UAC bypass, token manipulation all detected before attacker reaches the point of driver installation
- `SecureBootIntegrityMonitor` detects test signing mode / kernel debug enabled
- `WfpIntegrityMonitor` detects WFP filters blocking Gnyida/EDR processes
- Memory Integrity (HVCI) monitoring - alerts if disabled

**Residual risk:** MEDIUM. Gnyida wins the race in most scenarios because it monitors the prerequisites (priv esc, file drop, service creation, cert planting). If an attacker has admin, bypasses all prerequisite detections silently, uses an unknown driver not on the blocklist signed by a legitimate public CA (not a planted cert), AND loads it faster than the 15s poll - then the driver can suppress Gnyida. Remote alerting fires before suppression in most cases.

**v2.2.0 additions:**
- `KernelModuleAuditMonitor` is **registered** and detects driver loads via `NtQuerySystemInformation` every 30s (LogOnly). Pre-existing RTCore64/WinRing0 at start is logged, not silently trusted.
- `EdrKillerDetectionMonitor` is **registered** as name-only **observe fuel** (LogOnly). A rename still bypasses it; DriverLoadMonitor / kernel audit cover the load.
- `DriverLoadMonitor` scans **interactive user profiles**, not SYSTEM's LocalAppData. Event 7045 PID is used when `> 4`.
- Chain-confirmed detections bypass kill rate limit - budget exhaustion no longer shields the attacker.

---

##### B3: ETW blinding

**Attack:** Patch `ntdll!EtwEventWrite` or `ntdll!NtTraceEvent` in Gnyida's process to suppress telemetry.

**Mitigation:**
- EtwTamperingRule detects known patching patterns
- Self-protection monitors for DLL injection into own process
- CIG (Code Integrity Guard) audit prevents unsigned DLL load
- **v2.1.8:** `AmsiIntegrityCheck` captures EtwEventWrite prologue at startup and compares every 30s - detects memory patching at 0.97 confidence

**Residual risk:** MEDIUM. Direct syscall patching bypasses userland hooks. Gnyida now detects the patch AFTER it happens (prologue comparison), but cannot prevent it if attacker is already in-process with write access to ntdll pages.

---

##### B4: Reputation cache poisoning (FIXED in v1.1.0)

**Attack (pre-1.1.0):** Attacker running as SYSTEM writes a "safe" verdict for their payload into the SecureCacheStore.

**Mitigation (v1.1.0+):**
- HMAC key incorporates installation entropy - requires SYSTEM access to forge
- DPAPI machine-scope encryption - file is unreadable on another machine
- ACL restricts to SYSTEM + Administrators only
- Unknown verdicts are not cached (re-checked next scan cycle)

**Residual risk:** LOW. An attacker with SYSTEM access can do far more damage than forging cache entries.

---

##### B5: Process name/path spoofing

**Attack:** Rename malware to match allowlisted process names.

**Mitigation:**
- Detection rules use behavioral signals, not process names
- Allowlist uses full path verification (binary must reside under legitimate directory)
- Self-exclusion checks normalize paths with `Path.GetFullPath()`
- **v2.8.0:** `FullPathParentChildRule` (SENT-003) - the parent-spoof variant of this attack
  (malware named `winword.exe` spawning a shell) is now verified against the parent's **real
  image path** from the ancestry cache (the path the OS recorded at process creation, not
  attacker-controllable), and **fails closed**: a parent whose real path is not in a legitimate
  install location, or cannot be verified, is reported rather than skipped. Prior to v2.8.0 this
  rule checked the *child command line* for the install-path fragment and failed open, so a
  spoofed parent escaped. Still Tier2/LogOnly - it feeds correlation; auto-kill needs chain confirm.
- **v2.8.1:** two remaining name/path-only allow-lists now require an Authenticode-signature anchor.
  `UnsignedBinaryRule` (Tier2) only clears a "trusted" AppData install dir / Temp installer prefix
  when the binary is signed - an unsigned drop into a folder that merely contains the trusted
  substring stays observe-fuel. `DllSideloadingDetectionRule` (Tier1) no longer lets the developer-
  build path exclusion (`\bin\debug`, `\bin\release`, `.nuget`) blanket-bypass its kill: the skip
  applies only to signed binaries, so an unsigned system-tool-named impostor dropped in a dev path
  is caught.

**Residual risk:** LOW. Path-based verification prevents simple rename attacks; parent-path
verification and the AppData/dev-path allow-lists now combine with a non-attacker-controllable
signature anchor and fail closed.

---

##### B6: Command-line obfuscation

**Attack:** Encode/obfuscate command-line arguments to bypass token matching.

**Mitigation:**
- Encoded PowerShell detection (base64 patterns)
- Multi-signal correlation (cmdline + network + memory = composite)
- ETW ThreatIntel provides kernel-level API observation regardless of cmdline

**Residual risk:** MEDIUM. Sophisticated tooling can avoid command-line exposure entirely. MemoryBehaviorAnalyzer and ETW ThreatIntel cover this gap.

---

##### B7: DLL sideloading into Gnyida process

**Attack:** Place a malicious DLL in Gnyida's search path.

**Mitigation:**
- ProcessHardening.ApplyOrFail() at startup: restricts DLL search to System32 only
- NTFS ACL lockdown on installation directory
- Directory watcher deletes unauthorized files and kills writing processes
- CIG audit mode prevents unsigned DLL loads
- **v2.2.0:** `HoneypotDllMonitor` plants decoy `version.dll`, `winmm.dll`, `dbghelp.dll`, `WINHTTP.dll` in `{install}\honeypot\` only. Planting those names next to `Gnyida.Service.exe` would be a self-sideload / self-DoS. Access or deletion of the decoy folder is LogOnly anti-tamper fuel.

**Residual risk:** LOW if CIG is enforced. MEDIUM if CIG is audit-only. The honeypot folder is an early tripwire for directory scanners; it is not a kill trigger.

---

##### B8: Time-of-check-to-time-of-use (TOCTOU) on file hashes

**Attack:** Swap a file between when Gnyida hashes it and when it executes.

**Mitigation:**
- Hash checks happen at process-start time (ETW event)
- File is already mapped into memory by the time we hash it
- Quarantine reads, encrypts, then deletes atomically

**Residual risk:** LOW. Race window is milliseconds.

---

##### B8b: Installer / shell false kills (FIXED in v1.6.2)

**Attack surface (pre-1.6.2, operator self-DoS):** Legitimate software installs and Windows shell behavior were classified as high-severity threats and chain-quarantined:

1. **PPID spoof on Inno Setup** - Git for Windows / Chrome extractors (`innosetup-*.tmp`) race ETW vs kernel parent PID -> Kill + ChainTracer quarantine of the signed installer.
2. **Raw disk on explorer / taskhostw** - Shell holds `\Device\HarddiskVolume*` / disk handles; catalog-sign verify could fail -> KillProcessTree on system binaries.
3. **ChainTracer empty path** - Critical process names with unresolved image path were treated as non-system -> kill/quarantine.
4. **Signed quarantine** - Any chain path could wipe Authenticode-valid installers (Git, ChromeSetup, even GnyidaSetup).

**Mitigation (v1.6.2+):**
- `InstallerHeuristics` + PPID skip for Inno/NSIS extractors and signed installer parents
- `RawDiskAccessMonitor` never kills critical hosts under `%SystemRoot%`; volume-root LogOnly; PhysicalDrive kill only for unsigned non-Windows paths
- `ChainTracer` preserves critical names when path empty; preserves signed installer ancestors
- `QuarantineManager` refuses signed files unless force (cuckoo/sideload)
- Ephemeral prefetch noise suppressed for GIT/INNOSETUP/DOTNET/setup patterns

**Residual risk:** LOW for official signed installers. Unsigned portable tools in Temp may still draw LogOnly or, if also holding PhysicalDrive, kill. True PPID spoof malware that is unsigned remains kill-authorized.

---

##### B8c: Parallel quarantine path / OS binary wipe (FIXED in v1.6.3)

**Attack surface (pre-1.6.3, operator self-DoS):** ChainTracer skipped System32/SysWOW64 quarantine, but `AdvancedResponseEngine` always called `IncidentResponseService.CollectEvidenceAsync` *before* ChainTracer. That path quarantined `MainModule` with no OS-path gate. Combined with AMSI "no amsi.dll" -> KillProcessTree on stock PowerShell (catalog-signed verify fail-open), production deleted `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`.

**Mitigation (v1.6.3+):**
- `QuarantineManager` hard-refuses OS-critical paths (`IsOsCriticalPath`); force flag cannot override
- Signature-check exceptions fail closed under Windows / Program Files
- `IncidentResponseService` skips OS-critical paths before quarantine
- System PowerShell hosts missing amsi.dll -> LogOnly only (not kill)
- USB failed-enumeration is a Tier1 / LogOnly observation. HID disable remains in `UsbHidWhitelist`, which records audit intent before acting; VID:PID allowlisting is context only.

**Residual risk:** LOW for System32 hosts. Impostor `powershell.exe` outside system paths can still be killed. Catalog verify failures on non-Windows paths may still quarantine unsigned drops (intended).

---

##### B9: Behavioral baseline poisoning (FIXED in v1.5.9)

**Attack:** Malware achieves persistence (e.g., scheduled task) and runs 10+ times over days to earn "established" status in `BehavioralBaselineService`. Once established, all future detections receive a -10 to -20 score reduction, potentially dropping below the kill threshold.

**Mitigation (v1.5.9+):**
- `IsEstablishedProcess()` requires ZERO detection events for the process name within a 7-day window
- `ScoringEngine.Score()` records every detection via `RecordDetectionForProcess()`, permanently revoking established status
- Detection records age out after 7 days with no new detections (allows recovery from one-time false positives)
- Total baseline/trust reduction is capped at -20 regardless (v1.3.0)

**Residual risk:** LOW. A process that has EVER fired a detection cannot earn baseline trust.

---

##### B10: ActiveResponse config tampering (FIXED in v1.5.9 / v1.6.0)

**Attack:** Attacker injects config to set `ActiveResponse=false`, neutering all kill/quarantine/isolate responses while Gnyida continues running (appearing functional but inert).

**Mitigation (v1.5.9+ / v1.6.0):**
- `AntiTamperGuard` monitors `ActiveResponse` flag every ~10s
- Transition from true->false fires Tier1 anti-tamper detection (confidence 0.99)
- **v1.6.0:** Boot-time `ActiveResponse=false` is force-enabled in `StartAsync` and alerted on first integrity tick
- Disk JSON is not a config source (compiled defaults + `config.enc` only)
- **v1.6.0:** `EnforceActiveResponse` (default true) policy; set false only for intentional observation mode
- ActiveResponse is forcibly re-enabled immediately upon detection
- The alert is immune to the ActiveResponse flag (uses LogOnly response type)

**Residual risk:** LOW. Requires `EnforceActiveResponse=false` (operator choice) or kernel/SYSTEM ability to patch the process image.

---

##### B11: Supply-chain C2 via signed binary (FIXED in v1.5.9)

**Attack:** Compromise a legitimate software update (SolarWinds-style). The signed binary is installed in Program Files, passes all trust checks (Authenticode + protected path + baseline + diversity). Its C2 beaconing gets demoted to LogOnly, maintaining an unblocked communication channel.

**Mitigation (v1.5.9+):**
- `BeaconingDetector` never demotes confirmed statistical beaconing below `NetworkIsolate`
- Even maximum trust score (signed + protected path + diversity + baseline) only achieves `NetworkIsolate` - C2 IP is always firewall-blocked
- C2Beaconing added to President's Law - cannot be suppressed by user allowlisting
- DLL sideloading check invalidates Authenticode trust for compromised processes

**Residual risk:** MEDIUM. The C2 channel is blocked, but if the attacker uses a legitimate CDN/cloud endpoint as C2 (domain fronting), the NetworkIsolate may block legitimate traffic to that IP too. The detection still fires and is logged regardless.

---

##### B12: Dynamic rule injection (FIXED in v1.5.9 / v1.6.0)

**Attack:** Attacker deletes the `.install_entropy` file (used for HMAC key derivation), then drops a malicious JSON rule file into the `rules/` directory. Previously, missing entropy caused HMAC verification to be skipped (fail-open), allowing arbitrary unsigned rules to load. Local admins could also read entropy and forge valid HMACs.

**Mitigation (v1.5.9+ / v1.6.0):**
- `DynamicRulesEvaluator` now fails CLOSED - missing HMAC key rejects all rules
- **v1.6.0:** `.install_entropy` ACL is SYSTEM-only (Administrators cannot read signing material)
- **v1.6.0:** Rules directory write is SYSTEM-only; Admins/Users are read-only
- Entropy file deletion itself would require SYSTEM access

**Residual risk:** LOW. Requires SYSTEM (or taking ownership of the entropy file) to forge signed rules.

---

##### B13: Legacy standalone proxy forgery

The historical Worker used shared-secret HMAC, timestamp/nonce checks and rate limiting. Current endpoint transports, client credentials and automatic evidence mirroring were removed in 3.2.3, so the endpoint does not expose this connection.

The retained `worker/` server is deployed independently. Its evidence route stores minimal manifest/checkpoint anchors, not raw incident summaries or host/process details; it returns a storage receipt, not an independently trusted origin signature. Local Worker tests do not establish a live deployment. A separately deployed server and its account administrator remain outside the endpoint's trust boundary. See [Worker documentation](../worker/README.md).

##### B14: Kill-storm / response weaponization (FIXED in v1.6.0)

**Attack:** Induce many false positives to make Gnyida kill large numbers of processes.

**Mitigation (v1.6.0+):**
- `MaxKillsPerMinute` (default 15) rate-limits kill and quarantine-kill actions
- Expanded protected process list (Defender / Sense / smartscreen) with path verification
- Excess kills demoted to LogOnly with a rate-limit response event
- **v2.1.8:** Chain-confirmed multi-signal detections bypass the per-minute rate limit entirely. An attacker who floods false positives to exhaust the budget can no longer prevent Gnyida from killing chain-confirmed threats.

**Residual risk:** LOW. NetworkIsolate has its own separate budget. Chain-confirmed kills are unlimited. Only single-signal kills are rate-limited.

---

##### B15: Evading honeypots and decoy detections (v2.2.0)

**Attack:** Attacker reads the source, identifies decoy pipe names and `{install}\honeypot\` filenames, and avoids them.

**Mitigation:**
- Honeypot DLLs catch untargeted sideload scanners that probe every subdirectory
- (Retired 3.7.4) Decoy pipe names caught default C2 configs
- These are defense-in-depth - NOT the primary detection mechanism

**Residual risk:** LOW for targeted attackers (they'll just avoid). Useful against automated tools.

**Honest assessment:** Honeypots detect lazy attackers. Skilled operators who read the source skip the known pipes and the `honeypot\` folder. EDR-killer **process names** are the same class of control (rename bypasses).

---

#### What Gnyida CANNOT Protect Against

Fundamental limitations, not bugs:

1. **Kernel-level attacks with novel implants** - No visibility below ring 3. Default (v1.8.3) IPSec is **attack-only** (Telnet/rsh/classic RAT ports; Remote Registry/Telnet services off) so users keep SSH/RDP/SMB. Full port/service lockdown is opt-in (`RestrictivePortHardening: true`). DEP/SEHOP/Spectre mitigations and ASR still apply.
2. **Hardware implants** - No firmware/UEFI visibility (but detects Secure Boot disabled)
3. **Pre-boot attacks** - Gnyida starts after Windows boots (detects boot config tampering)
4. **Attacker with physical access + offline disk** - Can boot from USB, modify disk (but detects post-idle hardware changes)
5. **Attacker already running as SYSTEM** - Can kill Gnyida (watchdog adds delay only)
6. **Encrypted C2 over legitimate ports** - Looks like normal HTTPS (but TLS cert monitor detects rogue CA installations; beaconing detector catches statistical patterns)
7. **Direct syscalls from custom code** - Bypasses ntdll hooks (SyscallStubMonitor detects unhooking attempts; v1.6.8 Hell's Gate in-memory pattern detection scans for syscall stubs in non-image regions)
8. **GPU memory-resident malware** - Code in GPU VRAM/compute shaders has no CPU-side memory to scan
9. **Physical-layer Wi-Fi attacks** - Cannot see deauth frames directly (detects rapid disconnects)

---

#### What Gnyida CAN Detect Even Against Skilled Attackers

Hard-to-bypass detections (require kernel access to evade):

1. **Parent PID spoofing** - ETW reports kernel truth; can't be faked from userland
2. **Credential harvesting** - Canary credential is a zero-FP tripwire
3. **Ransomware** - Shadow copy deletion + bulk encryption is behaviorally unavoidable
4. **ntdll unhooking** - Stub integrity check detects the modification itself
5. **Privilege escalation** - Token integrity transitions are observable regardless of method
6. **Process injection (kernel ETW)** - API calls observed at kernel level
7. **Phantom keystrokes (SendInput)** - Blocked globally via WH_KEYBOARD_LL
8. **Credential Guard disablement** - LsaIso.exe absence + registry state change
9. **Hardware security downgrade** - TPM/SecureBoot/BitLocker state monitored every 5 minutes

---

#### Detection Confidence Levels

| Detection | vs Commodity Malware | vs Targeted Attacker |
|-----------|---------------------|---------------------|
| Ransomware (shadow copy + bulk rename) | HIGH | HIGH |
| Credential canary (honeypot) | HIGH | HIGH |
| Parent PID spoofing | HIGH | HIGH |
| Phantom keystrokes (SendInput) | HIGH | HIGH |
| Parent-child anomaly (Office->shell) | HIGH | HIGH |
| SAM hive extraction (reg save) | HIGH | HIGH |
| EDR-killer tool detection (name-based) | HIGH | MEDIUM |
| AMSI bypass (amsi.dll patched) | HIGH | HIGH |
| LSASS dump (dbghelp.dll load) | HIGH | MEDIUM |
| Syscall stub integrity | HIGH | MEDIUM |
| Token integrity escalation | HIGH | MEDIUM |
| Process injection (ETW ThreatIntel) | HIGH | MEDIUM |
| Credential Guard disablement | HIGH | MEDIUM |
| Hardware security downgrade | HIGH | MEDIUM |
| Decoy pipe connection (C2 honeypot, retired 3.7.4) | HIGH | LOW |
| Honeypot DLL access (sideload probe) | HIGH | LOW |
| PowerShell Script Block patterns | HIGH | MEDIUM |
| Kernel module load (NtQSI baseline) | HIGH | MEDIUM |
| Token privilege from user-writable path | HIGH | MEDIUM |
| Memory behavior (RWX/shellcode) | MEDIUM | MEDIUM |
| DNS DGA detection | MEDIUM | MEDIUM |
| BadUSB/unauthorized HID | HIGH | MEDIUM |
| Suspicious script file drops | MEDIUM | LOW |
| C2 beaconing (statistical) | HIGH | MEDIUM |
| DNS tunneling | MEDIUM | LOW |
| File entropy | LOW | LOW |
| Campaign IOCs | MEDIUM | LOW |

---

#### Design Principles

1. **Behavioral over static** - Detect what processes DO, not what they ARE
2. **No security theater** - If it doesn't work against a competent attacker, document limitations
3. **Assume the attacker reads the code** - No security-by-obscurity
4. **Standalone target** - Gnyida must not assume another antivirus is present. Current EPP gaps remain explicit in [the capability matrix](CAPABILITY_MATRIX.md); standalone parity is not yet established
5. **Kill only on corroboration** - Multiple Tier2 signals correlating produce composite kills. Single signals never kill independently (except self-protection)
6. **Honest documentation** - State what works and what doesn't

---

#### Closed Vulnerabilities

See CHANGELOG.md for full history. Key fixes:

- **v2.2.0:** Dashboard bearer is actually required (Referer ignored; token not in GET /; WS authenticated). V217 monitors **registered**. Game-path reputation skip refuses user-profile trees. ChainTracer System32/SysWOW64 only. Watchdog publisher pin + install-path liveness. DriverLoadMonitor user-profile scan. Kiosk LGPO no longer disables audit/passwords/FIPS. Worker RATE_LIMITER after HMAC. Encrypted config HMAC envelope. President's Law no longer includes DnsAnomaly/NetworkAnomaly.
- **v2.1.8:** Binary integrity before agent launch (RT-2026-H1/H3); AntiTamperGuard SHA-256 replacement detection; Worker nonce-after-HMAC (RT-2026-M1); Worker input validation (RT-2026-M4); chain-confirmed budget bypass (RT-2026-M2). Six monitors were **written** here and **wired in 2.2.0**. Dashboard "bearer auth" in 2.1.8 was a Referer shortcut (closed in 2.2.0).
- **v2.6.9:** Restored the forum.hr hosts-file block (reinfection vector); removed the useless `ForumHrWatchMonitor` and its DNS-feed wiring.
- **v1.7.6:** Removed opinionated forum.hr hosts block; added `ForumHrWatchMonitor` for non-browser C2/relay abuse of that site alone. **(reverted in v2.6.9)**
- **v1.7.5:** remote session force-logoff (`RemoteSessionGuard`), install-time credential/browser residual hardening. Documentation inventory parity with runtime registration.
- **v1.7.4:** ThreatIntelFeedBlocker (Spamhaus/Feodo/ET), real-time `LnkShortcutMonitor`, Agent scareware/cursor/cookie ports.
- **v2.7.1:** Site-to-local-app hijack/pairing protection: `NativeMessagingHostGuard` (native-messaging bridge planting), `LocalControlChannelMonitor` (loopback control-channel driving of any browser-like app), `DangerousBrowserFlagRule` (dangerous launch flags on any process). Covers browser-like apps outside the mainstream-browser name set.
- **v1.7.0:** BYOVD cert-tracing: `DriverLoadMonitor` now extracts Authenticode cert from detected drivers, checks TrustedPublisher/Root stores, revokes planted non-public certs via `RemoveCertAndKillAdder`, scans System32\drivers for other drivers signed by same identity. Closes the fake-Chromecast-CA / planted-cert BYOVD attack chain.
- **v1.6.9:** IDE false-positive kill prevention: V8 JIT code matching syscall-stub patterns no longer kills Electron IDEs; ChainTracer preserves IDE host ancestors; AdvancedResponseEngine IDE host protection demotes to LogOnly for non-President's-Law rules.
- **v1.6.8:** BrowserC2Guard (headless Chrome proxy + CDP hijack + extension integrity), EtwThreatIntelMonitor RWX detection, SyscallStubMonitor Hell's Gate patterns, PrintSpoolerMonitor PrintNightmare exploitation, WslMonitor container-to-host lateral movement, Named Pipe + Beaconing and Token + Lateral composite detections.
- **v1.6.3:** OS self-DoS closed: `QuarantineManager` + `IncidentResponseService` hard-refuse OS-critical paths (production FP deleted System32 `powershell.exe` after AMSI false positive). System PowerShell AMSI demotion to LogOnly. Failed USB enumeration Tier1 + auto-disable; `TrustedUsbDevices` allowlist.
- **v1.6.2:** Installer/shell false-positive remediation (ProgramData evidence): PPID spoof no longer kills Inno Setup extractors; Raw Disk Access never kills explorer/taskhostw under Windows; ChainTracer preserves critical hosts with empty path and signed installer ancestors; QuarantineManager refuses Authenticode-signed files by default; EphemeralProcessMonitor ignores installer prefetch noise; shared InstallerHeuristics
- **v1.6.1:** EtwSessionGuard (heal stopped ETW session), NetworkIsolate rate limit + budget Tier1 alerts, ClickFix/FakeCAPTCHA rule expansion, NpmSupplyChainRule
- **v1.6.0:** Audit remediation: threat-proxy server-side HMAC (no client key), ActiveResponse boot-time force, SYSTEM-only entropy, rules dir write SYSTEM-only, kill rate limit, protected AV processes, native SCM driver disable, Cast IP validation, tray LOLBin removal
- **v1.5.9:** 7 false-positive/false-negative fixes: supply-chain beaconing gap (C2 never LogOnly), signed injector quarantine prevention, C2 back in President's Law, ActiveResponse tamper detection, baseline poisoning prevention, dynamic rules fail-closed, svchost correlation bypass
- **v1.4.5:** LSA secret storage for auto-logon, Credential Guard monitoring, ScriptExecutionMonitor (PowerShell/AMSI/SAM/script drops), Tier1+Tier2 correlation fix, Agent code placement cleanup
- **v1.4.4:** 15 red-team findings fixed (command injection, handle leaks, HMAC weakness, socket exhaustion, installer race conditions)
- **v1.1.0:** Cache poisoning, process name spoofing, self-exclusion bypass
- **v1.0.1:** RAM disk staging, WSL evasion, raw disk bypass, print spooler exfil, sandbox escape


#### Reliability and investigation changes (pending release)

Sensor progress is separate from supervisor task liveness. A running task is not proof
that a provider is available or a collection cycle succeeded. Uninstrumented monitors
remain Unknown. Native ETW query results, provider enable status, loss counters, exact
queue evictions, queue age and processing waits are observable. Zero ETW events alone
is not proof of tampering. Missing providers on custom/debloated Windows degrade
coverage; they do not authorize response or certify a clean endpoint.

Read-only root-certificate/network inventories retain the previous snapshot when a
collection fails. Context identifiers group observations; they never authorize trust,
exclusions, automatic baseline acceptance or changed hardening. Root observations record
presence/fingerprint and observation time, not a proven installer or actor. CurrentUser
stores refer to the account running the service, not all interactive users. Hashing
network configuration reduces plaintext exposure but is not a promise of anonymity.

A companion daily audit hash chain can expose changed/reordered records. Trusted
checkpoints retained independently are necessary to expose truncated suffixes or rewritten
history. A machine administrator controlling every copy can still replace evidence.
Incident-summary anchoring is optional and requires configured off-host KV storage;
local tests do not establish remote durability. A shared-key receipt proves neither
incident truth nor integrity against the remote account owner. Audit integrity degrades
explicitly if the chain cannot be written/verified or reaches its daily size cap.

Replay is offline weighted-correlation evaluation. It cannot issue host actions, run
plugins or reproduce telemetry that was never captured. Restores use a write-ahead
journal, non-overwriting staging and read-back verification, and retain the encrypted
vault. Recovery inspection is read-only; it never trusts a journal to authorize replay,
delete evidence or run restored files. Process termination remains irreversible.

Redacted bundles are derived evidence. Their manifest checks content consistency,
not original origin/custody. Timestamps and behavioral categories remain sensitive;
preview exports before sharing them.


#### Limits demonstrated by operational logs

Certificate metadata and absent OS trust markers do not establish hostile installation or authorize removal. A named pipe scanner can itself connect to a honeypot; client/server PID attribution must distinguish that observer effect. Shared-vendor or substring software matches do not establish CVE applicability. Exclusive event writer ownership and separate agent/service chains prevent accidental interleaving, but neither authenticates a user-writable agent log nor proves collection completeness. Unavailable ETW providers and uninstrumented monitor progress remain visibility limits; these corrections do not claim to repair that coverage.

#### DNS coverage limits

In the published 3.2.2 build, the cross-validator probes cloudflare.com against 1.1.1.1 over ordinary UDP and compares IPv4 /16 subnets. This is heuristic evidence, not an authenticated independent view; interception of both paths, same-subnet manipulation, IPv6-only behavior and domains outside the probe can evade it. Critical-domain resolution shifts can also reflect legitimate infrastructure changes.

DNS cross-validation and external DNS-answer validation are retired; their former no-op compatibility types have been removed. In 3.2.4, local IPv4/IPv6/effective resolver monitoring remains passive and startup-baseline restoration is removed. Explicit administrator repair uses fresh fingerprints, protected snapshots, audit acceptance and bounded verification/rollback; see DNS repair ([CHANGELOG.md](CHANGELOG.md), record "DNS_REPAIR" in 3.2.5). A startup observation is not proof that the resolver was trustworthy. Live adapter mutation/reset validation remains separate from read-only CI. Browser DNS policy enforcement does not independently authenticate the OS resolver. Gnyida does not repair router firmware, authenticate DHCP or verify Wi-Fi password strength.

#### Interrupted DNS transaction boundary (3.2.5)

Explicit recovery uses protected write-ahead starting/target states, a fresh current-state fingerprint and an elevated administrator caller. It refuses values outside the saved static family states, changed protocol support, legacy missing plans and newer transactions. This narrows accidental overwrites; it cannot distinguish an administrator who later sets exactly the same addresses, and it does not authenticate DHCP or original resolver trust. A second fingerprint check after durable preparation narrows the approval/I/O race; Windows offers no atomic compare-and-swap across both address families. Recovery never silently runs at startup. See DNS repair ([CHANGELOG.md](CHANGELOG.md), record "DNS_REPAIR" in 3.2.5) for remaining validation scopes.

In 3.2.5, the legacy RegistryMonitor proxy-change path is Tier2 LogOnly and no longer writes/deletes proxy values to restore startup observations. This does not add a manual proxy repair workflow or complete interactive-user/WinHTTP policy coverage.

#### Fake installers and unidentified relays (3.4.0)

Installer/game branding and relay names are attacker-controlled context, not malware identities. A narrowly matched inline Python connected-socket/shell stream pattern can authorize the existing reverse-shell response; ordinary Python networking cannot. Credential-read plus remote-control correlation requires Kernel-File read provenance, fresh evidence and verified current process lifetime. Readiness for secondary/removable volumes means file-analysis coverage, not proof of absence, prevention of first execution, or survival across reinstall. Neither referenced forum incident supplied an executable/hash or named antivirus detection, so sample-specific protection is unverified. See limitations ([CHANGELOG.md](CHANGELOG.md), record "INSTALLER_RELAY_COVERAGE" in 3.4.0).

##### DLL-loader target inspection (3.4.0 follow-up)

An attacker may load a patched adjacent DLL into a legitimate host and place a PE payload into another process's private RX memory. Recent remote-API targets are now eligible for bounded PE inspection even when a browser-labelled caller's API observation is suppressed. Payload inspection remains observational until a lifetime-matched actual credential-store read corroborates it. The response preserves an injected host's backing file, parent and environment while verifying victim-tree termination against the recorded creation time. This does not prove which DLL supplied the payload, cover MEM_IMAGE patching/header erasure, or establish campaign-specific protection. Coverage, native fixtures and limits ([CHANGELOG.md](CHANGELOG.md), record "LOADER_PAYLOAD_COVERAGE" in 3.4.0).


#### Standalone scope and attribution hardening (3.4.0)

Gnyida targets standalone protection within userland; Defender runtime/ASR integration
is optional and cannot be counted as Gnyida-owned detection. Credential Guard chiefly
protects domain secrets, not local/personal sign-in passwords or browser cookies. An
inactive Credential Guard is contextual, not a universal consumer protection failure.
VBS/CG/HVCI runtime states and verified-image LSASS process protection are distinct from
configuration; vulnerable-driver blocklist configuration is not runtime enforcement proof.

TCP follow-up state and DNS-burst counters are bound to PID plus creation time; unknown
identity cannot bridge histories. Poll snapshots still cannot prove socket continuity.
Run-key cleanup requires a direct executable match to a verified quarantined file, exact
value/kind recheck and absence read-back. References in arguments and changed values are
preserved. Registry deletion has a residual cross-process race: Windows exposes no atomic
compare-and-delete here. Cleanup covers the current HKLM Run/RunOnce view, not every
persistence mechanism. Injected-victim composites request process containment only, so
verified exits do not require or imply quarantine of the legitimate host file.


##### Runtime-log remediation (3.4.1)

Filename/command-based kernel-loader indicators and classic port observations are
context-only at emission, classification, correlation and dispatch, including legacy
family/chain fields. TCP snapshots cannot identify initiation direction. Port hardening
uses owned modern Windows Firewall filters and explicit configuration read-back, replacing
legacy English IPSec output parsing; domain policy and packet enforcement remain distinct.
ETW subscriptions filter consumed IDs without dropping credential name/read events;
protected-provider denial and new event loss are reported independently. Watcher overflow
recovery requires a fresh content walk, with inaccessible enumeration kept degraded.
Process-only chain responses do not request quarantine. See validation details ([CHANGELOG.md](CHANGELOG.md), record "LOG_REMEDIATION_3.4.1" in 3.4.1).


##### Report-based coverage and collection safety (3.4.2)

Reported RAT marker pairs, Vault reads and loaded-user persistence observations do not
independently authorize destructive response. Process-tree termination refuses critical
or unqueryable targets using pinned-handle queries; no critical flag is cleared. ETW
payload pointers are copied into bounded owned storage before callback return, with
queue loss/busy handlers disclosed. File walks avoid unconditional settling delays for
stable files, skip reparse directories and retain incomplete-coverage evidence. The
summary-first dashboard keeps full sensor details searchable behind explicit controls
supported by the legacy browser. See scope and tests ([CHANGELOG.md](CHANGELOG.md), record "RELEASE_3.4.2" in 3.4.2).


#### Telemetry overload and malformed context (3.4.3)

Attacker-controlled evidence and path metadata must not crash installer classification
or grant an installer exemption through prose. Reject malformed path hints rather than
stripping characters into an apparently benign filename. Privilege possession does not
prove use and cannot authorize credential-dump response.

ETW flooding can still exhaust a bounded worker lane. Separate file, registry and network capacity
protects process/image and DNS/PowerShell/WMI dispatch from those queues, and repeat UDP datagrams
to one endpoint are sampled once per second (a new endpoint, port or direction is never skipped), but shared OS/CPU/identity resources
and a slow image handler can still lose events. Cross-provider ordering is approximate.
The protected Threat-Intelligence provider remains unavailable without Windows-granted
access. Historical drops cannot be recovered by a later snapshot. Coalesced path-less
WMI hints are descriptive observations, not exact registry write attribution.

Duplicate cleanup owns only the six exact offline firewall names with Gnyida's
grouping and refuses foreign collisions. Administrative concurrent policy changes can
race read-back; rule configuration is not packet-level enforcement proof. File-scan
retries do not bypass ACLs, unlock files or certify inaccessible content. Browser
scrolling and an empty quarantine are not proof of compromise or of a clean system.


#### Availability evidence and benign hidden commands (3.4.4)

Process presence, SCM Running, IPC response and healthy collection are distinct
facts. Missing IPC evidence cannot claim stopped or protected. Slow native policy
work must not block host startup, and a connected but silent service must not hold
a dashboard request indefinitely. Client deadlines do not revoke a server operation
which has already passed authorization.

Hidden-window flags are routine automation context, not proof of ClickFix or remote
control. The recorded tray registry command must not trigger kill or seed a false
reverse-shell composite. Do not replace this correction with a name/path allowlist.
Absent root-program markers and certificate branding/age do not prove trust or
maliciousness; retain review-only reporting and explicit distrust-policy boundaries.


#### Network policy authority (3.4.5)

Local firewall and local computer GPO are writable policy scopes; domain-managed effective exceptions are reported, never overwritten. Rule-name uniqueness is not approval. Approved rule identity includes the full filter definition; cloning or changing it does not inherit approval. Reconciliation is periodic/event-driven, not an atomic prevention guarantee. Windows Firewall filters TCP, UDP and ICMP packets; IPsec on modern Windows is not independent of BFE/Windows filtering services.

IPsec/connection-security, DNS/NRPT and persistent routes are separately inventoried with bounded metadata hashing. First observation is not an authorized repair baseline or proof of active IPsec negotiation. Gnyida does not import the owner's supplied registry/script exports into a universal product policy. Their legacy port blocks can break legitimate traffic, do not identify C2 by port, and are not an alternative to behavioral detection. Registry exports with repeated keys/assignment values are snapshots, not proof of a simultaneously effective policy.

Automatic DNS repair is restricted to a protected previously verified selected profile, revalidated under the repair gate. It retains the original rollback state; restoration or an unresolved later transaction revokes/blocks reassertion. Unknown DNS/hosts/routes do not supply malicious process identity or a trustworthy replacement. Existing compiled hosts/NRPT/browser policy is maintained; arbitrary /32 routes are no longer deleted by shape/count. General autonomous route/IPsec rewriting remains outside the implemented policy scope.


##### 3.4.6 maintenance boundary

Unverified foreign-path DLL identity alone now produces a Tier2 review event, not process containment or a runtime trust grant. Explicit writable-drop and sideload-plant checks remain separate. MalwareBazaar and ThreatFox integrations are removed because their current feeds require Auth-Keys; CIRCL supplies known-file context only. Duplicate per-PID registry hints coalesce before queue admission; all other event and loss semantics remain unchanged. Owner-created GSecurity IPsec policy is preserved during uninstall. See 3.4.6 release scope and limits ([CHANGELOG.md](CHANGELOG.md), record "RELEASE_3.4.6" in 3.4.6).


##### 3.5.1 policy and compatibility boundary

Gnyida does not ship global Windows user-right/logon-right replacements. Shared service impersonation/token rights must not be stripped as a blanket Potato mitigation, and powerful rights must not be granted to all console logons. Preserve administrator/OS assignments; already-applied changes need separate, machine-specific recovery. Actual Microsoft Defender acceptance of exact build bytes is a required release gate, with unavailable scanning remaining unverified/blocked. Antivirus false-positive review and genuine signing do not justify bypassing Defender or granting runtime trust. See 3.5.1 limits ([CHANGELOG.md](CHANGELOG.md), record "RELEASE_3.5.1" in 3.5.1).

#### GnyidaAutoRotate residual risks (3.5.4, opt-in)

Enabling `GnyidaAutoRotate` lowers the local authentication boundary on purpose. The owner approved this for the opt-in task only; see `constraints.md`.

- **Empty-password console sign-in.** From boot until the account's first sign-in, the account password is blank. Windows default policy permits blank-password logon at the console, so anyone at the keyboard before the owner signs in can sign in without a credential. The SYSTEM boot task rotates the password the moment that sign-in happens (it polls the Windows sessions every 200 ms), and the session task does the same when it starts, so the blank password works for one sign-in per boot. Before this change the first rotation came about ten minutes after logon.
- **Locked sessions.** After a rotation, sign-in requires the random password, which nobody knows. A locked session can only be unlocked after the next boot resets the password to blank.
- **DPAPI and EFS data.** Each change is an administrative set, not a change with the old password. DPAPI-protected data (saved browser logins, Credential Manager, EFS files, certificate private keys) encrypted under the previous password may become unreadable.
- **Dependent services and tasks.** Services, scheduled tasks and network shares that store this account's password stop working at the next rotation.
- **Privileged attackers.** Any process running as SYSTEM or as an administrator can set this password. The tool does not defend against them.
- **Failed uninstall.** If the blank password cannot be restored, the uninstaller stops and the tasks are kept for recovery. If the tool's program file is missing while its tasks remain, uninstall is cancelled and the user is told to reinstall or remove the tasks by hand.

## Reference notes

<!-- formerly docs/CERTIFICATES.md, restored from git a667edb~1 -->
### Certificate trust and removal (4.1.5)

#### Automatic removal

RootStoreGuard checks Root and CA stores at startup and every 90 seconds in the SYSTEM service. Newly observed certificates are recorded without attributing installation to a particular actor.

Missing AuthRoot or Microsoft root-program properties are review evidence only. They cannot establish that a certificate is outside the Windows inbox or that it was used for interception. The guard does not remove a root on this basis.

The guard can remove a duplicate Root or CA entry when the exact encoded certificate is already in the machine Disallowed store. It rechecks the live store before removal. This path does not change Disallowed or quarantine files. Explicit thumbprint distrust retains its separate blocking and file-action policy.

#### Interpretation

CurrentUser in the SYSTEM service refers to the service account. It does not cover every interactive user's store. A Windows trust marker does not establish that a certificate cannot be abused. A missing marker does not establish possession of a private key or malicious use. Certificate purpose, key access and installer identity require separate investigation.

See requirements (Requirements section of this file), threat model (Threat model section of this file) and Windows validation ([CHANGELOG.md](CHANGELOG.md), record "OFFLINE_VALIDATION" in 3.2.5).

<!-- formerly docs/HASH_REPUTATION.md, restored from git a667edb~1 -->
### Hash context

Gnyida's only online hash service is [CIRCL hashlookup](https://www.circl.lu/services/hashlookup/), a public known-file database that does not require an API key. It is not a malware detection feed. An exact match supplies known-file context; it does not prove a file is safe, and a miss does not prove a file is malicious.

Gnyida no longer queries MalwareBazaar, ThreatFox, or URLhaus. Their current APIs or bulk exports require an Auth-Key, and Gnyida must not depend on a user-supplied key for core protection. MalwareBazaar credentials and setup helpers are not part of the service runtime. The keyless Feodo Tracker IP list is used separately for Tier2 network C2 context, not file verdicts.

Hashlookup is called only from process-start reputation or an explicit user-started analysis path. File creation/download events remain metadata-only; Gnyida does not read or hash files as they arrive. Automatic file-arrival scanning and unattended volume scanning are disabled, including when an older configuration enables `EnableProactiveFileInspection`, because a background reader can race an installer and cause Windows sharing error 32. The request sends only SHA-256, never file contents, local path, or filename. File handles used for explicit analysis allow read/write/delete sharing.

The service uses a fixed HTTPS endpoint with redirects disabled, certificate revocation checks, bounded response size and timeout, two concurrent requests, and a 60-request/minute budget. It validates that the returned SHA-256 exactly matches the request. Missing, malformed, rate-limited, or unavailable responses remain Unknown. An exact match is neutral known-file context: it does not lower the risk score, authorize process termination, or exempt a running process from behavior rules.

The local static/ML analysis and behavioral pipeline continue when hashlookup is unavailable. This is not a comprehensive malware corpus, a pre-execution block, or a substitute for the independent Gnyida behavior protections. See NanoAV integration ([CHANGELOG.md](CHANGELOG.md), record "NANOAV" in 3.3.8) and [standalone capability boundaries](CAPABILITY_MATRIX.md).

<!-- formerly docs/GFocus.md, restored from git cd49886~1 -->
### GFocus

GFocus is Gnyida's firewall. It is always on and has no tray item or opt-in. Everything is blocked, inbound and outbound, for every session and every account including Windows services, except:

- loopback traffic that never leaves the PC (the dashboard runs on localhost);
- the allowlist;
- what a program learns while you keep it visible (see below).

#### Allowlist

The allowlist is `%ProgramData%\Gnyida\gfocus-allow.txt`. Edit it on the dashboard **Firewall** page. Saving asks for Windows administrator approval; the service then writes the file. Only SYSTEM can write it, Administrators and interactive users can read it. A file with an untrusted owner or ACL is ignored, which allows nothing. One entry per line, `#` starts a comment:

| Entry | Allows |
|---|---|
| `gnyida` | `Gnyida.Service.exe` and `Gnyida.Agent.exe` in the install folder, inbound and outbound |
| `dhcp` | DHCP client UDP 68Γåö67 and 546Γåö547 |
| `dns` | outbound TCP and UDP port 53 to the DNS servers of active adapters (up to 16) |
| `store` | Outbound TCP 443 for Microsoft.WindowsStore and Microsoft.StorePurchaseApp package SIDs, plus system svchost.exe tokens containing InstallService, ClipSVC or LicenseManager service SIDs. This allows any destination on that port for matching identities, including shared service hosts. |
| `ncsi` | outbound TCP port 80 for the system svchost.exe with the NlaSvc or netprofm service SID, so Windows can check internet connectivity. This covers any HTTP destination for matching tokens, including shared service hosts |
| `ipv6` | ICMPv6 router and neighbor discovery and redirect (types 133-137). IPv6 does not work without it |
| `C:\full\path\app.exe` | that program, inbound and outbound, for every user |

New files include `gnyida`, `dhcp`, `dns`, `ncsi` and `store`. Existing files keep their settings. After upgrading, add `store` on its own line on the Firewall page and save with administrator approval. Reopen Microsoft Store. This covers catalog and licensing connections. While a verified Store window is in its 30-second learning window, GFocus also allows system svchost.exe under that logon to connect to the resolved IPs of displaycatalog.mp.microsoft.com on TCP 443. A fresh Store install (`wsreset -i`) has no Store window, so a running System32 `wsreset.exe` also activates these temporary permits under its own interactive logon; a same-named binary anywhere else never qualifies. IPs may be shared across sites. DNS answers expire after 60 seconds. Only the system service host with the Delivery Optimization service SID gets temporary TCP 80/443 for CDN downloads. Other jobs using that service may also transfer during this window. Close the Store or remove `store` to revoke these temporary permits. No inbound, peer-sharing or Windows Update exception is added. If apps report that Windows is offline, add `ncsi` on its own line and keep `dns` enabled. Removing `gnyida` blocks Gnyida itself. A program path is matched by full path, so a same-named copy elsewhere is not allowed. Only list programs in folders standard users cannot write to. A program in a user-writable folder can be replaced. Up to 256 programs. Changes apply within a few seconds. Programs that do not exist yet are skipped until they do.

The service writes the allowlist as persistent Windows Filtering Platform (WFP) filters in a private sublayer with the highest weight. They stay in force at boot, while the service is stopped and after a crash. The block filters clear the action right, so no lower sublayer can override them, including Windows Firewall IPsec "override block rules" and hard permits from other products. A product that installs its own sublayer at the same highest weight is not prevented. If the filters or the sublayer are deleted, the service reinstalls them within about 2 seconds.

#### Visible window learning

The Agent in each desktop session reports, without a window or tray item:

- an exposed foreground window immediately, or another window that stays exposed on any monitor for three seconds (49 sample points, no screenshots, no titles). For windows hosted by the system ApplicationFrameHost.exe, a sample must hit the app's own content. Each window has its own timer. A hidden, covered or minimized window, a process identity change or a sampling gap over two seconds resets the wait.
- a primary mouse press followed within two seconds by a changed HTTP(S) address in the same foreground browser window. Only recognized toolbar address bars count; URLs are hashed and never saved;
- a click on a large image or a recognized playback button (Windows UI Automation).

Reports go over the signed service pipe. The service accepts them only from the installed `Gnyida.Agent.exe` and only about processes in that Agent's session. It re-reads each process (PID, creation time, image path) before acting. Session 0 processes are never admitted.

An admitted program may connect anywhere for 30 seconds after each report. The Agent renews admission about every ten seconds while the window stays exposed, even without keyboard focus. Endpoints it reaches (IP, port, protocol, seen by a kernel network ETW session) stay allowed for that image and logon until the process exits. A browser navigation click reopens the 30 seconds; a media click opens 30 seconds on port 443 only. Every live descendant inherits access through a chain of strictly older parents in the same session and logon, regardless of folder, executable or publisher. Windows filters match executable path and logon, so other instances of a permitted image in that logon share access. At most 2,048 learned endpoints are kept, all in memory, dropped when the process exits. These permits are dynamic: they vanish when the service stops, which leaves the allowlist in force.

Limits: a launcher or shell can grant network access to a broad process tree, including unsigned helpers. Parent relationships alone do not authenticate the launcher. Any program that exposes a sampled point for three seconds qualifies even if you did not mean to allow it. Keyboard navigation, unsupported browsers and custom players may be missed. A tab switch or scripted address change can look like navigation. New CDN addresses after the window closes are blocked. Other instances of the same image in the same logon share learned endpoints. Injected code, an administrator or traffic over allowed DNS can defeat the isolation.

#### Windows Firewall and other sources

GFocus is the only source of exceptions. About every 15 seconds, and when firewall policy changes:

- every Windows Firewall rule in the local store is deleted, inbound and outbound, except Gnyida's own block rules and the inbound rules the allowlist needs (Windows Firewall still blocks inbound by default, so DHCP, ICMPv6 and allowlisted programs get matching `Gnyida-GFocus-*` allow rules);
- every rule in the local Group Policy store is deleted except Gnyida's own blocks;
- every IPsec connection security and main mode rule in both local stores is deleted;
- Windows Firewall profiles are kept on with inbound Block. Outbound stays Allow in Windows Firewall because a Windows Firewall block would override the allowlist; the outbound block is GFocus.

Domain Group Policy and MDM rules cannot be removed from the PC; the GFocus block overrides them and remaining inbound exceptions are reported. Legacy `netsh ipsec static` policies are not removed; the GFocus block overrides them.

Every 5 seconds Gnyida restores the Windows default start type of BFE, Windows Defender Firewall (MpsSvc), its driver (mpsdrv), RpcSs, RpcEptMapper, DcomLaunch, NlaSvc, Dhcp, Dnscache and Winmgmt, and starts any that are stopped. Every repair is logged.

#### Uninstall

Uninstall removes the GFocus filters and sublayer and resets Windows Firewall to the Windows default policy and rules. If managed cleanup fails, the fallback also runs a hash-checked copy of installer/Recover-GFocus.ps1. After an older uninstall, run that script from a trusted source tree in elevated Windows PowerShell. It removes only the reserved GFocus filter keys and sublayer. It does not reset unrelated firewall rules or change DNS.

#### What breaks unless allowed

Windows Update, Defender signature updates, time sync, Microsoft Store without `store`, OneDrive and every other background service; remote desktop and remote administration; VPN clients; IPv6 without `ipv6`; local network discovery and file sharing.

#### Verification in a disposable Windows VM

1. Use a snapshot and a local console. Install. Check that only DHCP, DNS, loopback and Gnyida reach the network, that an inbound test listener is unreachable, and that `wf.msc` shows only `Gnyida*` rules.
2. Expose a background test client for one second without focus and confirm it stays blocked. Bring it to the foreground and check that it and its child and grandchild connect on the next sample. Hide it. Compare fresh connections to learned and new addresses 25 and 35 seconds later. Repeat with a browser link, a background tab, a media embed and a UDP game.
3. Add a program on the Firewall page; it connects without focus. Remove `dhcp`, renew the lease; it must fail. Add a Windows Firewall allow rule and an IPsec rule; both disappear within about 15 seconds.
4. Stop and disable MpsSvc, BFE and Winmgmt as administrator; each is restored within 5 seconds. Delete the GFocus sublayer filters with a WFP tool; they return.
5. Stop the Gnyida service and reboot; the allowlist still applies and nothing else connects. Uninstall; Windows Firewall is back to defaults and the network is open.

<!-- formerly docs/WINDOWS_BREACH_BASELINE.md, restored from git a667edb~1 -->
### Windows breach-derived protection baseline

**Research date:** 2026-12-12

#### What public breach data says

The December 17, 2026 Push Security Public Breach Census webinar has not happened yet, so its promised census and report are not available. The analysis below uses public 2026 reports with different, non-comparable data sets; their percentages must not be added together or treated as a universal Windows infection rate.

| Source and scope | Relevant finding |
|---|---|
| [Microsoft Digital Defense Report 2026](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/msc/documents/presentations/CSR/2026-Microsoft-Digital-Defense-Report.pdf), Defender Experts notifications | Initial access was led by user execution (30%) and valid accounts (20%), followed by malicious copy-and-paste (13%) and phishing (11%). PowerShell and `cmd.exe` were common execution tools. The report says 52.2% of valid-account intrusions had follow-on credential theft. These are Defender Experts customer notifications, not a census of all Windows compromises. |
| [Verizon 2026 DBIR summary](https://www.verizon.com/about/news/breach-industry-wide-dbir-finds), 2025 breach data | Vulnerability exploitation was the initial entry point in 31% of breaches in its data set, surpassing stolen credentials for the first time in the report's 19-year history. |
| [Mandiant M-Trends 2026](https://cloud.google.com/security/resources/m-trends-executive-edition), incident-response investigations | Exploits were the most frequently identified initial infection vector for the sixth consecutive year (32%); voice phishing reached 11%. These are Mandiant-investigated incidents, not all Windows incidents. |

Microsoft also reports that FileFix-style lures moved paste-and-run instructions into File Explorer's address bar. In its telemetry, ClickFix activity rose sharply in early 2026 and commonly led to malware. This argues for process and behavior coverage beyond a downloaded-file scan.

#### Cross-edition operating model

Gnyida should have one Gnyida-owned baseline and capability-gated Windows integrations. The baseline must provide value on official Windows 10/11 and custom images that retain the required Windows userland primitives. The agent must not infer that a protection is active merely because a registry value was written or a service was configured.

| Capability state | Required behavior |
|---|---|
| Present and verified active | Use it and report the evidence and scope. |
| Present but not verified active | Report configured/unknown; do not credit it as protection. |
| Missing, stripped, or unsupported | Keep unrelated Gnyida monitors and hardening running; report the specific lost signal or action as unavailable. |
| Access denied or provider failure | Recover where appropriate, mark the sensor degraded, and use only a documented fallback. Never convert missing telemetry into a clean bill of health. |

On official Windows, Defender, ETW, VBS and other native security features can add coverage when their runtime state is verified. On barebone Windows, Gnyida-owned policy and userland monitors remain the baseline. Missing Defender/ETW reduces particular protections or visibility; it must not prevent service startup or silently disable unrelated controls. Neither profile guarantees protection against every breach path.

#### Pre-applied protection stack

Gnyida already installs several of its own protections. These must remain the foundation on both Windows profiles; optional Windows integrations add coverage only when their enforcement is verified. The listed controls do not need a third-party reputation-service API key.

| Breach path | Gnyida-owned or integrated baseline | What remains limited |
|---|---|---|
| Script, macro, and user-executed payloads | Setup applies `installer/assets/Restrictions.reg`: Software Restriction Policy rules, Windows Script Host restrictions, PowerShell policy and Office macro restrictions. Runtime parent/command behavior is also checked by `ClickFixDetectionRule`, `CveClassCoverageMonitor`, and `ScriptExecutionMonitor`. These are independent of Defender ASR. | Elevation is an intentional exception for installer compatibility; an administrator can change the policies. On a stripped image, Windows must still retain its SRP/registry policy engine. If ETW is absent, WMI/process-snapshot fallback has lower visibility and can miss short-lived processes. |
| Exploited Windows vulnerabilities | Installer registers the visible `GnyidaExploitShield` task. It validates fixed CVE metadata, asks Windows Update/WSUS for applicability, and installs only matching vendor security updates that pass its checks. It does not execute feed payloads, change update sources, install drivers, or request a reboot. | It does not patch third-party applications or every public-facing service. It cannot provide a fix for a zero-day or a package that Windows Update/WSUS does not offer. See [ExploitShield documentation](../tools/Gnyida.ExploitShield/README.md). |
| Credential dumping and local secret theft | Service startup sets LSASS Protected Process Light, turns off WDigest cleartext caching, disables domain-credential caching where supported, and limits cached domain logons. Gnyida also monitors LSASS and browser credential-store access and correlates it with independently observed malicious behavior. | PPL requires Windows support and may need a reboot. Credential-store read attribution from Kernel-File ETW is unavailable when that provider is absent; remaining process/browser sensors offer partial visibility, not an equivalent replacement. |
| Network entry and lateral movement | Gnyida applies its inbound firewall baseline, requires SMB signing when the client/server service is installed, disables LLMNR when DNS Client is present, disables selected attack-only services, and monitors firewall drift, WMI persistence, remote access, SMB/WMI/RDP process behavior, and network chains. These controls are independent of Defender and ETW. | SMB signing can affect older NAS/SMB peers; LLMNR-dependent legacy discovery may stop working. An administrator or domain policy can override local policy. Network observations are not a packet-inspection barrier. |
| Persistence, evasion, ransomware and exfiltration | Gnyida's own registry/task/WMI/service/boot/process sensors, file-event metadata, process behavior rules and Tier1 response pipeline cover specific persistence and destructive behavior. ETW is used when available; process, registry and other fallback sources continue where supported. | There is no universal prevention of every ransomware write, no guaranteed response before data theft, and no backup or recovery substitute. Missing providers remain explicit degraded coverage. |
| Third-party and supply-chain compromise | Process ancestry and package-manager/editor behavior provide runtime detection context; Windows Update fixes are applied by ExploitShield where applicable. | Gnyida does not automatically patch every third-party application or establish that a signed vendor update is uncompromised. Keep browsers, Office, VPN clients and exposed server software updated through their supported channels. |

#### Native Windows integrations and actual runtime state

- **Defender ASR:** Gnyida does not write, repair, remove, or rely on ASR settings. Administrators may manage ASR independently. Registry configuration does not prove that Microsoft Defender Antivirus is installed, enabled, healthy, or enforcing a rule. Gnyida's protection and coverage claims remain independent of it.
- **Credential Guard:** treat as an optional VBS feature whose runtime state is audited, never as the local-account protection layer. Microsoft documents that it protects selected NTLM/Kerberos/domain application credentials but does not protect local or Microsoft account secrets, the SAM database, browser cookies, or session tokens. Gnyida's own LSASS PPL and credential-store protections remain separate. [Microsoft Credential Guard scope and limits](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-how-it-works).
- **ETW:** use available providers for richer process, file, registry, DNS, PowerShell and network attribution. If ETW startup/provider access fails, Gnyida continues with available WMI and snapshot/polling fallbacks, marks degraded sensors and lowers coverage claims. Kernel-File reads and PowerShell Script Block events do not have a fully equivalent fallback, so those signals are unavailable when their sources are missing.
- **Other Windows security controls:** inspect runtime state for VBS, Memory Integrity, Secure Boot, LSASS protection and vulnerable-driver blocklist where the image exposes those APIs. Configuration alone is not enforcement; unsupported/stripped components must show as unavailable, not protected.

#### External intelligence without API keys

| Source | Gnyida use | Limits |
|---|---|---|
| [CIRCL hashlookup](https://www.circl.lu/services/hashlookup/) | Exact SHA-256 known-file context on execution-time or explicit on-demand analysis; no key | Known-file database, not malware verdict service. File arrival stays metadata-only. |
| [Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) | Fixed public C2 IP list; connection matches are Tier2/LogOnly context | Limited to listed botnet C2 IPs; not a general blocklist or malware signature engine. |
| [MalwareBazaar](https://bazaar.abuse.ch/api/), [ThreatFox](https://threatfox.abuse.ch/api/), [URLhaus](https://urlhaus.abuse.ch/api/) | Not queried or required by Gnyida | Their current API/export documentation requires an Auth-Key; no endpoint protection claim depends on them. |

#### What ΓÇ£all breach pathsΓÇ¥ can mean

No local userland agent can prevent every compromise vector. The practical target is independent controls across the common chain: vulnerability entry, user execution, credential theft, persistence, lateral movement, and impact, with extra telemetry when Windows provides it. Gnyida cannot stop voice phishing or cloud-session replay at the service provider; those need phishing-resistant sign-in, session revocation and account controls outside the endpoint.

#### Important limits and safety boundary

- Endpoint software cannot prevent a cloud account or stolen browser session from being used at an identity provider. Use phishing-resistant MFA/passkeys, least privilege and session revocation at the account/provider level.
- ExploitShield covers applicable Windows Update/WSUS security packages; it does not automatically patch third-party applications or every internet-facing service. Keep browsers, Office, VPN clients and exposed server software updated through their own supported channels.
- These controls do not establish that optional Defender ASR, VBS or another Windows feature is enforcing policy, that an update source offers a fix, or that a host is free of compromise. Gnyida must report unavailable or degraded posture rather than claim safety.
- File creation and download events remain metadata-only. Automatic arrival scans and unattended volume scans are disabled even when an older `EnableProactiveFileInspection` setting is present, because an asynchronous content reader can race an installer and produce Windows sharing error 32. Content inspection is reserved for process start and explicit user-started scans; it does not block execution or grant a response by itself.
- No new system-wide block rules are recommended from these reports alone. Preserve the existing Tier1/Tier2 boundary, and avoid treating a filename, download location or single weak indicator as proof of compromise.

#### Sources

- [Microsoft Digital Defense Report 2026, How modern intrusions begin](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/msc/documents/presentations/CSR/2026-Microsoft-Digital-Defense-Report.pdf)
- [Verizon 2026 DBIR summary](https://www.verizon.com/about/news/breach-industry-wide-dbir-finds)
- [Mandiant M-Trends 2026 executive edition](https://cloud.google.com/security/resources/m-trends-executive-edition)
- [Push Security webinar: Public Breach Census](https://pushsecurity.com/webinar/2026-breach-census)
- [Microsoft SMB signing overview and policy values](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing-overview)
- [Microsoft DNS Client policy: Turn off multicast name resolution](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-dnsclient)
- [URLhaus Community API authentication](https://urlhaus.abuse.ch/api/)
- [ThreatFox Community API authentication](https://threatfox.abuse.ch/api/)
- [MalwareBazaar API](https://bazaar.abuse.ch/api/)
- [Feodo Tracker public blocklist](https://feodotracker.abuse.ch/blocklist/)

<!-- formerly docs/VIRUSTOTAL.md, restored from git a667edb~1 -->
### VirusTotal / AV false-positive notes

These are dated historical investigation/build notes. They do not establish current AV detection counts or override current response/import policy. Gnyida 3.2.3 makes no VirusTotal requests or automatic sample uploads; any external submission is a separate, explicit operator action. Current runtime behavior is documented in design (Design section of this file), [constraints](constraints.md) and offline reputation (Reference notes: hash context section of this file).

#### Goal

Installer uploads should ideally show **zero detections**. Reality for a full
userland EDR is harsher: many engines score *behavior capability* (process
inspection, service install, quarantine, hooks), not just malware signatures.

#### v2.4.0: offensive string table elimination (Kaspersky build-time quarantine)

Kaspersky 21.26 was quarantining `Gnyida.Core.dll` immediately on build -
blocking the installer entirely. The trigger was **contiguous offensive tool
name strings** in the PE string table, specifically:

- `mimikatz`, `sekurlsa`, `meterpreter` and variants appearing verbatim in
  detection-pattern arrays (`Rules`, `ResponsePolicy`, `ScriptExecutionMonitor`,
  `WslMonitor`, `AgenticProcessMonitor`, `WeightedCorrelationEngine`, etc.)
- `AmsiScanBuffer`, `AmsiOpenSession`, `amsi.dll` in `AmsiIntegrityCheck`
  (which also used `GetModuleHandle + GetProcAddress` for prologue reading)
- C2 pipe names (`msagent_01`, `MSSE-1234-server`, `ntsvcs_00`) in
  `DecoyPipeMonitor`

**Fix:** all offensive literals are now assembled at runtime via `+`
concatenation so they never appear contiguous in the binary. `AmsiIntegrityCheck`
was removed entirely (AMSI bypass coverage remains via `ScriptExecutionMonitor`
Event 4104 patterns and `SyscallStubMonitor` ntdll baseline).

**Remaining `GetProcAddress` usage** (three files outside the 2.3.8 policy) was
also eliminated - replaced with `PeExportResolver`, a pure C# PE export table
walker using `Marshal.Read*` with no `GetProcAddress` P/Invoke declaration.

##### ASR / "ransomware" blocks are not the same as VT

Microsoft Defender **Attack Surface Reduction** rule
`c1db55ab-...` is named *"Use advanced protection against ransomware"*. When it
fires (Event 1121), it is **blocking untrusted/low-prevalence EXEs** (often
Inno Setup extractors under `%TEMP%`) - **not** a classification that
"Gnyida is ransomware."

Still, Gnyida must **never enable that rule in Block mode** against itself
(see `HardeningModule.AsrRulesNeverBlock`). Unsigned Setup + that rule = Error 5
on upgrade. **Code signing** is what makes prevalence/trust pass for both ASR
and most VT engines.

#### VT result: GnyidaSetup-2.3.6.exe (2026-09-01)

VirusTotal reported **4/72** on `GnyidaSetup-2.3.6.exe` (SHA-256 uploaded by
user). Engines visible in the community UI included:

| Engine | Label |
|--------|--------|
| AhnLab-V3 | `Trojan/Win.Generic.C5905083` |
| Alibaba | `Trojan:Win32/Generic` |
| Alyac | `Generic.MSIL.Ransom.Agent.A.C1F91A0E` |

Local reports also named **Microsoft Defender** and **Kaspersky**. These are
generic / ML labels on an **unsigned** Inno Setup carrier that installs a .NET
EDR (service + Run key + process inspection + DPAPI quarantine). They are not
proof of malware.

#### v2.3.8: transparency over evasion (post-2.3.6 VT)

Project history showed two opposite "AV hygiene" strategies fighting each other:

- **v2.3.6:** removed split-string API hiding - Kaspersky ML treats
  `string.Concat("Open","Process")` as **evasion**.
- **v2.3.7:** re-introduced `GetProcAddress` resolution to scrub the IAT -
  Defender / generic ML often treat dynamic resolution of `OpenProcess` /
  `ReadProcessMemory` as **evasion** too.

**v2.3.8 policy:** be a normal, auditable EDR binary. No split-string assembly,
no `GetProcAddress` hiding of inspection APIs. Accept that unsigned EDR will
still draw a few generic hits until **Authenticode (ideally EV)** is applied.

##### Changes

1. **`NativeResolver`** - plain `[DllImport]` for process-inspection APIs
   (no runtime export resolution).
2. **Detection vocab** - `Rules` / `FileReputationEngine` / script & agent
   monitors use contiguous literals again (no `S()` / `A()` Concat helpers).
3. **Quarantine vault** - blobs are `SENQ` magic + DPAPI under
   `%ProgramData%\Gnyida\Quarantine\*.senq` (structured EDR vault, not
   in-place user-file encryption). Targets Alyac `MSIL.Ransom.Agent`.
4. **Composite display name** - `Active Mass-Encryption Chain` (was
   `Active Ransomware Chain`) to reduce PE string bait; `SignalType.Ransomware`
   enum kept for compatibility.
5. **Installer** - `VersionInfo*` synced to 2.3.7+; fewer `icacls` trees on
   upgrade; description without `&` entity quirks.

#### v2.3.6: AV false positive root causes fixed

Kaspersky flagged `Gnyida.Core.dll` (confirmed via `report.rpt` - path
`C:\Program Files (x86)\Gnyida\Gnyida.Core.dll`). Two patterns were the cause:

##### 1. Split-string API name obfuscation (removed)

`NativeProcessMemory.cs` previously resolved Win32 API names at runtime by
concatenating string fragments. Modern ML-based AV engines specifically detect
this as an **evasion indicator**.

**Fix:** standard transparent API usage (see v2.3.8 `NativeResolver`).

##### 2. LGPO.exe embedded as assembly resource (removed)

`HardeningModule.cs` previously embedded `LGPO.exe` as an `EmbeddedResource`
and extracted it at runtime - the classic dropper pattern.

**Fix:** `LGPO.exe` and `GSecurity.inf` ship as plain files in the install dir.

#### v2.3.7: hooks / APC / installer compression

- Removed APC injection / `VirtualProtectEx` remote patching / global
  `WH_MOUSE_LL` / `WH_KEYBOARD_LL` hooks.
- Installer: non-solid `lzma/max`, full `VersionInfo`, `taskkill` instead of
  PowerShell `-ExecutionPolicy Bypass`.

#### What we do in the binary (v2.3.8+)

1. **Read-only process inspection** via normal imports - `OpenProcess`,
   `ReadProcessMemory`, `VirtualQueryEx`, `NtQuerySystemInformation`,
   `DuplicateHandle`, `EnumModules`.
2. **Standard EDR containment** - `SafeKillProcessTree` + disk quarantine vault.
3. **LGPO.exe / GSecurity.inf** as plain files.
4. **Authorized high-confidence Tier1** responses; Tier2 is log-only.
5. **Game / anti-cheat memory policy** - no `PROCESS_VM_READ` on those trees.
6. **Installer** uses `taskkill` + minimal `icacls` on upgrade.

#### Local check before VT

After `installer\build.ps1`, verify evasion helpers are gone and vault magic exists:

```powershell
$dll = "publish\service\Gnyida.Core.dll"
$b = [IO.File]::ReadAllBytes($dll)
$a = [Text.Encoding]::ASCII.GetString($b)
@('GetProcAddress') | ForEach-Object {
    # GetProcAddress may still appear as a *scanned* import name string in reputation
    # tables; it must NOT be used to resolve OpenProcess in NativeResolver.
}
### NativeResolver source must use [DllImport], not GetProcAddress.
Select-String -Path src\Gnyida.Core\NativeResolver.cs -Pattern 'GetProcAddress'
### Expect: no matches

@('QueueUserAPC', 'VirtualProtectEx', 'SetWindowsHookExW') | ForEach-Object {
    if ($a.Contains($_)) { "NOTE: $_ present as detection vocabulary (OK if not imported for use)" }
}
```

#### Path to 0/N detections

1. Rebuild after v2.3.9 installer slim-down -> re-upload to VirusTotal.
2. Submit false-positive reports to AhnLab / Alibaba with publisher info + source URL
   (Alyac ransom label was cleared on the first 2.3.9 upload).
3. **Sign** when a cert is available - still the strongest prevalence/trust fix.
   Until then: keep Setup free of `sc create` / Run / SafeBoot / `taskkill` / `icacls`
   strings (delegated to `Gnyida.Service.exe --install`).

<!-- formerly docs/ROADMAP.md, restored from git a667edb~1 -->
### Gnyida - Roadmap

**North star:** the best, most bulletproof userland protection an honest EDR can give on a
real Windows desktop people actually use.

This roadmap is deliberately grounded in Gnyida's own documented reality - the residual risks
in `THREAT_MODEL.md`, the known limitations marked in code, and the "intentionally out of scope"
list in `requirements.md`. It is not a wishlist of features that would break the project's
constraints. Anything here must still obey `docs/constraints.md` (userland only, no kernel
driver, Tier2 never acts, immediate authorized Tier1 response, behavioral kill authority).

Because there is no fixed release schedule, this is organized by **theme and honesty**, not by
version numbers. Pick from the top of a theme when you want to move the needle.

---

#### Current baseline (3.2.3)

The endpoint is offline, the Agent is unprivileged, the SYSTEM service retains sensors/response, and local/GPO inbound exceptions are reconciled with explicit approvals. A smaller privileged broker is future work. Domain-policy, reboot and interactive-token validation remain distinct from passing hosted Windows tests. See validation ([CHANGELOG.md](CHANGELOG.md), record "OFFLINE_VALIDATION" in 3.2.5).

#### Guiding principles (do not drift from these)

- **Honest over "unhackable."** Every capability states what it is *not* a substitute for.
  Marketing and packs stay technical. Local admin / novel kernel implants can still win.
- **Userland only.** No kernel driver, no direct syscalls, no PPL. The moat is detecting the
  *entire chain* that leads to kernel compromise, not competing in ring 0.
- **Detect behavior, not identity.** Kill authority comes from what a process does, never from
  a name/path/hash.
- **Observe-first.** Weak signals are LogOnly; high-confidence Tier1 terminal signals and authorized
  composites can trigger destructive response immediately.
- **Every gap is documented, not hidden.** If a defense is limited, say so in the threat model.

---

#### Theme 1 - Close the documented residual-risk gaps

These come straight from `THREAT_MODEL.md` "Bypass Scenarios" where residual risk is MEDIUM or
higher. Each is about *narrowing the race*, not claiming to eliminate it.

| Priority | Gap (source) | Direction | Honest ceiling |
|----------|--------------|-----------|----------------|
| High | **Local admin can stop the service** (B1, residual HIGH) | Faster watchdog re-arm, richer SCM-tamper telemetry and operator-controlled offline evidence preservation; no automatic endpoint uploads | Cannot beat admin in userland; goal is durable evidence + fast detection, not invincibility |
| High | **BYOVD race** (B2, residual MEDIUM) | Tighten prerequisite detection (priv-esc -> cert plant -> .sys drop -> service create), maintain trusted local LOLDrivers/WDBL snapshots, shrink the 15s poll where cheap | Kernel driver already loaded still wins; win the race earlier, alert before suppression |
| Medium | **ETW blinding is post-hoc** (B3, residual MEDIUM) | Keep prologue-diff detection; add corroborating "telemetry went quiet" heuristics (events/sec floor already exists in EtwSessionGuard - extend to per-provider) | Cannot prevent in-process patch; detect-after-the-fact + correlate the silence |
| Medium | **Command-line-free tradecraft** (B6, residual MEDIUM) | Lean harder on ETW ThreatIntel + MemoryBehaviorAnalyzer so detection does not depend on cmdline exposure | Sophisticated in-memory-only tradecraft remains hard |
| Medium | **In-memory inject into a live game** (v2.2.5 note) | Explore safe, fail-closed ways to inspect game processes without tripping Denuvo (handle-safety-preserving telemetry) | Anti-cheat self-terminates on VM_READ; stays a residual gap unless a safe signal is found |
| Low | **Process hollowing without memory-type change** (EtwThreatIntelMonitor LOW-4) | Add on-disk vs in-memory `.text` section comparison for MEM_IMAGE regions of signed binaries | Expensive; scope to high-value/critical processes only |

---

#### Theme 2 - Coverage breadth (generic-class, not per-CVE)

Gnyida's stated strategy (v2.2.4) is generic exploit-*shape* sensors so the next CVE sibling
doesn't need a new campaign pack. Keep extending shapes, not one-offs.

- New delivery vectors as they emerge (the MOTW script-dropper + WPAD/PAC work in v2.3.5 is the
  model: find the *class* of the vector, emit LogOnly observe fuel, let it feed existing
  composites).
- Maintain trusted local CISA KEV snapshots for this workstation's actual asset list; report snapshot age and unverified version applicability. No live feed downloads.
- Add composite chains only where a real multi-signal terminal exists - avoid detector sprawl.

---

#### Theme 3 - Correlation & explainability quality

The v2.0 WeightedCorrelationEngine + score cards + MITRE mapping is the foundation. Improving
*precision* here reduces false positives, which is what actually makes always-on response safe.

- Tune category weights and thresholds against real telemetry from `events.jsonl`.
- Grow EventGraph diversity/fan-out signals as corroboration (never as sole kill).
- Expand `AttackTechniques` MITRE coverage on detections that lack it.

---

#### Theme 4 - Evidence durability & trust

"Bulletproof" for a high-profile target is as much about *surviving evidence* as prevention.

- Operator-controlled export to independent/offline storage. Automatic endpoint reporting/mirroring was removed in 3.2.3; it is not an implied roadmap commitment.
- Strengthen the dual audit trail (JSONL primary + Event Log critical) already in v1.9.5.
- Keep evidence packs honest and reportable-grade; never overclaim.

---

#### Theme 5 - Reliability & performance hardening

Always-on protection is only bulletproof if it never falls over or bogs the machine down.

- Continue independent-monitor failure isolation and self-healing (MonitorRegistry).
- Watch detection/response latency percentiles (GnyidaMetrics) and keep the telemetry queue
  bounded under flood.
- Reduce startup and steady-state cost so users never feel a reason to turn it off.

---

#### Explicitly NOT on the roadmap (by design - see requirements.md NFR-7)

These are permanent non-goals. Do not add them; they'd break the project's identity.

- Kernel PPL / ELAM driver (userland is the whole point).
- Pre-kill offensive deception / attacker-hostile tactics (removed for AV compatibility).
- Direct law-enforcement API filing (no consumer EDR API exists).
- Chat/social moderation, offender identification, or offline-abuse detection (coercion defense
  is host-tool behavior only).
- Any "unhackable" marketing claim.

---

#### How to use this roadmap

When you want to move forward but don't have a specific task in mind, pick the highest-priority
item from Theme 1 (that's where "bulletproof" actually improves), and ask to spin it into a
feature spec. The steering rules keep the work inside Gnyida's constraints, and the
post-task test hook verifies it before it's called done.

#### Remediation expansion (3.2.4)

Administrator-approved DNS profile repair is implemented with explicit verification limits. The [capability matrix](CAPABILITY_MATRIX.md) prioritizes disposable-adapter validation, interrupted transaction recovery, hosts/proxy recovery, browser/persistence recovery and an independent adversarial review. These are separate deliverables, not a claim of commercial parity.

#### DNS recovery and validation (3.2.5)

New DNS transactions save intended/start states before mutation. Explicit administrator recovery handles interrupted family changes and refuses unrelated/newer settings. A dedicated disposable Windows job exercises actual native changes and independent emergency restoration; its successful execution is required before native validation is claimed. The regular suite has bounded hang diagnostics so an incomplete Windows test remains a visible failure. Hosts/proxy recovery follows this validation work.

In 3.2.5, the legacy RegistryMonitor proxy-change path is Tier2 LogOnly and no longer writes/deletes proxy values to restore startup observations. This does not add a manual proxy repair workflow or complete interactive-user/WinHTTP policy coverage.

<!-- formerly docs/README.md, restored from git a667edb~1 -->
### Gnyida Documentation

**Current Version:** 3.6.4 (see [CHANGELOG.md](CHANGELOG.md) for release history)

#### Core Documentation

Essential documents for understanding and operating Gnyida:

| Document | Purpose |
|----------|---------|
| [CHANGELOG.md](CHANGELOG.md) | Complete version history and changes for each release |
| design.md (Design section of this file) | Runtime architecture, detection pipeline, response flow, and privilege boundaries |
| requirements.md (Requirements section of this file) | Functional and safety contracts for all detection tiers and response actions |
| [constraints.md](constraints.md) | Hard constraints that must never be violated (no kernel drivers, userland-only, etc.) |
| THREAT_MODEL.md (Threat model section of this file) | Security boundaries, threat coverage, and residual risks |

#### Feature Documentation

Specific feature and capability documentation:

| Document | Purpose |
|----------|---------|
| DNS_REPAIR.md ([CHANGELOG.md](CHANGELOG.md), record "DNS_REPAIR" in 3.2.5) | Administrator-approved DNS resolver repair and verification |
| HASH_REPUTATION.md (Reference notes: hash context section of this file) | Bounded online SHA256 hash reputation queries and local fallback |
| CERTIFICATES.md (Reference notes: certificates section of this file) | TLS root certificate distrust policy and validation |
| NANOAV.md ([CHANGELOG.md](CHANGELOG.md), record "NANOAV" in 3.3.8) | Integrated NanoAV threat intelligence coverage and limitations |
| RULE_PACKS.md ([CHANGELOG.md](CHANGELOG.md), record "RULE_PACKS" in 2.0.0) | Local RSA-signed rule packs (no endpoint downloads) |
| ATTACK_COVERAGE_2026.md ([CHANGELOG.md](CHANGELOG.md), record "ATTACK_COVERAGE_2026" in 3.3.0) | Current MITRE ATT&CK coverage and detection gaps |
| WINDOWS_BREACH_BASELINE.md (Reference notes: Windows breach baseline section of this file) | Windows breach trends mapped to Gnyida's pre-applied protection layers and limits |
| [CAPABILITY_MATRIX.md](CAPABILITY_MATRIX.md) | Remediation coverage matrix and remaining work |

#### Tools Documentation

- **[Gnyida.ExploitShield](../tools/Gnyida.ExploitShield/README.md)** - Automatic Windows CVE/PoC collection and patching
- **[Gnyida.Diagnostics](../tools/Gnyida.Diagnostics/README.md)** - Local event log replay and redacted export for diagnostics
- **[Gnyida.MlTrainer](../tools/Gnyida.MlTrainer/README.md)** - Optional offline ML model training (soft signals only)

#### Historical References

These documents provide historical context and implementation rationale:

- PROTECTION_EVIDENCE_HARDENING.md ([CHANGELOG.md](CHANGELOG.md), record "PROTECTION_EVIDENCE_HARDENING" in 3.5.7) - Evidence pack creation and audit trail
- EXPLOIT_PAYLOAD_PROTECTION.md ([CHANGELOG.md](CHANGELOG.md), record "EXPLOIT_PAYLOAD_PROTECTION" in 3.3.9) - Exploit payload detection and containment
- INSTALLER_RELAY_COVERAGE.md ([CHANGELOG.md](CHANGELOG.md), record "INSTALLER_RELAY_COVERAGE" in 3.4.0) - Installer and relay attack coverage
- LOADER_PAYLOAD_COVERAGE.md ([CHANGELOG.md](CHANGELOG.md), record "LOADER_PAYLOAD_COVERAGE" in 3.4.0) - DLL loader and injected payload coverage
- VIRUSTOTAL.md (Reference notes: VirusTotal section of this file) - Historical AV investigation notes (not real-time detection)
- OFFLINE_VALIDATION.md ([CHANGELOG.md](CHANGELOG.md), record "OFFLINE_VALIDATION" in 3.2.5) - Windows platform validation results

#### Quick Reference

##### For Operators
1. Start with design.md (Design section of this file) to understand the detection pipeline
2. Review THREAT_MODEL.md (Threat model section of this file) for what Gnyida protects against
3. Check [CHANGELOG.md](CHANGELOG.md) for new features in your version

##### For Developers
1. Read requirements.md (Requirements section of this file) for detection tier contracts
2. Review [constraints.md](constraints.md) for hard rules
3. Check design.md (Design section of this file) for architecture
4. See individual tool READMEs for component-specific details

##### For Security Reviews
1. Start with THREAT_MODEL.md (Threat model section of this file)
2. Review [constraints.md](constraints.md) for security guarantees
3. Check [CHANGELOG.md](CHANGELOG.md) for security fixes
4. See specific feature docs for implementation details

#### Architecture Overview

```
Monitors ΓåÆ TelemetryFusionEngine ΓåÆ DetectionEngine ΓåÆ AdvancedResponseEngine ΓåÆ JsonlEventLogger
    Γåô                Γåô                    Γåô                    Γåô                      Γåô
 Telemetry         Event                Detection           Response              Audit
 Sources           Enrichment            & Scoring          & Mutation            Trail
```

- **Monitors:** Real-time system activity observation (process, network, file, registry, etc.)
- **Fusion Engine:** Event enrichment, process chain tracking, correlation
- **Detection Engine:** Rule-based and behavioral anomaly detection with confidence scoring
- **Response Engine:** Response action authorization with Tier1/Tier2 enforcement
- **Event Logger:** Immutable audit trail in JSONL format

#### Tier System

- **Tier1 (Behavioral):** High-confidence malicious activity requiring immediate response (kill/quarantine)
- **Tier2 (Indicator):** Lower-confidence signals for investigation and behavioral correlation (log-only)

See requirements.md (Requirements section of this file) for specific Tier1/Tier2 rules and authorization contracts.

#### Version Support

Current version: **3.6.4**
- Supported OS: Windows 10, 11, Server 2019+
- Runtime: .NET Framework 4.8
- Deployment: As Windows Service + User-session Agent
