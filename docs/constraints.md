# Engineering rules and release checks

These are requirements for changes. They do not prove that every implementation meets them. The [capability and threat review](CAPABILITY_MATRIX.md) describes what users can reasonably rely on. The [historical constraints](https://github.com/Gorstaks/Gnyida/blob/0e9b1682a685f31e13e350c16ec1d10b54119b96/docs/constraints.md) retain the full component-specific exceptions and rationale. This summary grants no additional response authority.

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

Use Windows, PowerShell, .NET SDK 10 and Inno Setup 7 for packaging. From the repository root run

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
