# Standalone protection scope — 4.0.7

Gnyida's product target is standalone Windows endpoint protection within userland.
Another antivirus is optional, not an assumed source of detection or containment.
This target is not a claim that the current release replaces every antivirus feature.
The inventory below separates shipped mechanisms from gaps; independent comparative
malware and false-positive testing is still required before claiming product parity.

| Area | Shipped mechanisms | Gaps and boundaries |
| --- | --- | --- |
| Antivirus / EPP | Metadata-only file event monitoring; static/ML context and optional keyless CIRCL exact known-file context after process start or during an explicit user-started scan | CIRCL is neutral known-file context, not a clean/malware verdict. Automatic file-arrival and unattended volume content scans are disabled to avoid racing installers/downloaders. MalwareBazaar/ThreatFox/URLhaus Auth-Key feeds are not integrated. No comprehensive signature engine or guaranteed before-execution interception. |
| Script execution prevention (4.0.7) | Setup imports `Restrictions.reg`: Windows Software Restriction Policies refuse about 75 script types and about 40 script hosts outside Windows/Program Files **before they start**, WSH off, AllSigned and Constrained Language PowerShell, Office macros off. Optional Script Kiddie Shield service keeps it applied and adds a runtime layer | Windows enforces it, not Gnyida. Elevated processes are exempt (`PolicyScope=1`) so installers work; an administrator can remove the policy. Interpreters running a script given as an argument (`python x.py`) are only caught by the shield's runtime layer, after start. |
| Exploit mitigation (4.0.7) | `ExploitProtectionHardener` sets Windows image-load mitigations (no remote DLLs, no low-label DLLs) through IFEO for Office, PDF readers, archivers, media players and script hosts; Windows' loader enforces them from process start. Original values journaled and restored at uninstall | Two low-risk policies only; ACG, Microsoft-signed-only and strict CET are not set because they break add-ins/JIT. Not a replacement for Memory Integrity (HVCI), which needs the hypervisor. |
| Kernel filters (4.0.7) | `MinifilterMonitor`: registration and Filter Manager inventory every 60 s; altitude collisions, edited inbox altitudes, unregistered loaded filters, deleted images, unsigned or user-folder images, new filters | Observe-only (Tier2). Gnyida does not unload filters. A kernel rootkit can hide from both views. |
| NanoAV integrated coverage | Native scanning/reputation/socket-shell coverage governed by Gnyida; old runtime retired, recovery/source retained. 4.0.7 imports NanoAV 0.0.4's keyless Feodo Tracker botnet C2 list (`FeodoC2Monitor`) | Not execution of the unchanged upstream engine. No poisoned database import, broad-port/prefix kills or comprehensive malware-corpus claim. Feodo matches are Tier2 indicators; the list is not firewalled. See [NanoAV](NANOAV.md). |
| Behavioral execution / scripts | ETW/process telemetry, specific socket-shell rules, script analysis and multi-signal correlation | Bounded supported patterns and available telemetry; no promise to recognize every language, obfuscator, LOLBin or zero-day. Polling can miss short-lived processes. |
| Injection / fileless payloads | Module identity checks, injection candidates and bounded private executable PE inspection, including RX sections with readonly headers | PE-free shellcode, erased headers, inaccessible/protected processes and inspection budgets limit coverage. Candidate inspection is not universal memory inspection. See [loader scope](LOADER_PAYLOAD_COVERAGE.md). |
| Credentials / session theft | Kernel-File credential-store read attribution plus independent high-confidence remote-control or inspected-payload corroboration | A read alone is LogOnly. Missing/reused process identity cannot authorize the chain. No retrieval or revocation of sessions already stolen, and no remote identity-provider monitoring. |
| Process response | Authorized Tier1 process/tree termination with pinned lifetime, descendant rescan and verified exit receipts; deduplication keyed by PID and process creation time (4.0.7), so a reused PID gets its own response | Permissions and races can prevent containment. Injected-victim response preserves backing files and ancestors. No kernel enforcement against an administrator or malicious driver. |
| Network / C2 | DNS, socket/TCP observations, behavioral correlation; local/eligible local-GPO firewall management; owned modern port-block filters; SMB signing required on installed client/server services; LLMNR disabled when DNS Client is present | SMB signing can reduce compatibility/performance with legacy NAS and SMB peers; LLMNR-dependent legacy name discovery may stop working. Missing services are reported Unsupported. TCP polling is not packet capture, TLS decryption, universal MitM prevention or relay identification. Endpoint reuse and events between polls limit attribution. No network-appliance or router cleanup. |
| Persistence | Specific startup/service/task observations; cleanup of exact HKLM Run/RunOnce direct launches of a verified quarantined payload | No blanket service/task/WMI/browser reset. Wrappers, environment-expanded targets, HKCU and alternate registry views are not covered by this cleanup. Recheck/read-back reduces races but registry compare-and-delete is not atomic. |
| Ransomware | Behavioral signals and authorized containment | No universal pre-write protection, decryption or restoration of already encrypted data. Recovery needs independent backups. |
| Credential/driver hardening | Gnyida applies LSASS PPL, WDigest cleartext caching off, reduced cached domain logons, and monitors credential-store access; registry configuration checks; runtime VBS, individual Credential Guard/HVCI states, query-only LSASS process protection; vulnerable-driver blocklist configuration and whether it is enforced (needs Memory Integrity or Smart App Control running) | Windows supplies some of these OS controls. Configuration does not prove enforcement; provider/access failures are explicit. No userland kernel-driver exploit prevention guarantee. Credential Guard does not protect the local SAM database, browser cookies, or session tokens. |
| Defender integration | Optional read-only Defender runtime observations. The dashboard's Tools > Offline scan opens Windows Security so the user can start a Microsoft Defender Offline scan; Windows runs it and asks for administrator approval | Gnyida neither writes nor relies on Defender ASR policy. Defender may be absent; Gnyida-owned controls and behavioral rules continue independently. |
| Exploit / patch management | Separate online ExploitShield matches feed CVEs to applicable vendor fixes through WUA | Vendor fixes, provider access, applicability and reboot requirements apply. It does not execute PoCs or stop all zero-days. |
| DNS / certificate recovery | Administrator-selected DNS profile with protected snapshot/repair/read-back/restore and automatic drift reconciliation; explicit certificate distrust policy | No universal root-store reset, arbitrary proxy/browser cleanup or router repair. See [DNS repair](DNS_REPAIR.md). |
| Tamper resistance / evidence | Visible service, protected IPC, local audit and incident evidence | Userland cannot guarantee survival against SYSTEM/kernel compromise. No self-hiding or kernel self-defense. |
| Identity / social engineering | Local authentication/event observations where auditing is available | No domain-wide ticket validation, cloud token revocation, phone/SMS scam prevention or guaranteed MFA protection. These need external authority or infrastructure. |

3.7.4 additions (observe-only): daily scheduled scan, known-malware hash check of executables inside archives, brand look-alike DNS, browser redirect settings, camera/microphone use and new LAN devices. No ML verdict for archive contents yet.

## Standalone completion priorities

1. Build and independently validate a maintained file-detection pipeline: authenticated
   intelligence updates, explicit freshness/degradation, real sample and clean-software
   corpora, archive/script/packed-file coverage and measured false positives. Existing
   Unknown reputation must never become a clean verdict.
2. Establish a userland scanning/response contract for confirmed malicious files. The
   current observe-only file-verdict and behavioral kill policies do not supply a full
   preventive antivirus. A userland watcher cannot promise the kernel-level before-open
   enforcement offered by a filesystem minifilter.
3. Extend process/network lifetime attribution, credential-read coverage and payload
   inspection using repeatable benign/adversarial fixtures. Measure detection, verified
   response, latency, resource cost and legitimate-application compatibility separately.
4. Extend narrowly attributed persistence and browser/proxy recovery with durable
   snapshots and verified receipts. Preserve legitimate startup and enterprise settings.
5. Validate installation, upgrade, reboot, unavailable providers and normal operation
   on Windows **with Defender disabled/absent as well as enabled**. The current native
   CI fixtures are narrower than that acceptance matrix.

There is no finite “all other products” feature set. Kernel interception, hypervisor
isolation and remote domain/cloud enforcement cannot be implemented solely by a local
userland agent. Windows security features can be inspected or configured where supported,
but must not be advertised as Gnyida-owned implementations.

## Validation evidence

Portable tests cover rule boundaries, PID reuse, exact persistence attribution and runtime
status interpretation. Windows CI additionally requires seven native fixtures: readonly/RX
memory inspection, clean Qt-module policy, owned-process containment with unrelated-process
survival, temporary registry-value cleanup, runtime-provider reporting, owned modern port-rule read-back and filtered ETW process-start delivery. The process
fixture uses synthetic evidence and a harmless sleeper; it does not prove live ETW
credential attribution or protection against a real malware sample. A passing fixture is
not comparative antivirus certification. Native results must be read from CI artifacts;
Linux cross-builds cannot establish Windows execution success.


3.4.1 log-derived fixes and native acceptance limits are recorded in
[LOG_REMEDIATION_3.4.1.md](LOG_REMEDIATION_3.4.1.md). Native ETW filtering or extra
buffers cannot grant protected-provider access or guarantee loss-free collection.


3.4.2 adds report-based artifact/Vault/persistence observations, runtime criticality
checks and bounded ETW dispatch. These are scoped engineering changes, not validated
KGB RAT interception or full standalone antivirus parity. See [release boundaries](RELEASE_3.4.2.md).


3.4.3 fixes evidence/path crashes, isolates ETW worker lanes, reduces repeated hint
lookup and alert churn, retries incomplete scans and repairs duplicate inbound firewall
rules. These changes do not make missing telemetry complete or establish a cause for
browser scrolling. See [log remediation and validation](LOG_REMEDIATION_3.4.3.md).


3.4.4 distinguishes service process/SCM state from IPC readiness, removes a
hidden-window-only ClickFix false positive and keeps missing certificate markers
out of attack correlation. See [runtime evidence and limitations](RELEASE_3.4.4.md).
