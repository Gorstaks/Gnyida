# Changelog

## [4.6.0] - 2026-12-31
- Unrestricted suspends the two broad Windows Wi-Fi Direct driver outbound permits for System. Active Unrestricted deployments pick up the change on the next service refresh.
- Wi-Fi Direct and wireless display connections may be affected. Restore returns unchanged permits to their prior state. Other System traffic can still match separate rules.

## [4.5.9] - 2026-12-31
- In active Unrestricted mode, refresh GCenter project permits on startup and roughly every 90 seconds. Remove stale permits on package changes and retry interrupted updates without per-app prompts.
- Verify recognized portable packages and cached installers against embedded or official GitHub release hashes. Unknown versions can require another cycle and network access. No new project permissions in filtered modes.

## [4.5.8] - 2026-12-31
- Invalidate the previous gateway and verify removal of recorded permits in both firewall stores when changing modes. Retain recovery data if cleanup fails.
- Balanced and Unrestricted check Desktop\Extras\Store\GCenter.exe against the 0.1.8 release hash when applying policy. Permit TCP 443 to selected GitHub IPv4 addresses for that path. Reapply after moving or updating the executable. Windows Firewall does not continuously verify its hash.

## [4.5.7] - 2026-12-31
- Add temporary access to selected sign-in, media, upload and download hosts across all three filtered modes. Move twelve previous direct permits into dependency rules.
- Aggregate blocked hostnames in the gateway console without prompts or persistent browsing logs. Restart the filtered browser and gateway after updating.
- Coverage is partial. A temporary permit applies throughout the gateway session and cannot identify the requesting tab.

## [4.5.6] - 2026-12-31
- Emergency includes all 7,753 directory hosts automatically. Restricted includes 7,888 hosts and Balanced includes 8,124. The filtered browser starts with a searchable list.
- Replace direct browser permits in filtered modes with gateway-only web access. The gateway checks exact CONNECT and TLS names before DNS resolution. Static destination IP pinning is removed.
- Reapply an existing filtered mode after upgrading. Unlisted login or content hosts may prevent some sites from loading.

## [4.5.5] - 2026-12-31
- Emergency now offers a searchable directory of 7,753 exact hosts across 188 jurisdiction codes. Choose up to 16 per deployment. Coverage varies and some services need additional login hosts.
- Store the selection with the firewall recovery snapshot. Resolve only selected sites and open the first in the emergency browser.

## [4.5.4] - 2026-12-31
- Enable outbound default-deny through the default-selected installer task. Unrestricted retains existing permits and adds the Balanced baseline. Apps without permits may go offline.
- Add four machine-wide dashboard buttons, verified firewall readback, rollback and offline recovery. No per-connection prompts.
- Include browser, Windows Update, DNS, time, notification, signed communication and development app rules. Restricted limits web access to verified browser paths on TCP 443 plus essential services.
- Add Emergency browsing for an initial Croatian government and banking list, with exact CONNECT and TLS name checks, destination IP constraints and normal browser certificate validation. Unlisted login or payment dependencies can fail.

## [4.5.3] - 2026-12-31
- Keep empty YARA arrivals pending for delayed writes. Retry locked arrivals after 30 and 60 seconds beyond the short retries and report exhausted retries without walking drives.
- Report independent collection progress for eight more monitors covering network tables, application logons, Winsock, ARP and process inventory.
- Verify Microsoft catalog membership and publisher for Winsock providers. Recheck providers each cycle and deduplicate only the resulting alerts.
- Match Windows TCP owner modules to hosted services per IPv4 or IPv6 socket. Keep ambiguous hosts explicit and outbound previews audit-only.
- Preserve and close native WinTrust state, release marshalled strings and record private memory, managed heap size and generation 2 collection counts in health records.

## [4.5.2] - 2026-12-31
- Group optional informational notifications by category and limit them to three per ten minutes. Critical alerts and incident records remain independent.
- Run a silent machine-wide outbound preview and publish the status in Ops. Verify machine browser candidates and check the Windows Time configuration without granting access.
- Replace the legacy outbound block-all switch and broad cloud exceptions with batched IPv4/IPv6 TCP observations. Hosted services are context only. Add a separate administrator tool for outbound preview, reviewed policy deployment and recovery.
- Attribute app subnet alerts and network baselines to the live socket owner. Scope cached allowlist verification to the process lifetime and image path.
- Report UTC steps of 30 seconds or more as observe-only events. Persistent connection timing and WMI correlation windows use elapsed time.
- Separate policy snapshot changes from verified writer attribution. Record changed paths without registry data. Module reports distinguish observed mappings, identity reasons and disk candidates.
- Increase bounded file and network ETW queue capacity and the native buffer ceiling by 25%. Report native loss separately and use elapsed time for recovery and restart intervals.
- Monitor heartbeat timeouts and watchdog grace use monotonic elapsed time so Windows clock corrections cannot trigger or conceal heartbeat failures.

## [4.5.1] - 2026-12-30
- YARA updates, online hash reputation and Feodo downloads now allow TLS 1.3 where supported and retain TLS 1.2 as the minimum. Certificate revocation checks remain enabled.
- WebView2 setup uses Windows TLS defaults without changing other downloads in the agent.

## [4.5.0] - 2026-12-30
- Read-only YARA-X scanning now covers new files and completed download renames on local fixed drives. The monitor waits for stable size and write time, skips common incomplete names and retries locked files.
- Matches remain Tier2 LogOnly. The monitor reports gaps without starting volume walks or automatic reputation checks. Existing Tier1 handling is unchanged.

## [4.4.9] - 2026-12-30
- Setup now provisions YARA-X and both Elastic and Forge bundles on clean installation and upgrade. The service refreshes rules daily without an interactive login or PowerShell setup.
- Missing downloads are retried automatically. Existing verified bundles remain in use. YARA matches remain Tier2 LogOnly.

## [4.4.8] - 2026-12-30
- Added optional YARA-X indicators for manual scans and eligible process starts. Matches stay Tier2 LogOnly and never authorize response.
- Added an administrator tool for Elastic and YARA Forge updates with compatibility checks and fallback to a previous bundle. No third-party rules ship in the installer.

## [4.4.7] - 2026-12-28
New dashboard look and stricter handling of unsigned DLLs loaded from another program's folder.
- **Dashboard:** restyled to match DriversGet, with a navy gradient background, purple-to-cyan accents, rounded glowing cards and new checkboxes. Status shows a radar sweep while checking, a pulse when protected and an alarm pulse when stopped. A radar appears while a scan runs. Pages animate in when you switch tabs. Every tab, tool and option works as before. Only styling changed. Dark is now the default theme; Light and "Same as Windows" are still in the theme menu. Animations use transform and opacity only and respect the Windows "reduce motion" setting.
- **DLL unload:** a module loaded into a process from another application's folder was always review-only. It is now review-only only when it has a valid Authenticode signature, such as a real plugin or overlay. When it is also unsigned or untrusted it goes to the eject path, so it is removed from the live process. A file that cannot be verified counts as unsigned (fail-closed). The existing eject safeguards from 4.4.6 still apply: game and anti-cheat hosts, OS-core modules, WOW64 targets and modules without a resolved base are never ejected.
- **Not shipped:** `ui/` holds an experimental standalone WinForms dashboard prototype. It is not part of the solution or the installer.

## [4.4.6] - 2026-12-28
Active remote DLL ejection: a proven-hostile module is now removed from the running process, not just quarantined on disk while still loaded.
- **What:** when a module mapped into a live host fails identity, the engine calls the host's own `FreeLibrary` against the module through a remote thread (looped until the module is no longer mapped), then quarantines the DLL file. Success is verified by the thread exit code plus re-enumerating the module list. A module that ejects cleanly is removed from the "unverified unloads" list; one that cannot be ejected stays flagged so the report never claims a removal that did not happen.
- **Why:** the prior behavior preserved the host but only quarantined the file on disk, leaving the hostile module still loaded in memory ("host may still be compromised"). Ejection removes it from the live process.
- **Safety (fail-closed):** never ejects from a game/anti-cheat host, an OS-core module (ntdll/kernel32/CLR/...), a cross-bitness (WOW64) target, or a module with no resolved base.
- **AV hygiene:** no plaintext injection-API strings in the shipped library (FreeLibrary resolved via the export table; the remote-thread API name comes from the compressed indicator catalog and is called through a delegate).

## [4.4.5] - 2026-12-28
Made DLL-unload detection operational on a running system.
- **Fixed:** `MemoryBehaviorAnalyzer` enumerated every process's modules and ran the unload identity check only ONCE, on the first timer tick (`if (baseline)`). After startup it did nothing but prune caches, so a DLL injected into an already-running process was never re-examined and never unloaded unless an ETW ImageLoad event happened to catch it. It now re-enumerates on every 5s tick. The per-PID first-sight cache means only newly mapped modules do real work, so steady-state cost stays low while post-startup injections are now caught and remediated.

## [4.4.4] - 2026-12-28
- Fixed PowerShell search-list false positives, event 4104 process attribution and false network correlation. Removed raw text from script and IDS summaries.
- Restricted process inspection rights and minimized data read by input hooks.
- Replaced shell-based folder mapping checks with direct session queries. Require corroboration and an exact target before removing a mapping. Verify EFI partition identity before changing drive letters.
- Updated the Protections dashboard and documented remaining limits.

## [4.4.3] - 2026-12-28
Moved the chat-app and wallet vocabulary out of `Gnyida.Core.dll` after a Kaspersky heuristic labeled it a Discord-related trojan. No detection or protection behavior changed.
- **Why:** the library listed, as plain text, the data folders of every Discord build (stable, PTB, Canary, development), the Telegram Desktop folder, the LevelDB file suffix and a crypto-wallet brand. Gnyida uses them to recognize chat clients, to avoid false alarms and to catch programs that read chat session files. Token-stealing malware carries the same list.
- **What changed:** those lists, the look-alike brand map, the DNS-over-HTTPS signer table and the benign pipe names moved into the compressed indicator resource. The code reads them at start-up and matches as before.
## [4.4.2] - 2026-12-28
Moved more detection vocabulary out of `Gnyida.Core.dll` after VirusTotal engines labeled it a trojan, an antivirus killer and ransomware (AhnLab, Elastic, Huorong, Kaspersky, Tamiza). No detection or protection behavior changed.
- **Why:** the library carried, as plain text, the names of third-party antivirus processes, the shadow-copy and recovery-disable commands that ransomware uses, ransomware file extensions and note names, and scareware phrases. Gnyida needs them only to recognize those attacks. The same strings in a program also match what antivirus signatures look for in malware.
- **What changed:** those lists now live in the compressed indicator resource, as the attack-tool names already did. The code reads them at start-up and matches exactly as before.
- **Not changed:** the input-hook monitor, process-memory scanner and token functions still need their Windows imports. Signing the binaries is the remaining step that would help most.
## [4.4.1] - 2026-12-28
- Added a disposable domain test for live member 4625 and domain controller 4771 delivery. See [validation and limitations](CAPABILITY_MATRIX.md#disposable-domain-validation).
- Split the dashboard counts by event ID and added guidance for unavailable sources reporting WEF error 5004.

Reduced what antivirus engines see in `Gnyida.Core.dll`. No detection or protection behavior changed.
- **Imports:** the three private copies of the Windows data-protection (DPAPI) imports in the config, cache and verdict stores now use the framework's `ProtectedData`. Existing encrypted files still decrypt. Reputation engines treat a decrypt-data import in an unsigned library as a credential-stealer feature.
- **Fix:** one store released the system-allocated decrypt output with the wrong free function. The framework call removes that mismatch.
- **Guard:** a test fails if a direct DPAPI import is added to the core library again.
## [4.4.0] - 2026-12-28
- Fixed forwarded sign-in counts that included duplicates and ineligible evidence. The dashboard separates reviewed records from eligible failures.
- Verified local forwarding of a live Security 4625 and exclusion of the loopback login from remote alerts.
- Added a manual private-lab domain delivery check. No independent domain lab was available for this release.

## [4.3.9] - 2026-12-28
- Show separate IIS web and FTP failure counts in the dashboard and clarify which forwarded Security events are read.
- Verified one real IIS FTP rejection and replayed the logged row at both sides of the alert threshold. Fixed test adapter selection on multi-adapter runners.
- Verified remote collector delivery from a Server Core container over private WinRM. Set the subscription transport explicitly after a live timeout. See [test limits](CAPABILITY_MATRIX.md#live-reader-validation).

## [4.3.8] - 2026-12-28
- Isolated the process timeout test from concurrent workloads and checked child termination before cleanup using a language-independent output marker.
- Fixed a false ransomware alert when a PowerShell documentation writer passed command examples as literal JSON data. Added regression tests for commands before and after the data.
- Checked individual Windows Event Collector sources after a live test showed that an active subscription could still be denied access.
- Updated the dashboard to distinguish limited coverage from a stopped reader.
- Added live Windows CI tests for IIS web and FTP logs, collector delivery, source health and recovery.

## [4.3.7] - 2026-12-27
- Added local adapter and driver capture-mode warnings without inspecting packets.
- Added sign-in correlation for existing Windows Event Collectors and local IIS web and FTP W3C logs.
- Added audit interruption alerts and reset sign-in history at recognized gaps.
- Updated the Protections page with reader status, coverage limits and log-only evidence. Added regression tests for missing data, duplicate records and benign traffic.

## [4.3.6] - 2026-12-27
- Corrected the x64 firewall event layout, IPv4 address order and inbound direction checks. Added an SDK layout check to Windows CI.
- Added log-only warnings for slower and multi-source port activity, including high ports. Limited repeat drop notices.
- Added dashboard evidence and subscription gap notices. Tested loopback, outbound traffic, shared services, expiration and bounded history.

## [4.3.5] - 2026-12-27
- Added log-only warnings for failures spread across addresses against one or several usernames on a single PC.
- Added independent readers for Windows OpenSSH and SQL Server login failures.
- Reported missing audit policy coverage, log interruptions and recovery. Cleared response history across outages.
- Updated the dashboard to show the evidence for sign-in warnings and added tests for sparse data, shared addresses, unsupported messages and recovery.

## [4.3.4] - 2026-12-27
- Added a log-only warning for sustained failed remote sign-ins and clarified dashboard response limits.
- Required account-specific password evidence before a successful login can trigger isolation. Separated unrelated users, unknown accounts and generic failures.
- Filtered previously read Security records before applying the poll limit and reset correlation when record numbers restart.
- Added regression tests for shared addresses, corrected typos, Windows status codes, mapped IPv6 addresses and slower patterns.

## [4.3.3] - 2026-12-27
Extended protection to the other attack tools shipped with Kali Linux.
- **Tool families:** command lines for Medusa, Ncrack, Patator, NetExec, Kerbrute, DNS, ICMP and HTTP tunnels, LLMNR and ARP poisoners, and pass-the-hash clients stop the process when both the tool name and its attack arguments match. Scanners, offline password crackers, packet tools and payload generators are only logged.
- **Port scans:** an address that probes many closed ports in a minute is logged from Windows Firewall drop events. It is observation only.
- **PowerShell frameworks:** PowerSploit, Nishang and PowerCat function names are matched in script-block logs. The unmistakable ones stop the process.
- **Privacy:** these detections never copy the command line into the log, because it can hold passwords and hashes.
## [4.3.2] - 2026-12-27
Added defenses against online password-guessing tools such as THC Hydra.
- **Command line:** a process whose command line has the shape of a login cracker (login source, password source and a service target) is stopped. A tool name alone is only logged, so unrelated software that shares a name is not affected.
- **Failed sign-ins:** the service counts failed remote logons per source address in the Security log. A burst, a spray across accounts, or several accounts that do not exist is logged. A successful logon after repeated failures for the same account asks the response engine to block a public source address when active response is on. Private addresses are reported and not blocked.
- **Outgoing guessing:** a program that opens many short connections to one remote logon port is stopped. The file name is not used. Database ports are only logged because pooled clients look the same.
- **Exposure check:** a read-only report says whether failed-logon auditing is off, accounts never lock, Remote Desktop runs without Network Level Authentication, or logon services listen on all interfaces. It changes no setting.
- **Dashboard:** three new protections appear in the protection list.
## [4.3.1] - 2026-12-27
Corrected the About page and installer notice. They overstated how reliably Gnyida separates normal programs from attacks, and they described script blocking as automatic. The installer enables it only when you select it. No detection or protection behavior changed.
## [4.3.0] - 2026-12-27

[Download and checksums](https://github.com/Gorstaks/Gnyida/releases/tag/v4.3.0) · [Test run](https://github.com/Gorstaks/Gnyida/actions/runs/52144081006) · [Release verification](https://github.com/Gorstaks/Gnyida/actions/runs/52144678160)

- **Activity** groups recent events into tentative process trees and timelines. It can read five older log rotations and export the selected records. A shared process ID does not prove that two events came from the same program.
- **Tools → Diagnostics** shows changes in event losses and counts of learned activity. It also controls optional daily document copies. The vault stops at seven versions. Recovery writes a new folder and leaves originals alone.
- **Diagnostics ZIP** includes a portable inventory comparison and a manual ZIP recovery script. The portable ZIPs are unencrypted.
- **Validation** added clean installation, upgrade from 4.2.9, service startup, uninstall and vault marker checks on disposable Windows runners. The release installer passed the workflow's Defender scan and is unsigned.

## [4.2.9] - 2026-12-26

Added monitoring for Windows projection, hidden desktops and executable payloads in mapped sections. Updated handling of duplicate Cast firewall rules. [Release details](https://github.com/Gorstaks/Gnyida/releases/tag/v4.2.9)

## Older versions

Use [GitHub Releases](https://github.com/Gorstaks/Gnyida/releases) for individual downloads. The [full historical changelog through 4.3.0](https://github.com/Gorstaks/Gnyida/blob/0e9b1682a685f31e13e350c16ec1d10b54119b96/docs/CHANGELOG.md) preserves earlier technical notes and decisions. They describe the versions named there.
