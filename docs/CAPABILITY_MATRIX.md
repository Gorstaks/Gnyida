# Capabilities and threat model

## Protection changes in 4.6.2

Credential file reads use tracked Kernel-File keys. Missing name events and overloaded ETW sessions can still hide reads. A server starting a shell or a parent PID mismatch alone is logged. Confirmed-chain attempts have a bounded restart journal. Interrupted responses are flagged without replay. Loader persistence scan budgets report cycle duration and emitted findings only. The service does not automatically delete suspicious tasks or modify Defender exclusions. Encrypted DNS queries cannot be reconstructed from a connection to a resolver.

## Outbound access

[Outbound policy](OutboundPolicy.md) applies default outbound block on all profiles through the default-selected setup task. Unrestricted retains existing permits except the broad Wi-Fi Direct driver TCP and UDP permits for System. Other permits can still authorize System traffic. Switching to Balanced, Restricted or Emergency suspends local permits and can disconnect applications. Enforcement is machine-wide and independent of detection tiers. Filtered modes enforce built-in hostname lists through a local gateway with Internet TCP 443 access. Emergency includes the full directory. Reapply after upgrading from legacy policies. A mapped parent connection enables specific auxiliary hosts for two minutes across that gateway instance. Other local clients using the gateway can share the window. Existing tunnels may outlive it. Balanced and Unrestricted also support a path-specific GCenter GitHub permit with a setup-time hash check. The desktop path remains writable. Unrestricted adds TCP and UDP permits for recognized GCenter-managed project executables. Discovery runs on policy application and periodically for active Unrestricted deployments. The service can temporarily allow PolicyHost to reach GitHub API addresses for official release hashes. Release hashes and setup records limit discovery. Writable package metadata cannot prove installation origin and firewall paths do not continuously bind file hashes. Mode transitions revoke activation and check both firewall stores for leftover rules. The dashboard uses authenticated POST requests, CSRF validation and a fixed elevated helper. Verification is separate from application. An Internet mode label without Active status is no guarantee of enforcement. The service records sampled public TCP peers in the journal. A socket module matching a hosted service is labelled separately from the list of possible services. An established connection alone proves neither direction nor which service inside a shared host sent traffic. Polling misses short-lived connections and cannot reconstruct UDP peers. No observed peer grants access. The old OutboundWhitelistEnforced registry switch no longer creates rules.

## Timing and evidence limits

The watchdog samples UTC against elapsed time every 15 seconds. Net changes of at least 30 seconds produce a Tier2 log entry. This cannot identify the writer or distinguish clock synchronization from deliberate changes. Opposite steps between samples can cancel. Connection durations use elapsed time. Child process comparisons require consistent UTC timing.

A policy snapshot difference near a pathless WMI registry event does not establish a writer. Reports list up to 12 changed paths from a bounded sample of keys and values. Registry data stays out of the report. An independently observed hostile subscription remains a separate signal. Module reports distinguish image loads and enumeration from disk candidates. Missing files cannot be authenticated retrospectively.

File and network dispatch queues hold at most 20,480 and 10,240 events respectively, with payload caps of 40 and 20 MiB. The native session requests 32 to 80 MiB of buffers. Sustained overload can still lose events.

## YARA-X file inspection

Setup downloads YARA-X and both rule sets into the protected installation directory. The service refreshes rules daily. Offline installations have reduced coverage until verification succeeds. See [provisioning and verification](YARA.md). Third-party rules may be wrong. Their matches are Tier2 LogOnly and are excluded from scoring, reputation, correlation and response. New files and rename destinations on watched fixed drives can trigger read-only YARA scans after three seconds of stable metadata. Scheduled audits and Defender status changes do not initiate target scans. A path can change after a process starts, so a match describes the file inspected, not the identity of a running process. This feature offers no execution prevention or full-disk coverage.

Source version [version.txt](../version.txt) · [Operator guide](INVESTIGATION.md) · [Engineering rules](constraints.md)

**Scope.** Gnyida monitors a Windows endpoint from user mode. It can act on local evidence while the service, sensors and Windows APIs it depends on are working. A program can run and cause damage before Gnyida sees enough evidence to stop it. A quiet dashboard cannot prove the computer is clean.

## Who can do what

| Component | Authority and exposure |
| --- | --- |
| Service and watchdog | The service runs as LocalSystem. It changes policy and performs privileged response. The watchdog can restart it. A defect in the service can affect the entire computer. |
| Tray Agent and dashboard | Run in the interactive user's session. Loopback requests require a session credential. State-changing document requests also require a CSRF token. A process with control of the same account may access its data. Keep dashboard URLs and tokens private. |
| Windows and administrators | Windows supplies telemetry, policy enforcement and the user's encryption keys. A compromised administrator, SYSTEM process or kernel can interfere with collection, enforcement or evidence. Gnyida has no kernel driver or independent root of trust. |
| Other computers and accounts | Gnyida can observe local signs of abuse. It cannot revoke cloud sessions, investigate the other end of a connection, identify an offender, clean a router or guarantee that a stolen password was never used. |

## What results mean

**Tier2 is log-only.** A suspicious name, unfamiliar address, private-file read or high score alone cannot authorize a kill. A separate high-confidence behavioral finding must satisfy the applicable policy. Authorized Tier1 actions can run immediately. A false positive can interrupt legitimate work before anyone reviews the alert.

A detection records what the sensor saw. A response records what Gnyida attempted. Check the execution receipt and individual effects. A verified process exit says nothing about files already changed, data already sent, another process or a future restart.

| Area | Evidence or control | Where it can fail |
| --- | --- | --- |
| Programs and scripts | Process events, PowerShell logs, command lines and behavioral correlation. Loader-chain rules (4.6.1) stop AutoIt-launched MSBuild, a hidden NetSupport client, remote mshta, scripted Defender exclusions of user folders, signed programs running beside an unsigned DLL they load by name (the planted DLL is quarantined), renamed Microsoft build hosts, numeric-address downloads, hidden-desktop browsers from loader hosts and non-browser contact with published infrastructure of recent chains. | Logging may be missing or delayed. Legitimate admin tools can resemble attacks. Published hosts and IPs go stale within weeks, and DNS-over-HTTPS lookups are not matched by name. Weaker forms of these patterns are Tier2 and never act. |
| New files and scans | File events provide metadata. Explicit scans and process-start checks can add file and model evidence. | There is no comprehensive scan of every new file before execution. Repeatedly reading files during creation can interfere with installers. |
| Injection and memory | Image-load events, module identity and bounded inspection of executable memory | Protected processes, limited permissions, brief allocations and unsupported providers create gaps. An unfamiliar module alone does not establish injection. |
| Credentials | Credential-store access can be correlated with other evidence from the same process lifetime. | A read does not prove theft. A blocked process cannot retract a token already sent. |
| Online password guessing (Hydra class) | [Burst, sustained and distributed failures on this host](#remote-sign-in-evidence), command lines that have the shape of a login cracker, and processes that open many short connections to one logon port. A read-only check reports whether success and failure auditing, account lockout and Network Level Authentication are set. | The source address is the peer the PC saw, so NAT and proxies hide the real origin. Private addresses are reported but never firewalled. Inbound tracking requires readable failed-logon events. Guessing from inside WSL2 is visible only through its command line. Slow outbound attempts can stay below connection thresholds. A pooled database client can look the same, so database ports are observation only. |
| Offensive tools from the Kali toolset | Command lines that match a known tool by its executable name and its attack arguments: other login crackers, DNS, ICMP and HTTP tunnels, LLMNR and ARP poisoners, pass-the-hash clients, PowerShell attack frameworks in script-block logs. Hosts that probe many closed ports are reported from firewall drop events. Scanners, offline crackers and similar tools are logged without any response. | A renamed binary with unusual arguments is missed, though connection behavior can still catch a login cracker. A scan only shows when the firewall drops the probes, and the source address can be hidden by NAT. Tools that run on another machine or inside WSL2 are not visible. Separate attack-tool rules can still stop a process on a matching executable path or command line. |
| Process response | Policy checks process identity, can stop a process tree and records observed effects. | Reused process IDs, access denial and children created during response can complicate attribution or leave work running. |
| Connections and DNS | DNS and socket events, connection polling, firewall policy and adapter changes | Polling can miss short connections. An IP can represent many customers. VPN routes alone do not prove interception. Gnyida does not decrypt general TLS traffic. |
| Persistence | Selected startup, service, task, registry and WMI observations. Narrow cleanup of attributable entries. Since 4.6.1 every signed-in user's hive is read: user-writable `UserInitMprLogonScript`, campaign Run values and Run values that start a relocated Windows binary are removed (Tier1). Scheduled tasks that restart loaders, script-backed native messaging hosts, Edge developer-mode policy and existing Defender exclusions over user folders are reported only. | No general rollback of every service, task, extension, proxy setting or registry change. |
| Ransomware | Behavioral detection and authorized containment, plus optional document versions | Files may already be encrypted. No universal write blocking or decryption. |
| Host security | Windows policies for credentials, file sharing, firewall and selected application mitigations. Filter and driver observations. | Configuration does not prove enforcement. Domain policy, reboot requirements and unsupported features matter. Existing applications or remote access can break. |
| Updates | ExploitShield checks for applicable fixes through Windows Update. | No patch may exist. Applicability, installation failure and pending reboots can leave exposure. |
| Review and baselines | Activity groups records by time and process. The service learns observed paths, relationships and destinations. | A compromised machine can teach a misleading baseline. Missing parent or creation times can join unrelated events. Familiarity confers no independent response authority. |

## Script and device checks

- The PowerShell tool and command-line rules recognize a complete assignment of single-quoted printable ASCII strings to a simple variable. They still check the executable path. Mixed commands, expandable strings, incomplete input and multi-part 4104 fragments remain subject to inspection. Other rules can still fire. The dropped-payload correlation needs network evidence beyond an AttackToolsRule name match.
- For event 4104 the event-log reader uses the header PID and checks the process start time against the event before authorizing a response. An unavailable or newer process leaves the script finding log-only. Script and IDS summaries omit the raw text. Other telemetry, including process command lines, may still contain secrets.
- The input callbacks read injected-event flags and count events without copying key codes or pointer coordinates. The shared process inspection helper accepts query and read access or a separate handle-duplication request. Reading another process can expose sensitive data. This limit does not apply to separate response functions.
- The volume monitor baselines existing folder mappings. It checks the service and active console namespaces directly. Other sessions can be missed. A new SUBST mapping alone is log-only. A recent phantom-device block and enabled host changes can permit removal after an exact target check. Unrelated events can coincide. A FAT label or size alone cannot authorize EFI letter removal. The monitor requires the EFI partition type and current access path and leaves global automount settings alone.

## What leaves the computer

- The service can submit SHA-256 digests to CIRCL over HTTPS. This lookup omits file contents and paths. A digest can still identify a known file. A hit supplies context and a miss leaves the verdict unknown.
- Downloading threat lists, checking for fixes and using Windows Update generate network traffic. Gnyida does not require continuous outbound incident reporting to make local decisions.
- Local logs, evidence packs, CSV inventories and exported JSON may expose usernames, commands, addresses and sensitive filenames. Handle exports as private, untrusted input. Spreadsheet software can interpret CSV fields as formulas.

## Risks you control

**Password rotation.** The optional task blanks the installing account's password at boot, changes it after sign-in and rotates it every ten minutes. It can lower the local minimum password length. Uninstall can leave the account with a blank password. Services, stored credentials and profile-encrypted files may stop working. Do not rely on the same account's DPAPI vault as your sole backup.

**Script blocking.** The optional Shield can prevent legitimate scripts, updates and maintenance from running. Enforcement depends on the selected mode and Windows policy. Elevated or unsupported execution paths can behave differently.

**Document copies.** The Agent encrypts records with current-user DPAPI and checks their order and final count before recovery. The same account can delete versions, change the schedule marker or read restored plaintext. A whole valid version can be replaced. Losing the profile keys may prevent recovery. A timestamp cannot prove the copy predates infection. The portable ZIP tool produces unencrypted files. A separate SHA-256 receipt detects a mismatch but cannot prove a document was originally safe.

**DNS repair.** Only a verified administrator selection supplies a repair target. The service may reapply the approved configuration on eligible adapters. Matching resolver addresses and flushing the cache cannot establish the authenticity of future answers.

## Evidence recorded at 4.3.0 (not re-measured since)

The [Windows and portable test run](https://github.com/Gorstaks/Gnyida/actions/runs/52144081006) exercised clean installation, upgrade from 4.2.9, service startup, uninstall and survival of a vault marker. The general Windows suite passed 4,565 tests with one DNS fixture reserved for a separate job. The DNS job and all twelve native endpoint fixtures passed.

The [release run](https://github.com/Gorstaks/Gnyida/actions/runs/52144678160) scanned the shipping files with Microsoft Defender and checked the three downloaded artifacts against the build manifest. The installer was unsigned. Passing a scan cannot establish safety or reputation on every PC.

These checks do not measure real-world detection or false-positive rates, guarantee recovery after a reboot, validate every desktop interaction or establish parity with commercial antivirus products. The replay fixtures exercise synthetic correlation inputs only.

## Remote sign-in evidence

The service reads Windows Security events 4625 and 4771 for failures and 4624 for success. It checks remote logon types 3, 8 and 10 where present. It excludes machine accounts, loopback and non-password failures such as expired credentials or clock skew. See the Microsoft references for [4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625) and [4771](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4771).

| Signal | Default evidence per source address | Response |
| --- | --- | --- |
| Burst or spray | Ten failures in five minutes. Five distinct names indicate a spray. Four distinct nonexistent names can independently trigger a spray alert. | Log only |
| Sustained failures | Twelve samples in one hour, at least one minute apart. The count is a lower bound. | Log only, at most once per hour per address |
| Success after failures | Five bad-password or invalid Kerberos pre-authentication events for the same username in five minutes before success. A success consumes that username’s recent failures. | Active response can request a public IP block. Private IPs are logged only. |

Missing or generic failure codes can contribute to warnings only. The longer sampling window never supplies evidence for a block. Saved credentials, shared gateways and matching usernames in different domains can still confuse attribution. Verify the source, user and successful session.

The polling window covers 30 seconds, up to 5,000 new records per poll. Backlogs, service restarts, audit gaps and late events can lose evidence. A detected record-number restart clears previous history. State is bounded to 2,048 sources and 512 recent failures per source.

### Distributed sign-ins

Gnyida keeps independent 15-minute windows for Windows Security, OpenSSH and SQL Server on this PC. A window holds up to 4,096 failures. SQL instances on the same host share one window. Windows records must identify bad passwords, invalid Kerberos pre-authentication or unknown accounts.

| Log-only signal | Minimum failures | Distinct addresses | Distinct usernames |
| --- | ---: | ---: | ---: |
| One username | 12 | 5 | 1 |
| Multiple usernames | 24 | 8 | 6 |

The dashboard reports aggregate counts. No address from this comparison is selected for isolation. Usernames are compared without regard to case. A shared account, roaming devices or repeated retries across a fleet can produce a warning. These local windows stay separate from the [forwarded event check](#additional-coverage-and-blind-spots). Proxies and shared addresses can hide the spread.

### Application sign-ins

The application reader polls every 15 seconds and examines up to 2,048 matching records from the past two minutes per channel. It works independently of the Security log. All application findings are log only. A matching Windows event can still be evaluated independently by the Windows rule.

- **OpenSSH** reads server password failures in OpenSSH/Operational event 4 with a recognized English message and remote IP. Key failures, file-only logs and other message layouts may be missed.
- **SQL Server** reads [event 18456](https://learn.microsoft.com/en-us/sql/relational-databases/errors-events/mssqlserver-18456-database-engine-error) in the Application log from the default or a named SQL instance. It requires a username and a remote IP in the client field. Permissions or a database configuration problem can also cause this error.
- Neither reader collects passwords or forwards raw application messages. Unsupported web forms, cloud identity providers, other databases and custom application logs require separate monitoring.

### When events are missing

The service checks Windows logon audit policy every 15 minutes. It distinguishes missing success auditing, missing failure auditing and a policy it cannot read. The dashboard reports reader failures and recovery. An absent optional OpenSSH installation is expected. Readable channels can still be empty, misconfigured or missing records.

After a Security reader outage, the service drops prior response evidence. With an existing record cursor it looks back up to five minutes on the first successful poll. Older records can contribute only to distributed warnings. Evidence more than 30 seconds old cannot authorize a response. Records never written or already overwritten cannot be recovered. Check the original logs and permissions before interpreting a quiet period.

## Inbound firewall activity

The Windows Filtering Platform monitor looks for inbound TCP and UDP drops with a remote address and a local port. It excludes loopback, outbound and forwarded traffic. High local ports count when the event explicitly says inbound. The x64 reader uses the [Windows callback contract](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nc-fwpmu-fwpm_net_event_callback0) and [classify-drop direction](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_classify_drop1).

| Log-only warning | Evidence on this PC |
| --- | --- |
| Rapid probes | One source reached 15 distinct local ports within a minute. |
| Sustained activity | One source reached 30 distinct ports within 15 minutes. A recent rapid alert suppresses duplicate warnings. |
| Multiple sources | At least eight sources each reached four ports, with at least 32 different ports overall in five minutes. |

These rules describe behavior shared by inventory tools and scanners distributed through BackTrack, Kali and other collections. They cannot identify a remote program or operating system. They do not add firewall rules. Compare warning times with scheduled maintenance and check the original firewall events before attributing intent.

A failed subscription produces a warning. A successful subscription cannot prove Windows supplied every event. Accepted connections, probes blocked upstream, activity on other hosts and passive radio capture are outside this detector. NAT, spoofed sources and background traffic affect counts. Each single-source window retains up to 2,048 sources and 1,024 ports per source. The multi-source window retains the latest 4,096 matching drops.

## Additional coverage and blind spots

Three independent readers check once a minute. Their findings are log only. They never authorize isolation, end processes, change audit policy or start packet capture. Repeated findings with the same title are suppressed for 15 minutes while present.

### Local capture indicators

Gnyida checks promiscuous mode on active physical adapters and reads the [NDIS promiscuous packet filter flag](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/oid-gen-current-packet-filter) on active network filters. Both queries are read-only. Diagnostic tools, bridges and virtualization can enable this mode. Check authorized tracing activity before treating a warning as suspicious.

Packet contents are not collected. A brief capture between checks, capture that needs no promiscuous mode, a switch mirror, an external tap or a remote radio can leave no detectable signal here.

### Authentication on reporting computers

This feature needs an existing [Windows Event Collector](https://learn.microsoft.com/en-us/windows/win32/wec/windows-event-collector) receiving Security events 4625 or 4771 in ForwardedEvents. Verify the source computer, timestamp and client address in Event Viewer. Gnyida never queries remote hosts. It examines up to 4,096 recent matching records from the past 15 minutes and counts a computer, record ID and timestamp only once. It ignores future records, missing identities, unusable addresses and failures without a recognized credential or unknown-account code.

| Warning | Minimum evidence within the window |
| --- | --- |
| One reporting computer | Ten failed sign-ins from one address on one computer |
| Multiple computers | Twelve failures from one address across three computers |
| Distributed failures | Twenty-four failures from eight addresses across three computers |

Shared proxies and service credentials can trigger these warnings. Check the original events for affected users. A quiet channel cannot prove every source is forwarding. Check subscription scope, collector service, clock alignment and delivery delay. Disabled forwarding leaves other hosts outside this check.

Gnyida queries the local Windows Event Collector runtime once per minute. It checks up to 64 subscriptions and 256 enabled source entries. A retrying or inactive source produces **Limited** even if Windows reports its parent subscription as active. A stopped service, missing active subscriptions and incomplete status reads are also coverage gaps. These are collector-wide counts. One computer on two subscriptions can count twice, and a healthy source can be forwarding unrelated events.

On a complete read, the dashboard shows the number of forwarded 4625 and 4771 records reviewed in the 15-minute window. Eligible failures and computer counts use the same evidence filters and duplicate checks as alerting. A loopback failure can increase the reviewed count without contributing to an alert. The number of active collector sources is a separate health check.

The dashboard splits the reviewed count by event ID. For WEF error 5004, it shows how many unavailable sources reported a channel problem. Check that the selected channel exists, the query is valid and the forwarding identity can read the channel. The collector can report its subscription as active while every source fails. Gnyida checks the last error only for unavailable sources so that old errors on recovered sources do not trigger this warning.

For a gap, open Event Viewer, select Subscriptions and inspect Runtime Status for the individual computers. Verify that the intended Security records arrive in ForwardedEvents. Check the subscription filter, permissions and delivery delay before assuming there were no failures. The agent never grants permissions or starts Windows Event Collector.

### IIS web and FTP failures

The reader uses local W3C files under the system drive’s inetpub/logs/LogFiles directory. It recognizes W3SVC and FTPSVC folders with numeric suffixes. It requires a #Fields header, UTC date and time, c-ip and sc-status. It skips unfinished lines and ignores loopback addresses.

- Web logs require sc-substatus and count only 401.1 failures. Ordinary 401.0 challenges are excluded. Authentication configuration problems can still produce 401.1.
- FTP logs require cs-method and sc-win32-status. Only a PASS request with FTP status 530 and Windows error 1326 counts.
- Each site is checked separately. Ten failures from one address, or 24 across at least eight addresses, within 15 minutes trigger a warning. A proxy can hide the actual client. No usernames, URLs or raw request lines are included in findings.

The reader checks up to 16 sites, two recent files per site and the last 512 KiB per file. It looks for the initial field header in the first 8,192 characters. Oversized logs, rotated files, custom paths, redirects, unsupported formats and custom login forms can lose coverage. Applications using their own identity providers still need separate monitoring.

### Missing telemetry

Security events 1101, 1102, 1104 and 1108 from Microsoft-Windows-Eventlog warn of dropped, cleared, full or failed audit logging. The sign-in monitor clears prior correlation evidence when it sees one of these interruptions. The warning depends on the event itself reaching the reader.

On the dashboard, Waiting for data means a required input is absent or idle. Limited means a reader could examine only part of its inputs. A successful read confirms that the reader ran, not that every source delivered its events. No reader can reconstruct records that were never logged.

### Live reader validation

The main-branch [Build & Test workflow](../.github/workflows/build.yml) uses separate disposable Windows runners. The fixtures refuse to run on a normal workstation.

- [IIS](../tools/validation/LiveIis.ps1) serves a test page that deliberately returns controlled 401.0 and 401.1 responses. Gnyida must ignore twelve normal challenges and report ten 401.1 records in real W3C files. The dashboard shows matching web and FTP failures separately for the last 15 minutes.
- The FTP test connects to an IIS site bound to loopback. It checks an ordinary disconnect and one rejected login for a random nonexistent user. The live PASS row must produce no alert on loopback. The test replays that row in a separate site log with a documentation IP address. Nine copies must stay quiet, ten must produce a log-only alert, and both dashboard counts must match. This tests one real rejection and replayed volume.
- [Windows Event Forwarding](../tools/validation/LiveForwarding.ps1) runs against both localhost and a [private Server Core source](../tools/validation/LiveRemote.ps1). The latter has a distinct hostname, account database, IP address and event log. The collector uses WinRM on port 5985 with Negotiate authentication. The test requires the source computer name and a unique Application marker in ForwardedEvents. The reader must ignore that unrelated event, show limited coverage for a disabled source and a stopped collector, and recover when service resumes.
- The container shares the runner kernel. This exercises network delivery between Windows endpoints on one VM. A separate hosted test forwards a live Security 4625 from the IIS fixture to the same machine. It matches the generated identity, source machine and timestamp, then requires one reviewed record and zero eligible remote failures. The separate domain lab below verifies live Security delivery between independent Windows guests. Multi-computer sign-in correlation uses synthetic Security records. An active source alone cannot prove that the correct events were selected.

### Disposable domain validation

The manual [Temporary domain lab](../.github/workflows/temporary-domain.yml) runs on main after the operator accepts the Windows Server 2022 evaluation terms. Its [launcher](../tools/validation/domain/run.sh) creates three independent Server Core VMs on a virtual switch without an uplink. The guests share a disposable GitHub-hosted Linux runner. KVM and sufficient free disk space are required. The compiled test payload and signed offline Defender update are uploaded as a one-day Actions artifact. The guest disks, answer files, lab passwords and raw event logs stay on the runner.

The [guest setup](../tools/validation/domain/guest.ps1) creates a forest and joins a source and collector. Both members verify their secure channels. A rejected local IIS FTP fixture generates Security 4625 on the source. A rejected Kerberos fixture generates Security 4771 on the domain controller. The collector pulls both over WinRM. The test checks source computer names, fixture identities and matching UTC timestamps. It covers one forest and a collector-initiated subscription. Cross-forest trusts, production policy and source-initiated delivery remain untested.

The [successful run at 7a4cc58](https://github.com/Gorstaks/Gnyida/actions/runs/52269107681) showed both sources active and one event of each type. Gnyida counted one eligible failure, excluded the loopback failure and raised no alert. These are results for that build. The manual workflow runs separately from the release checks.

An [earlier collector](https://github.com/Gorstaks/Gnyida/actions/runs/52266390222) blocked the reader load with 0x800700E1. A [Defender rescan of the archived DLL](https://github.com/Gorstaks/Gnyida/actions/runs/52270487179) passed. The successful lab used a later build with updated Defender intelligence and real-time protection enabled. The original cause remains unknown. Neither scan establishes how other security products will classify a build.

### Existing private domain lab

The manual [Domain Security delivery workflow](../.github/workflows/domain.yml) runs only on main in an isolated private mirror. Keep domain runners away from public contributions. Restrict the dedicated runner to this reviewed workflow and protect main. Set GNYIDA_DOMAIN_LAB to enabled and GNYIDA_LAB_SOURCE to the source FQDN. The Windows x64 collector runner needs the gnyida-domain-lab label, Kerberos PowerShell remoting to the source and permission to read the relevant logs. Both domain members need working secure channels, synchronized clocks and an existing WEF subscription delivering Security 4625 to ForwardedEvents.

After the job starts waiting, the lab must supply a fresh Security 4625 for the reserved, nonexistent GnyidaLabProbe identity. The [read-only check](../tools/validation/LiveDomain.ps1) compares domain, computer names and machine identifiers, then requires matching source and collector records within five minutes. It tests transport only. A skipped job or a missing lab is no evidence of delivery.

### Interpreting ransomware alerts

A command-pattern alert records a match. It cannot establish that files were encrypted or that backups were removed. Check the original process, the response receipt and independent file activity. A refused response does not confirm containment. Version 4.3.8 distinguishes a narrow form of literal PowerShell JSON documentation from executable commands. Other quoted examples can still match. Keep evidence packs private because process telemetry can include full command lines.
