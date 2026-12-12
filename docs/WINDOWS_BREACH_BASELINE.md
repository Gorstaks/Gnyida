# Windows breach-derived protection baseline

**Research date:** 2026-12-12

## What public breach data says

The December 17, 2026 Push Security Public Breach Census webinar has not happened yet, so its promised census and report are not available. The analysis below uses public 2026 reports with different, non-comparable data sets; their percentages must not be added together or treated as a universal Windows infection rate.

| Source and scope | Relevant finding |
|---|---|
| [Microsoft Digital Defense Report 2026](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/msc/documents/presentations/CSR/2026-Microsoft-Digital-Defense-Report.pdf), Defender Experts notifications | Initial access was led by user execution (30%) and valid accounts (20%), followed by malicious copy-and-paste (13%) and phishing (11%). PowerShell and `cmd.exe` were common execution tools. The report says 52.2% of valid-account intrusions had follow-on credential theft. These are Defender Experts customer notifications, not a census of all Windows compromises. |
| [Verizon 2026 DBIR summary](https://www.verizon.com/about/news/breach-industry-wide-dbir-finds), 2025 breach data | Vulnerability exploitation was the initial entry point in 31% of breaches in its data set, surpassing stolen credentials for the first time in the report's 19-year history. |
| [Mandiant M-Trends 2026](https://cloud.google.com/security/resources/m-trends-executive-edition), incident-response investigations | Exploits were the most frequently identified initial infection vector for the sixth consecutive year (32%); voice phishing reached 11%. These are Mandiant-investigated incidents, not all Windows incidents. |

Microsoft also reports that FileFix-style lures moved paste-and-run instructions into File Explorer's address bar. In its telemetry, ClickFix activity rose sharply in early 2026 and commonly led to malware. This argues for process and behavior coverage beyond a downloaded-file scan.

## Cross-edition operating model

Gnyida should have one Gnyida-owned baseline and capability-gated Windows integrations. The baseline must provide value on official Windows 10/11 and custom images that retain the required Windows userland primitives. The agent must not infer that a protection is active merely because a registry value was written or a service was configured.

| Capability state | Required behavior |
|---|---|
| Present and verified active | Use it and report the evidence and scope. |
| Present but not verified active | Report configured/unknown; do not credit it as protection. |
| Missing, stripped, or unsupported | Keep unrelated Gnyida monitors and hardening running; report the specific lost signal or action as unavailable. |
| Access denied or provider failure | Recover where appropriate, mark the sensor degraded, and use only a documented fallback. Never convert missing telemetry into a clean bill of health. |

On official Windows, Defender, ETW, VBS and other native security features can add coverage when their runtime state is verified. On barebone Windows, Gnyida-owned policy and userland monitors remain the baseline. Missing Defender/ETW reduces particular protections or visibility; it must not prevent service startup or silently disable unrelated controls. Neither profile guarantees protection against every breach path.

## Pre-applied protection stack

Gnyida already installs several of its own protections. These must remain the foundation on both Windows profiles; optional Windows integrations add coverage only when their enforcement is verified. The listed controls do not need a third-party reputation-service API key.

| Breach path | Gnyida-owned or integrated baseline | What remains limited |
|---|---|---|
| Script, macro, and user-executed payloads | Setup applies `installer/assets/Restrictions.reg`: Software Restriction Policy rules, Windows Script Host restrictions, PowerShell policy and Office macro restrictions. Runtime parent/command behavior is also checked by `ClickFixDetectionRule`, `CveClassCoverageMonitor`, and `ScriptExecutionMonitor`. These are independent of Defender ASR. | Elevation is an intentional exception for installer compatibility; an administrator can change the policies. On a stripped image, Windows must still retain its SRP/registry policy engine. If ETW is absent, WMI/process-snapshot fallback has lower visibility and can miss short-lived processes. |
| Exploited Windows vulnerabilities | Installer registers the visible `GnyidaExploitShield` task. It validates fixed CVE metadata, asks Windows Update/WSUS for applicability, and installs only matching vendor security updates that pass its checks. It does not execute feed payloads, change update sources, install drivers, or request a reboot. | It does not patch third-party applications or every public-facing service. It cannot provide a fix for a zero-day or a package that Windows Update/WSUS does not offer. See [ExploitShield documentation](../tools/Gnyida.ExploitShield/README.md). |
| Credential dumping and local secret theft | Service startup sets LSASS Protected Process Light, turns off WDigest cleartext caching, disables domain-credential caching where supported, and limits cached domain logons. Gnyida also monitors LSASS and browser credential-store access and correlates it with independently observed malicious behavior. | PPL requires Windows support and may need a reboot. Credential-store read attribution from Kernel-File ETW is unavailable when that provider is absent; remaining process/browser sensors offer partial visibility, not an equivalent replacement. |
| Network entry and lateral movement | Gnyida applies its inbound firewall baseline, requires SMB signing when the client/server service is installed, disables LLMNR when DNS Client is present, disables selected attack-only services, and monitors firewall drift, WMI persistence, remote access, SMB/WMI/RDP process behavior, and network chains. These controls are independent of Defender and ETW. | SMB signing can affect older NAS/SMB peers; LLMNR-dependent legacy discovery may stop working. An administrator or domain policy can override local policy. Network observations are not a packet-inspection barrier. |
| Persistence, evasion, ransomware and exfiltration | Gnyida's own registry/task/WMI/service/boot/process sensors, file-event metadata, process behavior rules and Tier1 response pipeline cover specific persistence and destructive behavior. ETW is used when available; process, registry and other fallback sources continue where supported. | There is no universal prevention of every ransomware write, no guaranteed response before data theft, and no backup or recovery substitute. Missing providers remain explicit degraded coverage. |
| Third-party and supply-chain compromise | Process ancestry and package-manager/editor behavior provide runtime detection context; Windows Update fixes are applied by ExploitShield where applicable. | Gnyida does not automatically patch every third-party application or establish that a signed vendor update is uncompromised. Keep browsers, Office, VPN clients and exposed server software updated through their supported channels. |

## Native Windows integrations and actual runtime state

- **Defender ASR:** Gnyida does not write, repair, remove, or rely on ASR settings. Administrators may manage ASR independently. Registry configuration does not prove that Microsoft Defender Antivirus is installed, enabled, healthy, or enforcing a rule. Gnyida's protection and coverage claims remain independent of it.
- **Credential Guard:** treat as an optional VBS feature whose runtime state is audited, never as the local-account protection layer. Microsoft documents that it protects selected NTLM/Kerberos/domain application credentials but does not protect local or Microsoft account secrets, the SAM database, browser cookies, or session tokens. Gnyida's own LSASS PPL and credential-store protections remain separate. [Microsoft Credential Guard scope and limits](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-how-it-works).
- **ETW:** use available providers for richer process, file, registry, DNS, PowerShell and network attribution. If ETW startup/provider access fails, Gnyida continues with available WMI and snapshot/polling fallbacks, marks degraded sensors and lowers coverage claims. Kernel-File reads and PowerShell Script Block events do not have a fully equivalent fallback, so those signals are unavailable when their sources are missing.
- **Other Windows security controls:** inspect runtime state for VBS, Memory Integrity, Secure Boot, LSASS protection and vulnerable-driver blocklist where the image exposes those APIs. Configuration alone is not enforcement; unsupported/stripped components must show as unavailable, not protected.

## External intelligence without API keys

| Source | Gnyida use | Limits |
|---|---|---|
| [CIRCL hashlookup](https://www.circl.lu/services/hashlookup/) | Exact SHA-256 known-file context on execution-time or explicit on-demand analysis; no key | Known-file database, not malware verdict service. File arrival stays metadata-only. |
| [Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) | Fixed public C2 IP list; connection matches are Tier2/LogOnly context | Limited to listed botnet C2 IPs; not a general blocklist or malware signature engine. |
| [MalwareBazaar](https://bazaar.abuse.ch/api/), [ThreatFox](https://threatfox.abuse.ch/api/), [URLhaus](https://urlhaus.abuse.ch/api/) | Not queried or required by Gnyida | Their current API/export documentation requires an Auth-Key; no endpoint protection claim depends on them. |

## What “all breach paths” can mean

No local userland agent can prevent every compromise vector. The practical target is independent controls across the common chain: vulnerability entry, user execution, credential theft, persistence, lateral movement, and impact, with extra telemetry when Windows provides it. Gnyida cannot stop voice phishing or cloud-session replay at the service provider; those need phishing-resistant sign-in, session revocation and account controls outside the endpoint.

## Important limits and safety boundary

- Endpoint software cannot prevent a cloud account or stolen browser session from being used at an identity provider. Use phishing-resistant MFA/passkeys, least privilege and session revocation at the account/provider level.
- ExploitShield covers applicable Windows Update/WSUS security packages; it does not automatically patch third-party applications or every internet-facing service. Keep browsers, Office, VPN clients and exposed server software updated through their own supported channels.
- These controls do not establish that optional Defender ASR, VBS or another Windows feature is enforcing policy, that an update source offers a fix, or that a host is free of compromise. Gnyida must report unavailable or degraded posture rather than claim safety.
- File creation and download events remain metadata-only. Automatic arrival scans and unattended volume scans are disabled even when an older `EnableProactiveFileInspection` setting is present, because an asynchronous content reader can race an installer and produce Windows sharing error 32. Content inspection is reserved for process start and explicit user-started scans; it does not block execution or grant a response by itself.
- No new system-wide block rules are recommended from these reports alone. Preserve the existing Tier1/Tier2 boundary, and avoid treating a filename, download location or single weak indicator as proof of compromise.

## Sources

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
