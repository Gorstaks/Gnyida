# Outbound policy review

## Internet access

The default-selected Windows Firewall setup task requests Unrestricted on first installation or upgrade from an older release. It keeps an existing Gnyida mode and declines to replace a pre-existing default-deny policy automatically. Clear the setup task to skip. With silent setup, /MERGETASKS="!internetfilter" excludes this task. Installer completion alone does not establish activation. Check the dashboard for Active status.

Every active mode sets the outbound default to Block on Domain, Private and Public. All users share the same selection. Select one of the four buttons under Tools > Diagnostics and approve the Windows elevation request. No per-connection prompts or traffic learning. Check the actual rules in Windows Firewall before relying on them.

| Mode | Permissions beyond DHCP, IPv6 discovery, DNS and time |
| --- | --- |
| Unrestricted | Existing permits except the two broad Wi-Fi Direct System permits, plus general browser, service and signed application rules. An app with no matching permit can still be offline. |
| Balanced | 8,112 exact hosts including Restricted plus mail, search, work, news, development, shopping and entertainment. |
| Restricted | 7,886 exact hosts including Emergency plus health, reference, education, weather and transport. |
| Emergency | All 7,753 directory hosts for government and banking. |

Unrestricted suspends enabled local WiFiDirect-KM-Driver-Out-TCP and WiFiDirect-KM-Driver-Out-UDP permits for System with unrestricted addresses and ports. This can affect Wi-Fi Direct and wireless displays. The service checks older active Unrestricted deployments at refresh. Recovery records the original filters before suspension and verifies them before re-enabling rules on restore. Existing explicit blocks, disabled rules and unrelated System permits remain untouched. This does not block PID 4 as a whole.

Other than Unrestricted, these modes suspend existing enabled local outbound permits. Explicit block rules are preserved. Managed policies, incomplete local inventory, disabled profiles and missing DNS can prevent deployment. The resolver service is scoped to current DNS addresses on TCP/UDP 53 and TCP 443/853. Windows Time uses UDP 123, with a service-scoped fallback if regional addresses differ. These infrastructure exceptions remain in Emergency.

Unrestricted checks exact signer identities for detected ChatGPT, Codex, WebView2, Git HTTP helpers, GitHub CLI, VS Code, Teams, Outlook, OneDrive, OpenVPN and WireGuard. App permissions use TCP 443 with additional UDP 1194 for OpenVPN and UDP 51820 for WireGuard. They cannot cover every endpoint or tunnel configuration. No VPN is installed or controlled. Some apps must be running at selection time. File signatures are checked during selection. Windows path rules do not continuously bind a signature, especially on writable versioned user paths. Keep app control protections enabled. Re-select a mode after updating an application or changing resolvers. No unconditional command shell or whole svchost permit is added. Other pre-existing rules in Unrestricted may already be broad.

After upgrading, reapply a filtered mode once to replace legacy permits. Use Open filtered browser and site list to launch a separate Chrome or Edge profile on a randomly assigned loopback port. Keep the console window open. The browser handles authentication and normal TLS verification. The gateway checks CONNECT and the TLS ClientHello name without terminating TLS. It rejects missing, fragmented or encrypted greetings and mismatched names. Unsupported redirects, third-party resources, IP changes and ECH can prevent login or page loading. It cannot verify encrypted request contents or prevent every abuse of an approved site. Neither the system proxy nor the hosts file is changed.

The original Croatian sites are gov.hr, nias.gov.hr, mojprofil.gov.hr, pretinac.gov.hr, vlada.gov.hr, www.hnb.hr, www.zaba.hr, e-zaba.zaba.hr, www.pbz.hr, www.erstebank.hr and george.erstebank.hr. Sources include [e-Građani](https://gov.hr/), [NIAS](https://nias.gov.hr/), [HNB](https://www.hnb.hr/), [Zaba](https://www.zaba.hr/home/), [PBZ](https://www.pbz.hr/) and [Erste](https://www.erstebank.hr/). The original list is included in every filtered mode.

### GCenter-managed project apps

Applying Unrestricted discovers packages under the applying account's LocalAppData\GCenter and creates exact program TCP and UDP permits for the machine. Explicit blocks remain in effect. Switching to any filtered mode removes these permits. GCenter's own updater rule is separate. The project permits do not exempt programs from malware detection or response.

- Portable and system-tool packages require a current.txt record, a matching version and an exact executable SHA-256 from the release catalog embedded in InternetPolicy.ps1. DriversGet also requires the matching configuration. Only the active package directory is eligible.
- For installer projects, the check correlates a successful GCenter history entry, a matching cached installer digest and time, and a protected Program Files executable created during installation. A history file alone cannot authorize a program. These checks are evidence of installation, not definitive proof of who launched an installer.
- No source directory, installer, script, interpreter or general-purpose child tool inherits a permit. The catalog covers the 11 portable/system-tool and six setup projects in the reviewed GCenter catalog. Embedded hashes cover known versions. When needed, the service checks the latest published release for a matching asset and SHA-256 digest via the [GitHub release API](https://docs.github.com/en/rest/releases/assets). Missing receipts or cleaned caches can prevent discovery.
- The Windows service checks registered local user profiles 20 seconds after startup and roughly every 90 seconds thereafter while Unrestricted is active. The mode lock serializes changes. Refresh verifies the existing policy, journals pending rule names, removes superseded project rules and checks the updated inventory. A manual firewall reset or policy mismatch stops refresh. New versions may need a second pass for a temporary PolicyHost TCP 443 permit scoped to GitHub API addresses. Only fixed project names go to GitHub. Verified digests are cached in HKLM. Unavailable metadata, rate limits or missing hashes can delay or prevent access. Windows Firewall matches executable paths after verification. Replacing a file at a permitted path can inherit access, especially in writable portable folders. Keep other application controls enabled.

### Switching modes and GCenter

Switching invalidates the previous gateway and removes only recorded deployment permits. Gnyida checks both persistent and effective outbound rules before installing replacements. It retains recovery data if cleanup fails. An explicit restore also clears old activation metadata after an external firewall reset. Unrestricted still uses default deny.

Balanced and Unrestricted check Desktop\Extras\Store\GCenter.exe under the account applying the policy. Only the pinned 0.1.8 SHA-256 qualifies. A separate TCP 443 permit uses exact IPv4 answers for GitHub catalog, API and release hosts within selected [GitHub address ranges](https://api.github.com/meta). Shared addresses can serve other content. Rotating addresses, other regions and new builds can prevent updates. This exception bypasses the browser gateway. Windows Firewall matches a path after setup, so replacing the desktop executable can inherit the permit. Reapply the mode after updating or moving GCenter.

### Temporary dependencies in 4.5.7

SiteDependencies.cs maps exact parent hosts to auxiliary hosts. The start page shows direct sites only. Twelve former direct entries now require a mapped parent. After forwarding a matching parent TLS greeting to a connected server, the gateway allows new connections to its mapped hosts for 120 seconds. It checks the active mode and exact TLS name on auxiliary connections too. Auxiliary traffic cannot renew the window. Existing connections may continue. Restart the gateway after updating.

This is a gateway-wide time window. A local client can initiate a parent connection or use another tab's window. The gateway cannot verify the initiating page, HTTP path, upload contents or completion of browser certificate validation. Unmapped dependencies stay blocked. Known tracking hosts are denied, but first-party tracking and advertising inside approved content remain possible. No automatic discovery grants access.

Every minute the gateway prints at most ten frequently blocked hostnames from up to 128 distinct denied CONNECT names. It clears the counters each interval. No URLs, query strings, credentials or page contents are logged. These names are diagnostic hints only.

Sources include [GOV.UK assets](https://docs.publishing.service.gov.uk/manual/assets.html), [Singapore government](https://www.gov.sg/), [IRS](https://www.irs.gov/), [Erste](https://www.erstebank.hr/), [Bank of America](https://www.bankofamerica.com/), [Capital One](https://www.capitalone.com/), [U.S. Bank](https://www.usbank.com/), [PNC](https://www.pnc.com/), [Wells Fargo](https://www.wellsfargo.com/), [Wikimedia Commons](https://www.mediawiki.org/wiki/Wikimedia_Commons/en), [GitHub downloads](https://docs.github.com/en/actions/reference/runners/self-hosted-runners) and [GitHub uploads](https://docs.github.com/en/rest/releases/assets). Coverage is selective. Sign-ins, uploads, media and delayed requests can still fail.

### Site lists

No selection is required. The local browser start page lists the active hosts. Ctrl+F searches the list. AdditionalSites.txt contains curated defaults for Restricted and Balanced. These additions have not been independently verified. Each filtered mode grants Internet TCP 443 to PolicyHost for the gateway. The firewall no longer pins a static IP set. The gateway checks exact CONNECT and TLS names before resolving the requested host and connecting to a public IPv4 address. A compromised gateway could bypass these checks. DNS and time exceptions remain. Direct browser and general app web permits are omitted. Normal mode changes invalidate the old gateway session.

The embedded EmergencySites.txt snapshot (31 December 2026) records jurisdiction, source and exact host. It contains 7,753 hosts across 188 codes. Directory verification establishes a published association only. Availability, current ownership, redirects, login flows and dependencies were not tested. No live directory downloads or wildcard approvals occur.

- UN uses national portals with matching country suffixes from [UN DESA](https://ekap.desa.un.org/Resources).
- CISA and GOVUK match government candidates at the registered name or www against [CISA](https://get.gov/about/data/) and [GOV.UK](https://www.gov.uk/government/publications/list-of-gov-uk-domain-names).
- FDIC uses active bank website records from [BankFind](https://api.fdic.gov/banks/docs/). RBI uses [Reserve Bank of India bank listings](https://www.rbi.org.in/commonperson/English/Scripts/BanksInIndia.aspx), including foreign banks operating there.
- BOJ matches central bank candidates to the [Bank of Japan](https://www.boj.or.jp/en/about/link/cb.htm). BIS matches [BIS members](https://www.bis.org/about/member_cb.htm) against that directory. HR denotes the original Croatian entries.
- Of 93,568 candidate country and host pairs, 3,629 matched the final catalog. Other catalog records came directly from institutional directories or the original Croatian list. Coverage is incomplete, especially for retail banking.

Restore previous firewall settings in the dashboard or run `Gnyida.PolicyHost.exe --internet Restore` as administrator from the installed folder, even offline. Uninstall also requests recovery. Re-selecting a mode keeps default deny during the transition. A failed transition may leave default deny pending manual recovery. The recovery journal is under HKLM\SOFTWARE\GnyidaOwnerEgress. Do not remove it by hand. Active means last verified profile defaults and owned filter inventory, not ongoing enforcement against another administrator. Rule match samples exclude existing third-party permits and are not firewall verdicts.

In public_tcp_sample, SocketModuleMatch means the Windows TCP owner module name matched a service hosted by the same live process. The lookup checks both endpoints and the PID, then rechecks process creation time. SingleHosted and SharedHost describe possible services only. Unknown includes unavailable inventory and exited processes. A module match cannot establish connection direction or intent. Only sampled established TCP connections are covered.

The Windows PowerShell 5.1 tool in tools/OutboundPolicy.ps1 is a standalone administrator operation. Audit is the default. It requires the Windows NetSecurity module. It does not change policy, install App Control tags or treat recorded traffic as trusted.

## Automatic machine audit

The service's network group starts one read-only policy audit after 45 seconds and repeats it every five minutes. It covers the machine across sessions, including when no dashboard is open. The embedded audit resource cannot deploy firewall rules or application tags. The Ops dashboard and ops_metrics.json show the current snapshot. The journal receives outbound_policy_audit when the result or policy digest changes. An unavailable or stale audit does not imply protection.

In Audit, a machine installation of Chrome, Edge or Firefox can supply a preview candidate if its protected Program Files location, owner, ACLs, signature, publisher and product metadata check out. Per-user installs do not qualify. The audit only proposes the path. It does not assert a deployed browser tag. The separate standalone command-line workflow still requires independently provisioned tags and an explicit review. An automatic preview digest cannot authorize its discovered path permissions.

The preview reads active resolver candidates and checks Windows Time's configured peer. For NTP with time.windows.com it intersects the current DNS answers with the built-in candidate set (20.101.57.9 and 104.40.149.189). This set is limited, not a global list of Microsoft servers. A regional change, domain time or a custom source can leave this field unresolved. Supply reviewed addresses for a manual preview. No network settings are changed.

## Review

Run from the checkout using a local 64-bit console. Use only independently approved addresses. This example uses documentation addresses and will not provide working DNS or NTP.

```powershell
$review = .\tools\OutboundPolicy.ps1 -Mode Audit -Preset Balanced -DnsServers 192.0.2.1 -TimeServers 192.0.2.2 -AuditHtml .\review.html
$review.Blockers
$review.Plan
$review.RequiredTags
```

The report contains local network information. Keep it private. The TCP table does not identify a service inside a shared host, the initiator, the remote hostname, short-lived flows or UDP destinations. Review each proposed permission and the existing allows and blocks separately. The review digest covers the proposed rules, selected existing filter fields and effective profiles. It is a change check, not an authorization credential.

## Permission model

- Balanced permits web TCP 80/443 for the pre-provisioned Gnyida.Browser tag. Strict omits that broad web grant. Both allow DHCP, IPv6 neighbor/router discovery, service-scoped DNS and time. Isolation supplies no allow rules.
- Optional UpdateServers limits wuauserv, BITS and DoSvc to specified IPs on TCP 80/443. PushServers limits WpnService to TCP 443. These permissions do not prove which content is transferred. A CDN address can be shared or change. No domain filters or automatic IP learning are used.
- CommunicationServers and DevelopmentServers require Gnyida.Communication and Gnyida.Development respectively and permit TCP 443 only. VpnServers requires Gnyida.VPN and exact endpoints and supports VpnProtocol and VpnPort. The tool does not start, install or control any VPN. Validate DNS, routes and tunnel behavior separately.
- Deploy App Control identity tags independently with trusted signed file publisher, file identity and version constraints. Verify the actual tagged processes and helper executables. VerifiedTags is an administrator attestation, not automatic detection. A signed executable or path alone cannot create a permission. Missing tags can leave apps offline.
- There is no generic grant for services.exe, svchost.exe, PID 0, scripts or cloud IP ranges. Detection tiers and automated response permissions are unchanged. Each public_tcp_sample is a bounded journal sample, not a firewall decision.

## Deployment and recovery

Trial and Apply are separate explicit operations. Neither runs during service startup or installation. Validate on a disposable Windows machine first. Use a protected checkout, a local administrator console and a separate recovery channel. Avoid remote sessions. Export an independent firewall backup. Review all rules and resolve blockers, then repeat the same arguments with the reviewed ReviewId, VerifiedTags and ReplaceReviewedLocalAllows switch.

Both operations suspend **all reviewed enabled local outbound allow rules**, install the generated permits, set default outbound Block and enable dropped packet logging on Domain, Private and Public. They preserve inbound policy, explicit blocks and IPsec. Rules set by other policy stores can prevent deployment. Subsequent policy changes and new third-party allow rules can alter coverage. This is not a continuous policy lock.

Trial restores after 60 seconds in the same process. Failure during deployment enters the same recovery path. Closing the process forcibly, power loss or a crash can interrupt recovery. Apply persists independently of Gnyida and its uninstaller. Run the same script with -Mode Restore from the local administrator console to restore the saved settings before uninstalling. The HKLM\SOFTWARE\GnyidaOwnerEgress snapshot is retained on recovery conflicts. Review such conflicts manually. No full traffic guarantee is implied by rule readback. Test real DNS, time, updates, application, VPN and recovery paths before trusting a deployment.

## Tests

Run tests/OutboundPolicy.Tests.ps1 in a fresh PowerShell process. It simulates policy and registry operations in memory. It does not exercise native firewall writes.
