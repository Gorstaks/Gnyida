# Outbound policy review

In public_tcp_sample, SocketModuleMatch means the Windows TCP owner module name matched a service hosted by the same live process. The lookup checks both endpoints and the PID, then rechecks process creation time. SingleHosted and SharedHost describe possible services only. Unknown includes unavailable inventory and exited processes. A module match cannot establish connection direction or intent. Only sampled established TCP connections are covered.

The Windows PowerShell 5.1 tool in tools/OutboundPolicy.ps1 is a standalone administrator operation. Audit is the default. It requires the Windows NetSecurity module. It does not change policy, install App Control tags or treat recorded traffic as trusted.

## Automatic machine audit

The service's network group starts one read-only policy audit after 45 seconds and repeats it every 15 minutes. It covers the machine across sessions, including when no dashboard is open. The embedded audit resource cannot deploy firewall rules or application tags. The Ops dashboard and ops_metrics.json show the current snapshot. The journal receives outbound_policy_audit when the result or policy digest changes. An unavailable or stale audit does not imply protection.

In Audit, a machine installation of Chrome, Edge or Firefox can supply a preview candidate if its protected Program Files location, owner, ACLs, signature, publisher and product metadata check out. Per-user installs do not qualify. The audit only proposes the path. It does not assert a deployed browser tag. The separate live workflow still requires independently provisioned tags and an explicit review. An automatic preview digest cannot authorize its discovered path permissions.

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
