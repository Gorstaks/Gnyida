# Gnyida

Userland endpoint detection and response (EDR) for Windows. Gnyida runs entirely in
user mode â€” no kernel driver, no rootkit â€” yet fuses real-time telemetry from eleven ETW
providers (process, image load, file, registry, DNS, network, PowerShell script-block,
firewall, task scheduler, WMI activity, and the Microsoft Threat-Intelligence provider)
with behavioral rules, weighted multi-signal correlation, and offline ML scoring for PE,
URL, and command-line artifacts. It maps detections to MITRE ATT&CK and terminates a
process tree when an authorized high-confidence Tier1 detection identifies a kill-grade
attack. Tier2 indicators remain log-only; correlation supplies additional context.

Detection coverage spans process injection and evasion (including ETW-TI call-stack
analysis of unbacked return frames), credential theft, C2 and beaconing, ransomware I/O,
living-off-the-land binaries, WMI persistence, and local-network man-in-the-middle. The
correlation engine is explainable: every composite emits the score breakdown and the
ATT&CK techniques that fired.

Gnyida is online-capable. The Service performs bounded HTTPS hash reputation checks; it does not upload files or restore outbound threat reporting. Inbound-only program rules cover Service, Agent and Guard (Guard shares the Service executable), preserve loopback, and are mirrored into supported local Group Policy. Old outbound self-blocks are retired; other outbound policy is preserved. New/re-enabled unapproved inbound exceptions are disabled again; domain conflicts remain visible. The authenticated local dashboard remains available, and privileged work stays in the installed service.

[NanoAV coverage is integrated into Gnyida](docs/NANOAV.md): scanning, reputation and socket-shell behavior use Gnyida's policy/audit pipeline. The old independent executable is retired during upgrade; original source and recovery data are preserved. Single decisive Tier1 behavior responds immediately; weak hints never become kill authority merely by accumulating a score.

**Platform:** Windows 10/11 x64 - .NET Framework 4.8
**Version:** 4.3.7 (single source of truth: `version.txt`)

[GFocus](docs/GFocus.md) is always on: all inbound and outbound traffic is blocked except loopback, the allowlist (by default `gnyida`, `dhcp`, `dns`, `ncsi` and `store`), admitted programs, their live descendants and learned endpoints. Foreground windows qualify immediately. Other exposed windows qualify after three seconds. Edit the allowlist on the dashboard **Firewall** page. Windows Firewall rules from other sources are removed, and uninstall resets Windows Firewall to its defaults. Windows Update, remote desktop and VPNs stay blocked unless you allow them.

3.4.5 integrates NanoAV coverage, fixes heuristic certificate removal, separates privacy observations from terminal behavior, and corrects inbound-only firewall policy. Approved DNS policy can reconcile automatically; IPsec/DNS/route configuration changes are monitored. See the [release scope](docs/RELEASE_3.4.5.md) and [red/blue review](docs/AUDIT_3.4.5.md).

Gnyida targets standalone userland endpoint protection; another antivirus is optional.
Current standalone antivirus gaps, implemented mechanisms and validation limits are listed
in the [capability matrix](docs/CAPABILITY_MATRIX.md). This release does not establish full
Defender or commercial-product parity.

Public PoC metadata and actively exploited vulnerability triage:
[offline exploit intelligence](tools/exploit-intelligence/README.md). This separate
research tool does not grant response authority or establish blocking coverage.

Runtime improvements and validation limits:
[exploit payload protection](docs/EXPLOIT_PAYLOAD_PROTECTION.md).

Automatic online protection:
[ExploitShield companion](tools/Gnyida.ExploitShield/README.md) collects public
exploit metadata every four hours and installs applicable CVE-matched vendor
security fixes through Windows Update. It is separate from the endpoint monitoring
executables; unsupported/no-fix cases remain unresolved. CI checks native task
enrollment and WUA access; actual patch outcomes require target-machine verification.

Optional script blocking:
[Script Kiddie Shield companion](tools/Gnyida.ScriptKiddieShield/README.md) is an
installer option (off by default) that blocks script execution with Safer rules, a
runtime guard and machine-wide PowerShell Constrained Language Mode. It runs as its own
service with its own policy; Gnyida shows its activity as log-only events. Gnyida's
firewall management runs in `Gnyida.PolicyHost.exe`, so it keeps working under that
lockdown.

On-demand investigation reports and hardening status:
[read-only security audit](docs/SECURITY_AUDIT.md).

Credential-read and script telemetry coverage, including explicit limitations:
[2026 attack coverage](docs/ATTACK_COVERAGE_2026.md).

Offline replay, evidence verification,
restore inspection and private exports: [diagnostics](tools/Gnyida.Diagnostics/README.md).

## Legal Disclaimer

**Gnyida is provided for defensive, educational, and research purposes only.**

By installing or using this software you agree to the following:

1. You will only run Gnyida on systems you own or have explicit written authorisation to monitor.
2. You will not use Gnyida to monitor, surveil, or collect data on any person without their knowledge and consent where required by applicable law.
3. The authors and contributors accept no liability for damages, data loss, system instability, false positives, missed detections, or any other harm arising from the use or inability to use this software.
4. Gnyida actively kills processes and modifies host security policy. **Test in a non-production environment before deploying broadly.**
5. This software is provided **"as is"**, without warranty of any kind, express or implied.

Use responsibly and in compliance with all applicable local, national, and international laws. Released under the MIT License - see [LICENSE](LICENSE).

See the [documentation index](docs/README.md) for current guidance, validation limits and historical records.

DNS configuration repair is available from the dashboard Scan page with administrator approval. See [DNS repair and limits](docs/DNS_REPAIR.md) and the [capability matrix](docs/CAPABILITY_MATRIX.md).

3.4.6 maintenance details, provider key setup and compatibility limits: [release notes](docs/RELEASE_3.4.6.md).

## Release and build dependencies

- **Dependencies:** Windows, .NET Framework 4.8 build tools, PowerShell, and Inno Setup 6 for the installer. No reputation-service API key is required to build or release. For remote publishing, use GitHub CLI authenticated with repository contents access, or the GitHub Releases page.
- **Version:** edit `version.txt` only; it is the single source of truth and must remain `MAJOR.MINOR.PATCH`.
- **Publish:** a push to `main` runs Build & Test (`.github/workflows/build.yml`); when it passes, Release (`.github/workflows/release.yml`) builds and publishes the version in `version.txt` unless that release already exists. To publish locally instead, use `.\installer\release.ps1`, then `D:\Gorstak\push.ps1 -ProjectFilter gnyida`.

## Code signing policy

See the [project license](LICENSE). See the [Code signing policy](SIGNING.md) for the proposed signing process, privacy information and removal instructions. No application has been submitted by this workflow. Existing downloads have not been signed through this workflow.
