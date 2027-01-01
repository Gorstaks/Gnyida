# Gnyida

Gnyida watches what programs do on a Windows PC. If it sees behavior that meets its rules for an attack, **it can close a program immediately, without asking you**. It can also quarantine files and change Windows security settings.

That can stop an attack. A mistake can also close a legitimate program, lose unsaved work or break a network connection. **If you just want to run a quick check without changing your PC, use the [portable inventory tool](docs/INVESTIGATION.md#check-a-pc-without-installing-gnyida).**

[Download Gnyida](https://github.com/Gorstaks/Gnyida/releases/latest) · [What it can and cannot stop](docs/CAPABILITY_MATRIX.md) · [What changed](docs/CHANGELOG.md)

## Why a PowerShell command can trigger a warning

Gnyida checks script text as well as running programs. A list of search terms can contain names of attack tools. The tool rules now ignore a standalone assignment of plain, single-quoted strings. Commands mixed with those strings still get checked. An alert naming a tool does not prove that the PC contacted a remote server.

Gnyida also reports new drive letters mapped to folders. Developers use these mappings too. [See the response limits and privacy details](docs/CAPABILITY_MATRIX.md#script-and-device-checks).

## What a sign-in warning means

Gnyida warns about repeated failures from one address and failures spread across several addresses on this PC. It also checks supported Windows OpenSSH, SQL Server and IIS web and FTP logs. The dashboard shows separate IIS web and FTP failure counts for the last 15 minutes. A stale saved password or a misconfigured service can look like an attack.

**Log only** means Gnyida recorded a warning. Distributed and application warnings cannot block anyone. A separate Windows rule may block a public IP after repeated password failures and a successful login for the same user from that IP. This can affect other people behind a shared address.

If the dashboard reports missing logs, check Windows auditing, channel permissions and application logging. Gnyida reports these gaps without changing audit policy. A quiet dashboard cannot confirm that every login was recorded. [See the evidence required and what Windows can miss](docs/CAPABILITY_MATRIX.md#remote-sign-in-evidence).

## What a firewall warning means

Windows may drop traffic to several ports on your PC. Gnyida looks for rapid probes, slower patterns and activity from multiple addresses. The dashboard reports what Windows dropped and warns if the event subscription fails. Authorized inventory tools can trigger the same warnings. [See which events count and where coverage ends](docs/CAPABILITY_MATRIX.md#inbound-firewall-activity).

## What Gnyida can see beyond this PC

Gnyida can flag a local network adapter set to receive extra traffic. A legitimate diagnostic tool can do that too. **A silent listener somewhere else on your network can remain invisible.** Gnyida does not read packet contents for this check.

To spot login failures on other computers, this PC needs to receive their Windows Security events through an existing Windows Event Forwarding setup. Gnyida reads the local collector. It does not connect to those computers or change their settings. A running collector can still have disconnected sources. Check that the subscription actually includes Security events 4625 or 4771. If the dashboard shows **Limited**, check the source status in Event Viewer under Subscriptions.

For forwarded sign-ins, **reviewed** shows separate counts for failed logons (4625) and Kerberos pre-authentication failures (4771) over 15 minutes. **Eligible** counts unique failures that pass the detection filters. Zero eligible failures can mean that records were filtered out. For WEF error 5004, check channel selection and read permissions. [See what was tested](docs/CAPABILITY_MATRIX.md#live-reader-validation).

The Protections page shows **Waiting for data** for optional sources without input and **Limited** when records or adapter checks are incomplete. [See the required events, IIS fields and limits](docs/CAPABILITY_MATRIX.md#additional-coverage-and-blind-spots).

## Before you install

- Gnyida enforces **Always notify** at startup, on registry change notifications and every minute as a fallback. Administrators confirm elevation on the secure desktop and standard users must enter administrator credentials. This overrides other UAC prompt settings. File copies that already have write permission do not trigger a prompt.

- You need Windows 10 or 11, 64-bit, .NET Framework 4.8 and administrator access. The installer adds a background service, a watchdog that restarts it, a tray app and scheduled checks for Windows security fixes.
- Gnyida changes firewall and security policies. That can affect remote access, shared folders and older applications. Test it on a spare PC first. On a work computer, ask the administrator.
- **Leave password rotation and script blocking unchecked unless you understand the consequences.** Rotation temporarily leaves a blank password at startup and can lock you out of encrypted data. Script blocking can break installers and maintenance tools.
- Keep your antivirus and a separate backup. Gnyida can miss attacks. There is no independent evidence here that it can replace your antivirus or recover every encrypted file.
- This build is **unsigned**. Windows may show an unknown publisher warning. See [how to check the download](SIGNING.md).


## Where to look

| I want to… | Open |
| --- | --- |
| See what happened to a program | **Activity → Incident review**. Select a group and expand its evidence. |
| Check whether monitoring is working | **Tools → Diagnostics**. Look for stale sensors and lost events. |
| Make a copy of my documents | **Tools → Diagnostics → Document recovery**. Choose **Copy now** or **Enable daily copies**. |

Copies are off by default. They cover selected file types in Documents. The local vault stops at seven copies and survives uninstall. Anyone controlling your account may be able to delete those copies. Keep another backup away from this PC.

Gnyida can send a file's digital fingerprint to an online lookup service. Local reports can contain private paths, network addresses and command lines. Review them before sharing.

## For technical readers

- [Capabilities and threat model](docs/CAPABILITY_MATRIX.md) covers response authority, data flows, blind spots and test evidence.
- [Investigation and recovery](docs/INVESTIGATION.md) covers daily copies, manual ZIPs, inventory comparisons and DNS repair.
- [Engineering constraints](docs/constraints.md) covers architecture, development rules and validation. The source version is in [version.txt](version.txt).

### Standalone diagnostics

For evidence verification and detection replay without the monitoring service, install the diagnostics tool with Scoop. For full protection, use the [Gnyida installer](https://github.com/Gorstaks/Gnyida/releases/latest) after reading the precautions above. Add the Gorstaks bucket once per Windows account, then run the install command.

**Scoop**

```powershell
scoop bucket add gorstaks https://github.com/Gorstaks/scoop-bucket
scoop install gorstaks/gnyida-diagnostics
```

Update with `scoop update gorstaks/gnyida-diagnostics`.

## Legal disclaimer

Use Gnyida for defensive, educational or research purposes only on systems you own or have explicit written authorization to monitor. Obtain any consent required for monitoring and handling personal information.

Gnyida is provided as is. To the extent permitted by law, the authors and contributors disclaim warranties and liability for harm including missed threats, false alarms, lost data and system disruption. This notice preserves rights that cannot be waived. Read the [installer terms](installer/assets/disclaimer.txt) and [MIT license](LICENSE).
