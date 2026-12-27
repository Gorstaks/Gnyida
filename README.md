# Gnyida

Gnyida is a user-mode endpoint detection and response tool for Windows 10 and 11 x64 with .NET Framework 4.8. The service monitors system activity and performs authorized responses. The tray Agent shows sensor health, evidence and recovery controls.

**Current version** [version.txt](version.txt) · [Downloads and checksums](https://github.com/Gorstaks/Gnyida/releases) · [Signing policy](SIGNING.md)

## Start here

1. Test the installer on a disposable machine. Verify the download against the release checksums and review the signing status. Password rotation and script lockdown are optional and can disrupt existing software.
2. Open **Tools → Diagnostics** to check actual collection and loss counters. Review Activity for process timelines, evidence and recorded response outcomes.
3. Enable daily document copies only if wanted. The local vault stops after seven versions. Keep independent offline backups.

## Documentation

| Guide | What it covers |
| --- | --- |
| [Investigation and recovery](docs/INVESTIGATION.md) | Dashboard, DNS repair, document versions, portable inventory and validation |
| [Capabilities](docs/CAPABILITY_MATRIX.md) | What each protection can observe and enforce |
| [Threat model](docs/THREAT_MODEL.md) | Trust boundaries, privacy, failure modes and residual risks |
| [Engineering constraints](docs/constraints.md) | Architecture, response rules and testing requirements |
| [Changelog](docs/CHANGELOG.md) | Release history |

## Build and release

Use Windows, the .NET 10 SDK and PowerShell. Run `dotnet build Gnyida.sln -c Release -warnaserror` and `dotnet test tests/Gnyida.Tests -c Release --no-build`. Installer builds also need Inno Setup 7. Use `installer/release.ps1 -DryRun` to preview the next version.

A push to main runs Build & Test. Successful checks trigger the Release workflow for an unpublished version. It builds the installer, checks the shipping payloads with Defender and verifies published checksums.

## Legal Disclaimer

**Gnyida is provided for defensive, educational, and research purposes only.**

By installing or using this software you agree to the following:

1. You will only run Gnyida on systems you own or have explicit written authorisation to monitor.
2. You will not use Gnyida to monitor, surveil, or collect data on any person without their knowledge and consent where required by applicable law.
3. The authors and contributors accept no liability for damages, data loss, system instability, false positives, missed detections, or any other harm arising from the use or inability to use this software.
4. Gnyida actively kills processes and modifies host security policy. **Test in a non-production environment before deploying broadly.**
5. This software is provided **"as is"**, without warranty of any kind, express or implied.

Use responsibly and in compliance with all applicable local, national, and international laws. Released under the MIT License - see [LICENSE](LICENSE).
