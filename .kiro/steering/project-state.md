---
inclusion: always
---

# Gnyida - Current Project State and Pre-Change Checklist

## Read history before acting (mandatory)

`docs/CHANGELOG.md` is the record of what was added, integrated, retired and why. It holds the full
history (about 11,800 lines) and is too large to load whole, so **search it** before you:

- treat a missing file, project, script, CI step or feature as a bug or an accident;
- restore, re-add or re-wire anything that is absent;
- remove, rename or "clean up" a component, setting or rule;
- propose a fix that changes behavior described in an earlier release.

How: grep `docs/CHANGELOG.md` (and `docs/*.md`) for the component name, then read the matching
version sections. If the changelog says something was integrated, retired or moved, follow that.
If history does not explain it, ask the owner - do not offer "restore it" as a default option.

## Current architecture facts (do not re-litigate)

- **NanoAV is integrated into Gnyida.Core (3.4.5).** There is no separate NanoAV runtime, module
  build or installer step. `installer/retire-nanoav.ps1` and its CI migration smoke were removed on
  purpose. The standalone source folder `modules/NanoAV` was removed in 3.7.0 and must not be recreated
  (its verification script was removed with it).
- **GVPN is a separate project (3.6.8)** in `D:\Gorstak\GVPN` with its own repo, versioning and
  installer. Gnyida does not build, bundle, install, start or control any VPN and has no VPN
  response action. `ResponseAction.VpnShieldUp` is an `[Obsolete]` numeric slot kept only for
  serialized-log stability. Gnyida must coexist with any VPN client via `VpnTunnelClassifier`
  and `VpnTunnelLeakMonitor` (observe-only). Never trust a VPN client's log (user-writable).
- **`Network Tamper: Local MitM Chain` is a LogOnly report**, pinned by
  `ResponsePolicy.IsReportOnlyNetworkTamper`.
- **The 2026-12-26 rollback (`46a3e55`) was deliberate.** The owner reset 4.4.4 back to 4.2.2 and
  rebuilt 4.2.3 onward. The GFocus default-deny firewall was removed on purpose: it was trivially
  bypassed and caused problems. Do not restore it; the outbound design is the Internet modes in
  `docs/OutboundPolicy.md`. The abandoned line's notes are a record under 4.2.3 in the changelog.
- **Documentation layout.** `docs/` is intentionally a few files that contain everything:
  `CHANGELOG.md` (full history plus release/audit/incident records), `design.md` (Design,
  Requirements, Threat model, reference notes, with a corrections list at the top),
  `constraints.md` (rules, known deviations, full historical constraints), `CAPABILITY_MATRIX.md`,
  `INVESTIGATION.md`, `OutboundPolicy.md`, `YARA.md`. Do not add per-release or per-audit files.
- **Known gaps, not features:** `MlThreatScorer` is compiled but not wired; ContextBus signals have
  no subscribers except `VoipSessionMonitor`; only direct socket-shell proof bypasses the kill
  budget (the 2.1.8 chain-confirmed bypass is gone, reason unrecorded). See the corrections list
  at the top of `docs/design.md` before relying on older design text.

## Scope discipline

- Change only what the task needs. Do not edit unrelated files to "tidy up".
- A CI/build failure in a file you did not touch is still worth fixing, but say it was pre-existing
  and check history for that file first.
- When a doc, steering file or changelog entry describes a component you change, update it in the
  same change.

## Build, test and release (Windows)

- Build: `installer\build.bat` (delegates to `installer/build.ps1`). If PowerShell scripts are
  blocked by Group Policy, the owner must allow them; do not work around the policy silently.
- CI builds with `-warnaserror`, including tests. Nullable warnings (CS86xx) fail CI - keep test
  code nullable-clean too.
- If a `.csproj` is empty ("Root element is missing"), restore it with
  `git checkout -- <file>` and stop build servers (`dotnet build-server shutdown`) before rebuilding.
- Versioning: one patch per release (`workflow.md`). If `version.txt` is already at the target
  version and the installer was built, do **not** run `installer/release.ps1` (it bumps again);
  publish with `D:\Gorstak\push.ps1 -ProjectFilter gnyida`.
- Every release needs a `docs/CHANGELOG.md` section whose heading matches the released version.
- Never claim "built", "tests pass" or "verified" unless you ran it and saw the result. If you could
  not run it, say so plainly.
