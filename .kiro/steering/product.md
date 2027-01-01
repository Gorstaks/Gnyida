---
inclusion: always
---

# Gnyida - Product Overview

Gnyida is a userland-only defensive IDS/EDR for monitoring Windows systems.
Focus: transparency, safety, real-world threat detection, and blue-team education.

- **Platform:** .NET Framework 4.8, Windows only (`net48-windows`), win-x64.
- **Two-process model:** `Gnyida.Service.exe` (Session 0, SYSTEM - the authority for
  detection/response) and `Gnyida.Agent.exe` (user session - tray, hooks, UI).
- **Designed for:** personal system visibility, blue-team education/research, real-world
  detection of malware, ransomware, C2 beacons, and post-exploitation activity.
- **Not designed for:** offensive/red-team tooling, evasion/stealth monitoring, or
  managed enterprise fleet deployment (no kernel/PPL component).

## Authoritative requirements

The full functional and non-functional requirements live in the **Requirements** section of
`docs/design.md` (restored in 4.6.1; as of 4.2.9, with later changes in `docs/CHANGELOG.md`).
When implementing or reviewing changes, read that section and honor it (detection tiers,
response contracts, logging, explainability, plugin/IPC/ops-metrics surfaces, posture rules).
It is referenced, not auto-included: `architecture.md` loads `docs/design.md` when relevant.
