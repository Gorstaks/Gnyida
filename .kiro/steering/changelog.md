---
inclusion: auto
name: Gnyida Changelog
description: Full Gnyida version history and release notes. Load this when the request involves project history, when a file/feature/module/CI step/monitor is missing, was added, integrated, retired or changed, what shipped in a given version, release notes, or "why did we change X". Load it BEFORE restoring, re-adding or removing any component.
---

# Gnyida - Changelog

The complete, canonical version history and release notes for Gnyida live in
`docs/CHANGELOG.md`. It records what changed in each version (features, monitors, CVE
coverage, behavior/posture changes, integrations, retirements, fixes). Treat it as the source
of truth when answering questions about when or why something changed.

Rules (see also `project-state.md`):

- Before treating anything absent as a bug, search this file for it. Integrations and
  retirements (for example NanoAV integrated in 3.4.5, GVPN split out in 3.6.8) are recorded here.
- Add a section for every release, headed exactly `## [MAJOR.MINOR.PATCH] - YYYY-MM-DD`, newest
  first. Record removals and CI changes as well as features and fixes, and say why.
- The file holds the full history (about 11,800 lines) and is not auto-included: search it
  (`Select-String`, `git grep`) and read the matching sections. Historical release, audit,
  incident and review documents live inside their version as `### Record: <name>` subsections.
  The abandoned 4.2.3-4.4.4 line (rolled back on 2026-12-26; GFocus removed on purpose) is a
  record under 4.2.3.
- Never trim it and never move history into new files. Only level-2 `## [version]` headings
  may start a line with `## `; demote headings inside records.
- Be honest: write what the code does, not what was intended. When an old note turns out to be
  false, add an indented `**Correction (<version> audit):**` line under it instead of editing
  the original text. `tools/validation/CheckDocs.ps1` must pass.
