# Investigating local activity

## Dashboard

Open Activity and select Refresh snapshot to read up to 200 persisted events from the current log or any of five previous rotations. Each read is limited to the last 4 MiB per log. The selection stays frozen until refreshed. Select a group and use Filter timeline on a process, or All records to restore chronological order. Expand evidence to inspect file paths, network destinations, persistence observations and response effects when present. Save private JSON exports the group's original records. Keep exports private because evidence can include sensitive values.

Grouping uses a five-minute window, positive process IDs, process names when available and reported parent IDs. Conflicting process creation times split records even when the name matches. PID reuse, missing parents, incomplete history and delayed records can split or combine activity. A verified receipt only confirms its requested action. Independently review affected accounts and persistence before concluding an incident is resolved.

**Tools → Diagnostics** shows collection checks and changes in queue drops, native ETW losses, dispatch drops and callback failures. The first reading and counter resets show totals. Missing counters are unknown. The existing queue P95 and correlation P50 reflect different pipeline stages. The Activity list redraws at most five times per second during WebSocket bursts.

## Scheduled copies in the Agent

Open **Tools → Diagnostics** and choose Copy now or Enable daily copies. Enabling starts a copy immediately. The Agent checks every 15 minutes while running and copies again once the latest version is at least 24 hours old. Turn off disables future scheduled copies and retains previous ones. A full vault stops new copies without deleting old versions. Keep the original file names when moving older versions to independent storage.

The source is the current user's local Documents directory. Supported extensions match the portable tool below. Linked children are skipped and a linked source directory is refused. Each version holds up to 2,000 files and 64 MiB of document data. A failed copy can leave a temporary file. The seven-version vault is %LOCALAPPDATA%\\GnyidaDocumentVersions, outside the installer cleanup directories. Each record uses Windows DPAPI for the current user. This does not prevent deletion by malware running under that account. Loss of profile keys can make these files unrecoverable.

Choose a version predating the incident and select Recover to new folder. The Agent checks all records and the final count before recovering plaintext into a new Review folder inside the vault. Recovery requires free space beyond the vault limit. An interrupted restore can leave partial files. Verify contents before use. The portable ZIP workflow below is separate.

**Tools → Diagnostics** also displays counts from the service's existing automatic process, path, relationship and destination learning. The portable inventory adds a point-in-time comparison for services, startup items, applications and tasks.

## Portable inventory and machine baseline

Copy tools/FieldAudit.ps1 to the Windows host. Run it from Windows PowerShell as the same user for both captures. No installation or Gnyida service is required.

```powershell
.\FieldAudit.ps1
.\FieldAudit.ps1 -Save .\reference.csv
.\FieldAudit.ps1 -Baseline .\reference.csv -Save .\review.csv
```

An explicit save writes a new file. Compare against a reviewed reference captured during representative use. Differences are local Tier2 LogOnly observations and never grant trust. Process relationships and established TCP endpoints are transient. Missing permissions can limit inventory. Treat the CSV as sensitive, untrusted text because command arguments and application names can contain secrets or spreadsheet formulas.

## Opt-in document versions

Run tools/DocumentRecovery.ps1 as the document owner. Create a private vault on separate storage first. Each backup captures the chosen folder recursively into a new unencrypted ZIP. Supported extensions are doc, docx, xls, xlsx, ppt, pptx, odt, ods, pdf, txt, rtf, csv and md. Links are refused. Run again for each version.

```powershell
$copy = .\tools\DocumentRecovery.ps1 -Folder "$HOME\Documents" -Vault E:\Vault -QuotaMiB 4096 -RetentionDays 30
$copy | Format-List
```

Keep the archive name and SHA256 receipt separately in trusted storage. Disconnect or independently protect the vault. The quota counts existing Gnyida ZIPs plus the incoming uncompressed documents and checks final size. ReviewForExpiry lists older versions for manual review. No automatic pruning, scheduled backup, encryption or protection against a compromised account is provided. Live copies can miss concurrent edits. Retain independent backups.

```powershell
$check = @{ Archive=$copy.Archive; Sha256=$copy.SHA256; QuotaMiB=4096 }
.\tools\DocumentRecovery.ps1 @check
.\tools\DocumentRecovery.ps1 @check -RestoreTo "$HOME\Recovered-review"
```

For incident review add -IncidentUtc with the first observed UTC timestamp to both commands. This excludes archives modified at or after the cutoff. Filesystem times are hints. Only restore trusted snapshots on a clean host into a new private directory. Inspect recovered files before use. A failed extraction may leave partial output.

## Validation

From the repository root run tests/FieldTools.Tests.ps1, tools/validation/CheckDocs.ps1 and `node --test tests/dashboard-response.test.cjs`. Build Gnyida.sln in Release before running the quality script.

```powershell
.\tools\validation\Quality.ps1 -OutputDirectory .\TestResults\First
.\tools\validation\Quality.ps1 -Previous .\TestResults\First -OutputDirectory .\TestResults\Next
```

CI publishes correlation-quality with full replay reports and summary.json. Compare only identical fixtures. ChangedSteps lists zero-based score or decision differences. The synthetic desktop case expects zero composites and the synthetic multi-signal case expects one. Both exercise offline correlation only. Wall time includes process startup. CPU and peak memory are sampled every 20 ms. These measurements do not establish live detection latency, application compatibility or a real-world false-positive rate. Windows CI separately runs AdvancedResponseEngineTests for Tier2 enforcement.

## DNS repair

Open Scan, inspect resolver settings and check which adapter is affected. An administrator can approve a supported resolver profile. The service records the prior state and can reapply that approved policy on eligible unmanaged adapters if configuration drifts. Review the result after refresh. A verified change checks local resolver configuration and cache flushing. Restore returns to the saved settings and revokes that policy. Managed, VPN and unresolved transaction cases require separate review.

## Release checks

Build & Test runs the Windows suite, native fixtures, portable tests, Defender and separate clean-install and upgrade jobs on GitHub-hosted Windows. The installer jobs check file versions, both services, uninstall and survival of a marker in the document vault. They do not exercise reboot or interactive desktop behavior. Review each run before drawing conclusions. The release workflow checks Defender acceptance of the final payloads and verifies downloaded release assets.
