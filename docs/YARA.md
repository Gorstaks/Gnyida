# Optional YARA-X inspection

Run the following from the repository root in 64-bit Windows PowerShell. Validation downloads the pinned Windows x64 YARA-X 1.25.0 engine and current source rules to a temporary directory, compiles them and checks a harmless probe. It does not activate scanning.

```powershell
.\tools\Update-Yara.ps1 -Source Elastic -ValidateOnly
.\tools\Update-Yara.ps1 -Source Forge -ValidateOnly
```

Review the applicable [Elastic](https://github.com/elastic/protections-artifacts) and [Forge](https://github.com/YARAHQ/yara-forge) licenses before use. The installer distributes neither the engine nor the rules. Administrators who accept the source and its terms can run either command elevated without `-ValidateOnly` to deploy it. Add `-ScheduleDaily` to install a visible Task Scheduler entry for that source. This copies the updater into Program Files and runs it elevated as the installing administrator while signed in, with missed starts enabled. Elastic runs at 04:00 and Forge at 04:30 local time. No task is required for manual updates.

The trust boundary includes the administrator, Windows Program Files ACLs, GitHub HTTPS metadata and upstream maintainers. Keep `%ProgramFiles%\GnyidaYara` administrator-writable only. The updater verifies pinned engine archive and executable SHA-256 values, Forge release SHA-256 or Elastic Git blob IDs against the selected commit. These are integrity checks, not independent signatures on rule authorship. Updates require complete archives and a successful probe. A SHA-256 pointer is replaced only after validation. The service rechecks the engine and compiled bundle before each invocation. It polls every five minutes after a 15-second startup delay. It falls back to the previous pointer on a failed probe, then tries the other source. To roll back manually, disable the update task and rename the affected .current file out of the way. A failed runtime scan is logged and never authorizes a response.

Defender status is read through WMI. Inactive real-time protection or passive mode prefers Forge. Active or unknown status prefers Elastic. Gnyida never starts, stops or reconfigures Defender through this feature.

Manual dashboard scans sample up to 128 distinct paths from the existing staging and running-process checks within 60 seconds. Process starts use an independent queue of 32 entries after existing exclusions. A single worker scans local fixed-drive files up to 256 MiB, with an eight-second engine timeout and a twelve-second process deadline. Overflow, exclusions, changing files and unavailable providers reduce coverage. Check service logs and manual scan result statistics YaraAvailable, YaraScanned and YaraErrors. Zero matches cannot establish that all files were inspected. Matches appear in service logs and, for manual scans, in scan findings. No score, containment or quarantine action is derived from these indicators.

Provisioning is independent of the Gnyida installer. To retire it, remove any scheduled tasks named Gnyida YARA Elastic or Gnyida YARA Forge in Task Scheduler, then retire the dedicated GnyidaYara directory. The service stops using missing bundles and clears its selection on refresh.
