# Automatic YARA-X inspection

Clean installs and upgrades download the pinned Windows x64 [YARA-X engine](https://github.com/VirusTotal/yara-x) and current [Elastic](https://github.com/elastic/protections-artifacts) and [YARA Forge Core](https://github.com/YARAHQ/yara-forge) rules. Their respective licenses apply. Setup installs them under the protected Yara subdirectory of Gnyida. There is no PowerShell setup step, sign-in requirement or separate scheduled task. Uninstall removes these managed files.

The service checks update state one minute after startup and then hourly. Each bundle is refreshed after 24 hours, including missed updates after downtime. The pinned engine is downloaded again if missing or damaged. A new engine version requires a Gnyida release. Update failures are logged and retried after 30 minutes. Setup can finish offline with reduced coverage. Failed downloads never count as a clean scan. Look for the YARA-X provisioning result in setup logs and bundle activation or rejection in service logs.

Updates use GitHub HTTPS metadata, a pinned engine archive and executable SHA-256, Forge release SHA-256 and Elastic Git blob IDs against the selected commit. These checks rely on the upstream maintainers and GitHub. They do not independently authenticate authorship. Updates download no scan targets and send no target contents to the rule providers. Each set must compile and match a harmless probe before its active pointer changes. A distinct previous bundle remains available for rollback. The service rechecks the engine and bundle hashes before invocation and tests the active selection every five minutes. It falls back to the previous pointer on a failed probe, then tries the other source.

Both sources stay current. The scanner uses one verified set at a time. Inactive real-time protection or passive Defender mode prefers Forge. Active or unknown status prefers Elastic. Gnyida reads Defender status through WMI without changing it.

## New files and downloads

The resident service watches local fixed drives for new files and rename destinations. A worker checks size and last-write time at least three seconds apart. Further changes reset the wait. Common temporary download names such as .crdownload, .part and .partial are ignored until a final rename. A quiet interval cannot prove a download is finished. A paused writer can resume later. A write to an existing file after its arrival scan does not start another scan.

Arrival scans use the same verified rules and single scanner as process starts and manual scans. They skip reparse points, offline files, Gnyida directories, Windows servicing and driver staging paths, protected games and runtime redistributables. The worker opens files read-only with write and delete sharing, disables memory mapping in YARA-X and discards results if a pending file changes. It retries failed reads up to four times. It accepts up to 1,024 pending paths, limits arrival launches to two per second, and rests at least as long as each scan takes. Large bursts may delay scans or drop events. Subscription failures and queue losses appear in the service logs. No catch-up volume walk runs.

Look for **YARA-X arrival** in service logs. Arrival findings are Tier2 LogOnly. They never enter correlation, scoring, reputation checks or automatic response. The scan does not block execution. A file can run before inspection completes.

## Other scan entry points

Manual dashboard scans sample up to 128 distinct paths from existing staging and running-process checks within 60 seconds. Process starts use an independent queue of 32 entries after existing exclusions. A single worker scans local fixed-drive files up to 256 MiB, with an eight-second engine timeout and a twelve-second process deadline. Overflow, exclusions, changing files and unavailable providers reduce coverage. Check service logs and manual scan statistics YaraAvailable, YaraScanned and YaraErrors. Zero matches cannot establish that all files were inspected. Matches appear in service logs and manual scan findings as Tier2 LogOnly. They cannot change scoring, containment or quarantine.

`tools/Update-Yara.ps1` is the legacy 4.4.8 administrator tool. Nothing calls it; setup and the service manage YARA-X now. Administrators who separately provisioned 4.4.8 may still have the old Gnyida YARA Elastic and Gnyida YARA Forge scheduled tasks and a separate GnyidaYara directory in Program Files. Setup leaves those independent resources untouched. They are unnecessary for the managed installation and may be retired separately.
