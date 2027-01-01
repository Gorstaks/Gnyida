# Investigation and recovery

## Find out what happened

1. Open **Activity → Incident review**. Select the current log or a previous rotation, then **Refresh snapshot**. The view stays frozen until you refresh.
2. Select a group. Expand the process tree, filter by process or choose **All records** to see the sequence. Open **Evidence and effects** for paths, destinations and response details.
3. Check what succeeded. A verified exit confirms the requested process stopped. It cannot tell you whether files were copied or a password was stolen. Review affected accounts and startup entries separately.
4. Use **Save private JSON** only if you need the original records. Store the file privately and redact sensitive fields before sharing.

Each snapshot uses up to 200 events from the last 4 MiB of each selected log. Five previous rotations are available when present. Groups cover up to five minutes. Conflicting creation times separate process lifetimes, but missing data can make the tree wrong.

## Check for missing evidence

Open **Tools → Diagnostics**. Check collection status, queue drops, native ETW losses, dispatch drops and callback failures. The first reading and resets show totals. Later readings show increases. Unknown means the counter was unavailable. A live worker can still have a stalled collector.

Learned counts tell you how many process names, paths, parent relationships and destinations the service has observed. They do not measure how many items are safe.

## Recover documents

**You need a copy made before the damage.** The Agent cannot reconstruct earlier versions after the fact. Keep independent backups disconnected or otherwise protected from the Windows account.

| | Agent copies | Portable ZIP |
| --- | --- | --- |
| Source | Current user's local Documents folder | Folder you select |
| Schedule | Off initially. Copy once or enable daily copies. | Manual |
| Storage | Current-user encrypted files under `%LOCALAPPDATA%\GnyidaDocumentVersions` | Unencrypted ZIP in an existing vault you select |
| Limits | Seven versions. Each holds up to 2,000 files and 64 MiB of document data. | User-selected quota. Expired versions are listed for manual review. |
| Restore | New plaintext review folder in the vault | A new directory specified by you |

Both tools support DOC, DOCX, XLS, XLSX, PPT, PPTX, ODT, ODS, PDF, TXT, RTF, CSV and MD. Neither makes a consistent snapshot of a whole disk. Changes during a copy may be missed. The Agent skips linked children. The ZIP tool refuses links.

### Using the dashboard

Go to **Tools → Diagnostics → Document recovery**. Choose **Copy now** for one copy or **Enable daily copies** to start immediately. While running, the Agent checks every 15 minutes whether the newest version is at least 24 hours old. After a failed copy it waits an hour before trying again. **Turn off** retains existing copies.

If all seven slots are occupied, new copies stop. Move older versions to independent storage without renaming them. To recover an archived version, put the original file back in the vault with its original name and use the same Windows profile. Password resets or loss of profile keys can make it unreadable.

Select a version from before the suspected incident and choose **Recover to new folder**. Check the reported folder and inspect the files on a clean system before using them. Recovery needs additional space. Interrupted extraction can leave partial files. The vault and recovered plaintext survive normal uninstall.

### Using the portable tools

Download the diagnostics ZIP from the release and extract it. Run Windows PowerShell in its extracted directory. The scripts also live in the source repository's `tools` folder. Use the account that owns the documents.

Create a private folder on separate storage first. Replace the sample paths below.

```powershell
$copy = .\DocumentRecovery.ps1 -Folder "$HOME\Documents" -Vault E:\Vault -QuotaMiB 4096 -RetentionDays 30
$copy | Format-List
```

Save the archive path and SHA-256 separately. The quota counts existing Gnyida ZIPs plus incoming uncompressed data and checks final size. Nothing is pruned automatically. Preview first, then restore to a directory that does not exist.

```powershell
$check = @{ Archive=$copy.Archive; Sha256=$copy.SHA256; QuotaMiB=4096 }
.\DocumentRecovery.ps1 @check
.\DocumentRecovery.ps1 @check -RestoreTo "$HOME\Recovered-review"
```

In a later session, replace the two `$copy` properties with the saved path and digest. Adding `-IncidentUtc` with a UTC timestamp excludes archives modified at or after that point. Treat timestamps as hints.

## Check a PC without installing Gnyida

From the extracted diagnostics directory, run the following commands as the same user. The first lists inventory. The second saves a reference. Run the third later.

```powershell
.\FieldAudit.ps1
.\FieldAudit.ps1 -Save .\reference.csv
.\FieldAudit.ps1 -Baseline .\reference.csv -Save .\review.csv
```

The comparison covers installed applications, processes, established TCP connections, services, startup commands and scheduled tasks. It does not scan for malware or change policy. A difference may be normal. Missing permissions can hide items. Review command lines as untrusted text and keep CSV files private.

## DNS repair

Open **Tools → DNS setup**, choose **Inspect DNS** for the affected adapter and confirm the intended resolver profile with an administrator. The service records the prior state before applying an approved profile. Refresh to check the result. The service can reapply that selection after drift on supported, unmanaged adapters. Restore uses the saved settings and revokes that policy. Managed adapters, VPNs and unresolved transactions need separate review.
