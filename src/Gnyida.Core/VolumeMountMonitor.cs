using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace Gnyida.Core
{
    /// <summary>
    /// Monitors volume mount/dismount events to detect:
    /// - RAM disk creation (ImDisk, OSFMount, SoftPerfect, Arsenal Image Mounter)
    /// - Persistent memory (PMEM/DAX) volume mounts
    /// - VeraCrypt/encrypted container mounts
    /// - VHD/VHDX mounts not initiated by Explorer/DiskMgmt
    /// - Any new volume appearing after service start
    /// - Attacker fallback drives created after phantom device prevention (auto-dismount)
    ///
    /// Addresses the blind spot where attackers stage payloads on volatile/unmapped
    /// volumes that FileActivityMonitor doesn't cover.
    ///
    /// v1.0.1: New monitor.
    /// v1.0.5: Auto-dismount attacker fallback drives correlated with phantom device blocks.
    ///         Fix SUBST drives invisible to WMI - now enumerated via DriveInfo.GetDrives().
    /// </summary>
    public sealed class VolumeMountMonitor : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly FileActivityMonitor _fileActivityMonitor;
        private readonly PhantomDeviceMonitor? _phantomDeviceMonitor;
        private readonly GnyidaConfig _config;
        private readonly ILogger<VolumeMountMonitor> _logger;

        private readonly HashSet<string> _baselineVolumes = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _baselineDriveLetters = new(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, DateTimeOffset> _alertedVolumes = new();

        private static readonly TimeSpan ScanInterval = TimeSpan.FromSeconds(5);
        private static readonly TimeSpan AlertCooldown = TimeSpan.FromMinutes(10);

        /// <summary>
        /// Grace period after service start during which new volumes are treated as
        /// late-initializing baseline volumes (slow USB mounts, delayed network drives,
        /// volumes whose WMI DeviceId changes during initialization). Volumes appearing
        /// in this window are baselined silently - never treated as attacker fallback.
        /// </summary>
        private static readonly TimeSpan StartupGracePeriod = TimeSpan.FromSeconds(60);

        /// <summary>
        /// Time window after a phantom device block within which new volumes are
        /// treated as attacker fallback staging drives and auto-dismounted.
        /// </summary>
        private static readonly TimeSpan PhantomCorrelationWindow = TimeSpan.FromMinutes(2);

        private DateTimeOffset _startTime;

        // Known RAM disk driver device names and service names
        private static readonly HashSet<string> RamDiskDrivers = new(StringComparer.OrdinalIgnoreCase)
        {
            "imdisk", "osfmount", "intmemdrv", "intmemdisk", "intmemsvc",
            "ramdriv", "ramdisk", "vfdwin", "vfd", "dataram", "softperfect",
            "arsenalimager", "aimdevice", "ramphantom", "primo", "primocache",
            "rstmemdrv", "rstmemdsk"
        };

        // Known PMEM/DAX driver names
        private static readonly HashSet<string> PmemDrivers = new(StringComparer.OrdinalIgnoreCase)
        {
            "pmem", "pmemdrv", "nvdimm", "dax", "stornvme_pmem",
            "winpmem", "pmem_memmap"
        };

        // Known encrypted container volume drivers
        private static readonly HashSet<string> EncryptedContainerDrivers = new(StringComparer.OrdinalIgnoreCase)
        {
            "veracrypt", "truecrypt", "bestcrypt", "diskcryptor",
            "pgpdisk", "jetico", "securstar"
        };

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern bool DefineDosDevice(uint dwFlags, string lpDeviceName, string? lpTargetPath);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern uint QueryDosDevice(string lpDeviceName, char[] lpTargetPath, uint ucchMax);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern bool GetVolumeNameForVolumeMountPoint(string lpszVolumeMountPoint, [Out] System.Text.StringBuilder lpszVolumeName, uint cchBufferLength);

        private const uint DDD_REMOVE_DEFINITION = 0x00000002;
        private const uint DDD_EXACT_MATCH_ON_REMOVE = 0x00000004;

        public VolumeMountMonitor(
            DetectionEngine detectionEngine,
            FileActivityMonitor fileActivityMonitor,
            GnyidaConfig config,
            ILogger<VolumeMountMonitor> logger,
            PhantomDeviceMonitor? phantomDeviceMonitor = null)
        {
            _detectionEngine = detectionEngine;
            _fileActivityMonitor = fileActivityMonitor;
            _config = config;
            _phantomDeviceMonitor = phantomDeviceMonitor;
            _logger = logger;
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[VolumeMountMonitor] Started - scanning for new volume mounts");

            _startTime = DateTimeOffset.UtcNow;

            // The partition type and response policy must both permit a change.
            StripSystemPartitionDriveLetters();

            // Baseline current volumes (both DeviceId and drive letter for stable identification)
            foreach (var vol in GetMountedVolumes())
            {
                _baselineVolumes.Add(vol.DeviceId);
                if (!string.IsNullOrEmpty(vol.DriveLetter))
                    _baselineDriveLetters.Add(vol.DriveLetter!.TrimEnd('\\').ToUpperInvariant());
            }

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(ScanInterval, ct);

                    var currentVolumes = GetMountedVolumes();
                    bool inGracePeriod = DateTimeOffset.UtcNow - _startTime < StartupGracePeriod;

                    foreach (var vol in currentVolumes)
                    {
                        if (_baselineVolumes.Contains(vol.DeviceId)) continue;

                        if (vol.SubstTarget != null)
                        {
                            _baselineVolumes.Add(vol.DeviceId);
                            await ReviewMapping(vol);
                            continue;
                        }

                        if (IsEfiCandidate(vol) && vol.DriveLetter != null &&
                            TryRemoveEfiLetter(vol.DriveLetter.TrimEnd('\\', ':')))
                        {
                            _baselineVolumes.Add(vol.DeviceId);
                            continue;
                        }

                        // Check if this volume's drive letter was already present at startup
                        // (WMI can report different DeviceId strings for the same volume as it
                        // fully initializes - GUID paths resolve late, labels populate late, etc.)
                        var normalizedLetter = vol.DriveLetter?.TrimEnd('\\').ToUpperInvariant();
                        bool driveLetterWasBaselined = !string.IsNullOrEmpty(normalizedLetter) &&
                            _baselineDriveLetters.Contains(normalizedLetter!);

                        // Add to baseline (either way, we've seen it now)
                        _baselineVolumes.Add(vol.DeviceId);
                        if (!string.IsNullOrEmpty(normalizedLetter))
                            _baselineDriveLetters.Add(normalizedLetter!);

                        // During startup grace period OR if the drive letter was already baselined,
                        // this is a late-initializing volume - not attacker-created.
                        if (inGracePeriod || driveLetterWasBaselined) continue;
                        if (_alertedVolumes.TryGetValue(vol.DeviceId, out var lastAlert) &&
                            DateTimeOffset.UtcNow - lastAlert < AlertCooldown) continue;

                        _alertedVolumes[vol.DeviceId] = DateTimeOffset.UtcNow;

                        var classification = ClassifyVolume(vol);

                        // A mapping changed after enumeration. Recheck on the next scan.
                        if (classification == "SUBST") continue;

                        // For non-SUBST suspicious volumes (VHD, RAM disk, encrypted containers):
                        // require phantom device correlation to avoid dismounting legitimate
                        // developer VHDs or VeraCrypt containers.
                        bool isAttackerFallback = _phantomDeviceMonitor != null &&
                            ResponsePolicy.MayPerformInlineHostMutation(_config) &&
                            _phantomDeviceMonitor.HasRecentBlock(PhantomCorrelationWindow) &&
                            !IsLikelyLegitimateVolume(vol, classification);

                        if (isAttackerFallback && !string.IsNullOrEmpty(vol.DriveLetter))
                        {
                            await EmitFallbackDriveDetection(vol, classification);
                            await DismountFallbackDrive(vol);
                            continue; // Don't extend FileActivityMonitor to a dismounted drive
                        }

                        await EmitVolumeDetection(vol, classification);

                        // Dynamically extend FileActivityMonitor coverage to new volume.
                        // v1.3.10: Skip CDRom/ISO-type drives - these are DISM/NTLite WIM mounts.
                        // Adding a FileSystemWatcher on a mounted WIM drive causes Restart Manager
                        // calls on every file event inside the image, which compete with the
                        // servicing tool's write locks and stall operations for minutes.
                        // FileVerdictScanner already excludes CDRom drives (DriveType check) and
                        // the servicing-process guard covers any stragglers.
                        if (!string.IsNullOrEmpty(vol.DriveLetter) &&
                            !string.Equals(classification, "ISO") &&
                            !IsWimMountDrive(vol.DriveLetter!))
                        {
                            _fileActivityMonitor.AddWatchPath(vol.DriveLetter!);
                            _logger.LogInformation(
                                "[VolumeMountMonitor] Extended FileActivityMonitor to new volume: {Drive}",
                                vol.DriveLetter);
                        }
                        else if (!string.IsNullOrEmpty(vol.DriveLetter))
                        {
                            _logger.LogDebug(
                                "[VolumeMountMonitor] Skipped FileActivityMonitor extension for WIM/ISO volume: {Drive} ({Class})",
                                vol.DriveLetter, classification);
                        }
                    }

                    // Cleanup stale alerts
                    var stale = _alertedVolumes
                        .Where(kv => DateTimeOffset.UtcNow - kv.Value > TimeSpan.FromHours(1))
                        .Select(kv => kv.Key).ToList();
                    foreach (var key in stale) _alertedVolumes.TryRemove(key, out _);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[VolumeMountMonitor] Error"); }
            }
        }

        /// <summary>
        /// Dismounts an attacker-created fallback drive. Handles multiple creation methods:
        /// 1. SUBST drives (DefineDosDevice)
        /// 2. VHD/VHDX mounts (diskpart or PowerShell)
        /// 3. ImDisk/RAM drives (imdisk removal)
        /// 4. Generic mounted volumes (mountvol removal)
        /// </summary>
        private async Task DismountFallbackDrive(VolumeInfo vol)
        {
            var driveLetter = vol.DriveLetter!.TrimEnd('\\', ':');
            bool dismounted = false;

            try
            {
                if (!IsSingleDriveLetter(driveLetter) || IsSubstTarget(ReadMapping(driveLetter + ":"))) return;
                dismounted = await DismountVhd(driveLetter);

                if (!dismounted)
                {
                    // Try dismounting as an ISO (virtual CD-ROM)
                    dismounted = await DismountIso(driveLetter);
                }

                if (!dismounted)
                {
                    // Method 3: Remove volume mount point (works for any mounted volume)
                    dismounted = RemoveVolumeMountPoint(driveLetter);
                }

                if (dismounted)
                {
                    _logger.LogWarning(
                        "[VolumeMountMonitor] DISMOUNTED attacker fallback drive {Drive}: (Label='{Label}', FS={FS})",
                        vol.DriveLetter, vol.Label, vol.FileSystem);
                }
                else
                {
                    _logger.LogError(
                        "[VolumeMountMonitor] Failed to dismount suspected fallback drive {Drive}",
                        vol.DriveLetter);
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[VolumeMountMonitor] Error dismounting fallback drive {Drive}", vol.DriveLetter);
            }
        }

        // Match only the current DOS device definition, never a previous mapping in MULTI_SZ.
        internal static bool IsSubstTarget(string? target) =>
            target != null && target.Length >= 7 && target.StartsWith(@"\??\", StringComparison.Ordinal) &&
            IsSingleDriveLetter(target.Substring(4, 1)) && target[5] == ':' && target[6] == '\\' &&
            target.IndexOf('\0') < 0;

        private static string? ReadMapping(string letter)
        {
            var buffer = new char[32768];
            uint count = QueryDosDevice(letter, buffer, (uint)buffer.Length);
            if (count == 0) return null;
            int end = Array.IndexOf(buffer, '\0', 0, (int)count);
            return end < 0 ? null : new string(buffer, 0, end);
        }

        internal static bool MayRemoveMapping(string? observed, string? current) =>
            IsSubstTarget(observed) && string.Equals(observed, current, StringComparison.Ordinal);

        private static bool RemoveMapping(VolumeInfo vol, string letter)
        {
            if (!MayRemoveMapping(vol.SubstTarget, ReadMapping(letter))) return false;
            const uint rawTarget = 1;
            if (!DefineDosDevice(rawTarget | DDD_REMOVE_DEFINITION | DDD_EXACT_MATCH_ON_REMOVE,
                letter, vol.SubstTarget)) return false;
            var after = ReadMapping(letter);
            return after == null ? Marshal.GetLastWin32Error() == 2 :
                !string.Equals(after, vol.SubstTarget, StringComparison.Ordinal);
        }

        private async Task ReviewMapping(VolumeInfo vol)
        {
            if (string.IsNullOrEmpty(vol.DriveLetter) || !IsSingleDriveLetter(vol.DriveLetter)) return;
            var letter = vol.DriveLetter!;
            if (ResponsePolicy.MayPerformInlineHostMutation(_config) &&
                _phantomDeviceMonitor?.HasRecentBlock(PhantomCorrelationWindow) == true)
            {
                await EmitFallbackDriveDetection(vol, "SUBST");
                bool removed = vol.ConsoleSession.HasValue
                    ? WithConsoleToken(vol.ConsoleSession.Value, () => RemoveMapping(vol, letter))
                    : RemoveMapping(vol, letter);
                _logger.LogWarning("[VolumeMountMonitor] SUBST {Letter} after device block. Removal verified: {Removed}", letter, removed);
            }
            else
            {
                await _detectionEngine.EmitAsync(new DetectionEvent
                {
                    RuleName = "Drive letter mapped to a folder",
                    Evidence = $"New SUBST mapping on {letter}",
                    Reasoning = "Folder mappings are common in development. Verify unexpected changes.",
                    Tier = DetectionTier.Tier2Indicator, AuthorizedResponse = ResponseAction.LogOnly,
                    Confidence = 0.40, ProcessName = "SYSTEM", ProcessId = 0
                });
            }
            await ReportSubstCreatorCandidates(letter);
            await ReportSubstPersistence(letter);
        }

        /// <summary>
        /// 3.7.1: observe-only. Reports processes that look like the SUBST creator. It never
        /// terminates anything. Process kill authority needs a Tier1 behavioral terminal through
        /// <see cref="AdvancedResponseEngine"/>; a SUBST mapping can be created by any standard
        /// user, so killing "the creator", its parent, or "recently started" processes would let a
        /// low-privilege user steer SYSTEM into terminating legitimate software.
        /// </summary>
        private async Task ReportSubstCreatorCandidates(string driveLetter)
        {
            var normalizedLetter = driveLetter.TrimEnd('\\', ':').ToUpperInvariant();
            if (!IsSingleDriveLetter(normalizedLetter)) return;
            try
            {
                using var searcher = new ManagementObjectSearcher(
                    "SELECT ProcessId, Name, CommandLine FROM Win32_Process " +
                    "WHERE Name = 'subst.exe' OR Name = 'cmd.exe' OR Name = 'powershell.exe' OR Name = 'pwsh.exe'");
                foreach (ManagementObject proc in searcher.Get())
                {
                    var cmdLine = proc["CommandLine"]?.ToString() ?? "";
                    var pid = Convert.ToInt32(proc["ProcessId"]);
                    var name = proc["Name"]?.ToString() ?? "";
                    if (pid <= 4) continue;
                    bool mentionsDrive = cmdLine.IndexOf("subst", StringComparison.OrdinalIgnoreCase) >= 0 &&
                        cmdLine.IndexOf(normalizedLetter + ":", StringComparison.OrdinalIgnoreCase) >= 0;
                    if (!mentionsDrive) continue;
                    await _detectionEngine.EmitAsync(new DetectionEvent
                    {
                        RuleName = "SUBST Drive Creator Candidate (observe-only)",
                        Evidence = $"Process {name} (PID {pid}) has a command line naming SUBST drive {normalizedLetter}:",
                        Reasoning = "A process command line mentions the SUBST drive that was just dismounted. " +
                                    "A command line is attacker-controlled and any user can run subst, so this is context only and never authorizes a kill.",
                        Confidence = 0.40,
                        Tier = DetectionTier.Tier2Indicator,
                        AuthorizedResponse = ResponseAction.LogOnly,
                        ProcessName = name,
                        ProcessId = pid
                    }).ConfigureAwait(false);
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[VolumeMountMonitor] SUBST creator candidate report failed");
            }
        }

        /// <summary>
        /// 3.7.1: observe-only. Reports HKLM Run/RunOnce values that would recreate the SUBST drive.
        /// It deletes nothing: matching on substrings of user-writable data and deleting would let
        /// a standard user make SYSTEM remove other software's autostart entries.
        /// </summary>
        private async Task ReportSubstPersistence(string driveLetter)
        {
            var normalizedLetter = driveLetter.TrimEnd('\\', ':').ToUpperInvariant();
            if (!IsSingleDriveLetter(normalizedLetter)) return;
            foreach (var path in new[]
            {
                @"Software\Microsoft\Windows\CurrentVersion\Run",
                @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            })
            {
                try
                {
                    using var key = Registry.LocalMachine.OpenSubKey(path, writable: false);
                    if (key == null) continue;
                    foreach (var valueName in key.GetValueNames())
                    {
                        var valueData = key.GetValue(valueName)?.ToString() ?? "";
                        if (valueData.IndexOf("subst", StringComparison.OrdinalIgnoreCase) < 0 ||
                            valueData.IndexOf(normalizedLetter + ":", StringComparison.OrdinalIgnoreCase) < 0)
                            continue;
                        await _detectionEngine.EmitAsync(new DetectionEvent
                        {
                            RuleName = "SUBST Drive Persistence Candidate (observe-only)",
                            Evidence = $"HKLM\\{path}\\{valueName} references SUBST drive {normalizedLetter}:",
                            Reasoning = "An autostart entry recreates a SUBST drive. Reported for review; Gnyida does not delete autostart entries on a substring match.",
                            Confidence = 0.40,
                            Tier = DetectionTier.Tier2Indicator,
                            AuthorizedResponse = ResponseAction.LogOnly,
                            ProcessName = "registry",
                            ProcessId = 0
                        }).ConfigureAwait(false);
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogDebug(ex, "[VolumeMountMonitor] SUBST persistence report failed for {Path}", path);
                }
            }
        }

        private void StripSystemPartitionDriveLetters()
        {
            try
            {
                foreach (var drive in DriveInfo.GetDrives())
                {
                    try
                    {
                        if (!drive.IsReady) continue;

                        var fs = drive.DriveFormat;
                        if (!string.Equals(fs, "FAT32") &&
                            !string.Equals(fs, "FAT"))
                            continue;

                        var letter = drive.Name.TrimEnd('\\'); // e.g. "S:"
                        if (string.IsNullOrEmpty(letter)) continue;

                        var driveLetter = letter.TrimEnd(':');
                        if (driveLetter.Equals("C")) continue;

                        var capacity = drive.TotalSize;
                        var label = drive.VolumeLabel;

                        if (IsEfiPartitionByAttributes(capacity, label))
                        {
                            TryRemoveEfiLetter(driveLetter);
                        }
                    }
                    catch (Exception ex)
                    {
                        _logger.LogDebug(ex, "[VolumeMountMonitor] Failed to inspect drive {Drive} for EFI partition", drive.Name);
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[VolumeMountMonitor] StripSystemPartitionDriveLetters failed");
            }
        }

        internal static bool IsEfiType(string? type) => Guid.TryParse(type, out var guid) &&
            guid == new Guid("c12a7328-f81f-11d2-ba4b-00a0c93ec93b");

        // A FAT label is only a reason to check. Bind removal to a verified partition
        // and its current access path. Never change global automount policy.
        private bool TryRemoveEfiLetter(string letter)
        {
            if (letter.Length != 1 || !IsSingleDriveLetter(letter) ||
                letter.Equals("C", StringComparison.OrdinalIgnoreCase) ||
                Environment.SystemDirectory.StartsWith(letter + ":", StringComparison.OrdinalIgnoreCase) ||
                !ResponsePolicy.MayPerformInlineHostMutation(_config)) return false;
            try
            {
                string path = letter + @":\";
                using var query = new ManagementObjectSearcher(@"root\Microsoft\Windows\Storage",
                    "SELECT * FROM MSFT_Partition");
                using var results = query.Get();
                foreach (ManagementObject partition in results)
                {
                    using (partition)
                    {
                        if (!IsEfiType(partition["GptType"] as string) ||
                            partition["AccessPaths"] is not string[] paths ||
                            !paths.Contains(path, StringComparer.OrdinalIgnoreCase)) continue;
                        using var args = partition.GetMethodParameters("RemoveAccessPath");
                        args["AccessPath"] = path;
                        using var result = partition.InvokeMethod("RemoveAccessPath", args, null);
                        if (result?["ReturnValue"] is not uint status || status != 0) return false;
                        _logger.LogWarning("Removed verified EFI partition access path {Path}", path);
                        return true;
                    }
                }
            }
            catch (Exception ex) { _logger.LogDebug(ex, "Unable to verify or remove EFI access path"); }
            return false;
        }

        private bool IsEfiCandidate(VolumeInfo vol)
        {
            if (string.IsNullOrEmpty(vol.FileSystem)) return false;
            if (!vol.FileSystem!.Equals("FAT32") &&
                !vol.FileSystem.Equals("FAT"))
                return false;

            // We don't have capacity in VolumeInfo from the scan loop - check by label only
            // for runtime detection. EFI partitions have distinctive labels.
            var label = vol.Label ?? "";
            return string.IsNullOrEmpty(label) ||
                   label.Contains("EFI") ||
                   label.Equals("SYSTEM") ||
                   label.Equals("ESP") ||
                   label.Equals("BOOT");
        }

        /// <summary>
        /// Checks if a volume with known attributes looks like an EFI/boot partition.
        /// Requires both label match AND small capacity (&lt;= 300MB) for accuracy.
        /// </summary>
        private static bool IsEfiPartitionByAttributes(long capacity, string label)
        {
            return capacity > 0 && capacity <= 300 * 1024 * 1024 &&
                (string.IsNullOrEmpty(label) ||
                 label.Contains("EFI") ||
                 label.Equals("SYSTEM") ||
                 label.Equals("ESP") ||
                 label.Equals("BOOT"));
        }

        /// <summary>
        /// Determines if a volume is likely legitimate and should NOT be auto-dismounted
        /// even if there's a recent phantom device block. This prevents false positives where
        /// an unrelated network device appearing on LAN causes a legitimate drive (USB stick,
        /// mapped network drive, external HDD) to get nuked.
        ///
        /// Attacker fallback drives are typically: SUBST drives, VHD/VHDX mounts, RAM disks,
        /// or encrypted containers - not standard removable/fixed volumes with NTFS/FAT/exFAT.
        /// </summary>
        private bool IsLikelyLegitimateVolume(VolumeInfo vol, string classification)
        {
            // SUBST drives, RAM disks, encrypted containers, and VHDs are never "likely legitimate"
            // in the context of phantom device correlation
            if (classification.Contains("SUBST") ||
                classification.Contains("RamDisk") ||
                classification.Contains("Encrypted") ||
                classification.Contains("VHD") ||
                classification.Contains("PMEM") ||
                classification.Contains("ISO"))
            {
                return false; // These are suspicious - allow fallback dismount
            }

            // Standard physical volumes (USB drives, external HDDs) with well-known filesystems
            // are very unlikely to be attacker-created fallback drives
            var knownFs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "NTFS", "FAT", "FAT32", "exFAT", "ReFS"
            };

            if (!string.IsNullOrEmpty(vol.FileSystem) && knownFs.Contains(vol.FileSystem!))
            {
                // Has a real filesystem - check if it's also a standard drive type
                if (!string.IsNullOrEmpty(vol.DriveLetter))
                {
                    try
                    {
                        var driveInfo = new DriveInfo(vol.DriveLetter!.TrimEnd('\\'));
                        if (driveInfo.DriveType == DriveType.Removable ||
                            driveInfo.DriveType == DriveType.Fixed ||
                            driveInfo.DriveType == DriveType.Network)
                        {
                            return true; // Standard removable/fixed/network drive - don't dismount
                        }
                    }
                    catch (Exception ex)
                    {
                        // Drive not accessible - fall through to suspicious
                        _logger.LogDebug(ex, "[VolumeMountMonitor] IsLikelyLegitimateVolume failed");
                    }
                }
            }

            return false;
        }

        /// <summary>
        /// Queries WMI Win32_Volume for all currently mounted volumes.
        /// Returns volume info including DeviceId, drive letter, label, and filesystem.
        /// </summary>
        private string GetVolumeGuidPath(string driveName)
        {
            var sb = new System.Text.StringBuilder(64);
            if (GetVolumeNameForVolumeMountPoint(driveName, sb, (uint)sb.Capacity))
            {
                return sb.ToString();
            }
            return driveName;
        }

        /// <summary>
        /// Queries all currently mounted volumes.
        /// Returns volume info including DeviceId, drive letter, label, and filesystem.
        /// </summary>
        private List<VolumeInfo> GetMountedVolumes()
        {
            var volumes = new List<VolumeInfo>();
            var seenDriveLetters = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            try
            {
                foreach (var drive in DriveInfo.GetDrives())
                {
                    try
                    {
                        var driveLetter = drive.Name.TrimEnd('\\'); // e.g. "C:"
                        
                        var target = ReadMapping(driveLetter);
                        bool isSubst = IsSubstTarget(target);

                        string deviceId;
                        string? label = null;
                        string? fileSystem = null;

                        if (isSubst)
                        {
                            deviceId = $"SUBST:{driveLetter}";
                        }
                        else
                        {
                            deviceId = GetVolumeGuidPath(drive.Name);
                            if (drive.IsReady)
                            {
                                label = drive.VolumeLabel;
                                fileSystem = drive.DriveFormat;
                            }
                        }

                        volumes.Add(new VolumeInfo
                        {
                            DeviceId = deviceId,
                            SubstTarget = isSubst ? target : null,
                            DriveLetter = driveLetter,
                            Label = label,
                            FileSystem = fileSystem
                        });

                        if (!string.IsNullOrEmpty(driveLetter))
                            seenDriveLetters.Add(driveLetter);
                    }
                    catch (Exception ex)
                    {
                        _logger.LogDebug(ex, "[VolumeMountMonitor] Failed to query drive info for {Drive}", drive.Name);
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[VolumeMountMonitor] Drive enumeration failed");
            }

            // Check the active console user separately from the service session.
            try
            {
                uint session = WTSGetActiveConsoleSessionId();
                WithConsoleToken(session, () =>
                {
                    for (char c = 'A'; c <= 'Z'; c++)
                    {
                        string letter = c + ":";
                        if (seenDriveLetters.Contains(letter)) continue;
                        string? target = ReadMapping(letter);
                        if (!IsSubstTarget(target)) continue;
                        volumes.Add(new VolumeInfo
                        {
                            DeviceId = $"SUBST:{session}:{letter}", DriveLetter = letter,
                            SubstTarget = target, ConsoleSession = session
                        });
                    }
                    return true;
                });
            }
            catch (Exception ex) { _logger.LogDebug(ex, "Console mapping enumeration failed"); }
            return volumes;
        }

        // Restrict impersonation to synchronous DOS namespace queries and exact-match removal.
        private static bool WithConsoleToken(uint session, Func<bool> action)
        {
            if (session == 0 || session == uint.MaxValue || session != WTSGetActiveConsoleSessionId() ||
                !WTSQueryUserToken(session, out var token)) return false;
            using (token) return System.Security.Principal.WindowsIdentity.RunImpersonated(token, action);
        }

        [DllImport("kernel32.dll")]
        private static extern uint WTSGetActiveConsoleSessionId();

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSQueryUserToken(uint sessionId, out Microsoft.Win32.SafeHandles.SafeAccessTokenHandle token);

        /// <summary>
        /// Returns true when a drive letter looks like a DISM/NTLite WIM mount:
        ///   - DriveType is CDRom (how Windows exposes a mounted WIM image)
        ///   - OR a known servicing process (dism, dismhost, ntlite, tiworker) is currently
        ///     running - the mount may have just appeared before DriveType updates.
        ///
        /// v1.3.10: We skip extending FileActivityMonitor to these drives because every file
        /// event inside the mounted image triggers a Restart Manager handle scan that competes
        /// with DISM/NTLite's exclusive write locks, stalling feature-disable operations.
        /// </summary>
        private static bool IsWimMountDrive(string driveLetter)
        {
            try
            {
                var di = new DriveInfo(driveLetter.TrimEnd('\\'));
                if (di.DriveType == DriveType.CDRom)
                    return true;
            }
            catch (Exception ex) { BestEffort.Debug(ex, "VolumeMountMonitor.IsWimMountDrive #1"); }

            // Also guard the race window: servicing process running but DriveType not yet CDRom
            try
            {
                foreach (var proc in System.Diagnostics.Process.GetProcesses())
                {
                    try
                    {
                        var n = proc.ProcessName;
                        proc.Dispose();
                        if (n.Equals("dism",             StringComparison.OrdinalIgnoreCase) ||
                            n.Equals("dismhost",         StringComparison.OrdinalIgnoreCase) ||
                            n.Equals("ntlite",           StringComparison.OrdinalIgnoreCase) ||
                            n.Equals("tiworker",         StringComparison.OrdinalIgnoreCase) ||
                            n.Equals("trustedinstaller", StringComparison.OrdinalIgnoreCase))
                            return true;
                    }
                    catch (Exception ex) { BestEffort.Debug(ex, "VolumeMountMonitor.IsWimMountDrive #2"); }
                }
            }
            catch (Exception ex) { BestEffort.Debug(ex, "VolumeMountMonitor.IsWimMountDrive #3"); }

            return false;
        }

        /// <summary>
        /// Classifies a volume based on its backing driver/device characteristics.
        /// Returns a classification string: "RamDisk", "PMEM", "Encrypted", "VHD", "SUBST", or "Unknown".
        /// </summary>
        private string ClassifyVolume(VolumeInfo vol)
        {
            if (string.IsNullOrEmpty(vol.DriveLetter)) return "Unknown";

            try
            {
                // Check if it's a CDRom (virtual ISO mount)
                try
                {
                    var driveInfo = new DriveInfo(vol.DriveLetter!.TrimEnd('\\'));
                    if (driveInfo.DriveType == DriveType.CDRom)
                        return "ISO";
                }
                catch (Exception ex) { _logger.LogDebug(ex, "[VolumeMountMonitor] ClassifyVolume failed"); }

                // Check if it's a SUBST drive
                var buffer = new char[260];
                uint result = QueryDosDevice(vol.DriveLetter!.TrimEnd('\\'), buffer, (uint)buffer.Length);
                if (result > 0)
                {
                    var target = new string(buffer, 0, (int)result).TrimEnd('\0');
                    if (target.StartsWith(@"\??\", StringComparison.Ordinal))
                        return "SUBST";
                }

                // Check device backing via WMI Win32_DiskDrive -> service name
                using var searcher = new ManagementObjectSearcher(
                    $"ASSOCIATORS OF {{Win32_LogicalDisk.DeviceID='{vol.DriveLetter.TrimEnd('\\')}'}}" +
                    " WHERE AssocClass=Win32_LogicalDiskToPartition");
                foreach (ManagementObject partition in searcher.Get())
                {
                    using var diskSearcher = new ManagementObjectSearcher(
                        $"ASSOCIATORS OF {{Win32_DiskPartition.DeviceID='{partition["DeviceID"]}'}}" +
                        " WHERE AssocClass=Win32_DiskDriveToDiskPartition");
                    foreach (ManagementObject disk in diskSearcher.Get())
                    {
                        var pnpId = disk["PNPDeviceID"]?.ToString() ?? "";
                        var model = disk["Model"]?.ToString() ?? "";

                        // RAM disk drivers
                        if (RamDiskDrivers.Any(d => pnpId.Contains(d) ||
                                                     model.Contains(d)))
                            return "RamDisk";

                        // PMEM drivers
                        if (PmemDrivers.Any(d => pnpId.Contains(d)))
                            return "PMEM";

                        // VHD/VHDX (Microsoft Virtual Disk)
                        if (model.Contains("Virtual Disk") ||
                            pnpId.Contains("VHDMP"))
                            return "VHD";

                        // Encrypted containers
                        if (EncryptedContainerDrivers.Any(d => pnpId.Contains(d) ||
                                                               model.Contains(d)))
                            return "Encrypted";
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[VolumeMountMonitor] Classification failed for {Drive}", vol.DriveLetter);
            }

            return "Unknown";
        }

        private async Task EmitVolumeDetection(VolumeInfo vol, string classification)
        {
            await _detectionEngine.EmitAsync(new DetectionEvent
            {
                RuleName = "New Volume Mount Detected",
                Evidence = $"Drive={vol.DriveLetter ?? "(no letter)"}, Label='{vol.Label}', FS={vol.FileSystem}, Type={classification}",
                Reasoning = $"A new volume ({classification}) appeared after Gnyida startup. " +
                            "This may be legitimate (USB drive, network mount) or suspicious (RAM disk, SUBST, encrypted container). " +
                            "FileActivityMonitor has been extended to cover this volume.",
                Confidence = classification == "Unknown" ? 0.40 : 0.60,
                Tier = DetectionTier.Tier2Indicator,
                AuthorizedResponse = ResponseAction.LogOnly,
                ProcessName = "SYSTEM",
                ProcessId = 0
            });
        }

        private async Task EmitFallbackDriveDetection(VolumeInfo vol, string classification)
        {
            await _detectionEngine.EmitAsync(new DetectionEvent
            {
                RuleName = "Attacker Fallback Drive: Correlated with Phantom Device Block",
                Evidence = $"Drive={vol.DriveLetter}, Label='{vol.Label}', FS={vol.FileSystem}, Type={classification}",
                Reasoning = "A new volume appeared within 2 minutes of a phantom device being blocked. " +
                            "This matches the attacker fallback pattern: after losing their C2 relay device, " +
                            "attackers create a local staging drive (SUBST, VHD, or RAM disk) to continue the attack. " +
                            "Auto-dismounting this volume.",
                Confidence = 0.88,
                Tier = DetectionTier.Tier1Behavioral,
                AuthorizedResponse = ResponseAction.KillProcessTree,
                ProcessName = "SYSTEM",
                ProcessId = 0
            });
        }

        internal static bool IsSingleDriveLetter(string? driveLetter)
        {
            if (string.IsNullOrWhiteSpace(driveLetter)) return false;
            var s = driveLetter!.Trim().TrimEnd(':', '\\');
            return s.Length == 1 && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z'));
        }

        /// <summary>
        /// Runs a constant PowerShell command; caller data goes only through GNYIDA_ARG_n
        /// environment variables. Output is not redirected, so an unread pipe cannot block.
        /// </summary>
        private static async Task<bool> RunConstantPowerShellAsync(string command, params string[] args)
        {
            using var proc = Process.Start(ConstantPowerShell.CreateStartInfo(command, args));
            if (proc == null) return false;
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            try { await proc.WaitForExitAsync(timeout.Token); }
            catch (OperationCanceledException)
            {
                if (!proc.HasExited) proc.Kill();
                throw new TimeoutException("Volume command exceeded its deadline");
            }
            return proc.ExitCode == 0;
        }

        private async Task<bool> DismountVhd(string driveLetter)
        {
            try
            {
                if (!IsSingleDriveLetter(driveLetter)) return false;
                var letter = driveLetter.Trim().TrimEnd(':', '\\').ToUpperInvariant();
                return await RunConstantPowerShellAsync(
                    "Dismount-VHD -DiskNumber ((Get-Partition -DriveLetter $env:GNYIDA_ARG_0).DiskNumber) -Confirm:$false",
                    letter);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[VolumeMountMonitor] VHD dismount failed for {Letter}", driveLetter);
                return false;
            }
        }

        private async Task<bool> DismountIso(string driveLetter)
        {
            try
            {
                if (!IsSingleDriveLetter(driveLetter)) return false;
                var letter = driveLetter.Trim().TrimEnd(':', '\\').ToUpperInvariant();
                return await RunConstantPowerShellAsync(
                    "Dismount-DiskImage -DevicePath $env:GNYIDA_ARG_0 -ErrorAction SilentlyContinue",
                    $"\\\\.\\{letter}:");
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[VolumeMountMonitor] ISO dismount failed for {Letter}", driveLetter);
                return false;
            }
        }

        private bool RemoveVolumeMountPoint(string driveLetter)
        {
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = SystemTools.System32("mountvol.exe"),
                    Arguments = $"{driveLetter}: /D",
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                using var proc = Process.Start(psi);
                if (proc == null) return false;
                if (proc.WaitForExit(10000)) return proc.ExitCode == 0;
                if (!proc.HasExited) proc.Kill();
                return false;
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[VolumeMountMonitor] mountvol removal failed for {Letter}", driveLetter);
                return false;
            }
        }
    }

    internal sealed class VolumeInfo
    {
        internal string? SubstTarget { get; set; }
        internal uint? ConsoleSession { get; set; }
        public string DeviceId { get; set; } = string.Empty;
        public string? DriveLetter { get; set; }
        public string? Label { get; set; }
        public string? FileSystem { get; set; }
    }
}

