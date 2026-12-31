using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace Gnyida.Core
{
    // 
    // Hardware Security Guard - monitors IOMMU/VT-d, Secure Boot, and BitLocker state
    // Detects disabled hardware security features that enable firmware/DMA attacks
    // 
    public sealed class HardwareSecurityGuard : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly GnyidaConfig _config;
        private readonly ILogger<HardwareSecurityGuard> _logger;
        private readonly ISecurityAuditSource? _auditSource;

        // State-change dedup: these are static posture facts (BitLocker, Secure Boot, etc.) that
        // change rarely. Re-emitting them every 60s bloats the event log with thousands of
        // identical detections. Track the last-observed "bad" state per check and only emit a
        // detection on a transition into the bad state (or the first observation of it). When a
        // condition clears, the flag resets so a later regression re-alerts.
        // true  = currently in the bad/alerting state (already emitted)
        // false/absent = currently good (or not yet observed)
        private readonly System.Collections.Generic.Dictionary<string, bool> _lastBadState = new();

        public HardwareSecurityGuard(DetectionEngine de, GnyidaConfig config, ILogger<HardwareSecurityGuard> l,
            ISecurityAuditSource? auditSource = null)
        {
            _detectionEngine = de; _config = config; _logger = l; _auditSource = auditSource;
        }

        /// <summary>
        /// Returns true only when <paramref name="isBad"/> represents a NEW transition into the
        /// bad state for <paramref name="checkKey"/> (i.e. the caller should emit a detection).
        /// Repeated bad observations return false (suppressed). A good observation clears the
        /// latch so a future regression re-alerts.
        /// </summary>
        private bool ShouldEmit(string checkKey, bool isBad)
        {
            _lastBadState.TryGetValue(checkKey, out bool wasBad);
            _lastBadState[checkKey] = isBad;

            if (isBad && !wasBad)
            {
                return true; // good -> bad (or first-ever bad): alert once
            }
            if (!isBad && wasBad)
            {
                _logger.LogInformation("[HardwareSecurityGuard] {Check} recovered (now healthy)", checkKey);
            }
            return false; // still-bad (suppressed) or still-good (nothing to do)
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[HardwareSecurityGuard] Started");

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(60000, ct);
                    await CheckIommuAsync(ct);
                    await CheckSecureBootAsync();
                    await CheckBitLockerAsync(ct);
                    await CheckProtectionPostureAsync(ct);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[HardwareSecurityGuard] Error"); }
            }
        }

        private async Task CheckIommuAsync(CancellationToken ct)
        {
            try
            {
                bool vbsEnabled = false;
                try
                {
                    using var key = Registry.LocalMachine.OpenSubKey(
                        @"SYSTEM\CurrentControlSet\Control\DeviceGuard");
                    var val = key?.GetValue("EnableVirtualizationBasedSecurity");
                    vbsEnabled = val is int v && v == 1;
                }
                catch (Exception ex) { _logger.LogDebug(ex, "[HardwareSecurityGuard] CheckIommuAsync failed"); }

                bool hypervisorAuto = false;
                try
                {
                    var psi = new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "bcdedit.exe"), "/enum")
                    {
                        CreateNoWindow = true, UseShellExecute = false,
                        RedirectStandardOutput = true
                    };
                    using var proc = Process.Start(psi);
                    if (proc != null)
                    {
                        var output = await BoundedProcess.ReadOutputAsync(proc, 5000, CancellationToken.None);
                        hypervisorAuto = output.Contains("hypervisorlaunchtype")
                            && output.Contains("Auto");
                    }
                }
                catch (Exception ex) { _logger.LogDebug(ex, "[HardwareSecurityGuard] CheckIommuAsync failed"); }

                if (ShouldEmit("IOMMU/VT-d", !vbsEnabled && !hypervisorAuto))
                {
                    await _detectionEngine.EmitAsync(new DetectionEvent
                    {
                        RuleName = "Hardware Security: Virtualization Configuration Needs Review",
                        Evidence = $"VBS registry={vbsEnabled}, hypervisorlaunchtype Auto={hypervisorAuto}",
                        Reasoning = "These configuration observations do not establish runtime VBS, IOMMU/VT-d, DMA or firmware protection. " +
                                    "Missing or unreadable settings may reflect defaults or unavailable data; review actual Windows security status.",
                        Confidence = 0.70, Tier = DetectionTier.Tier2Indicator,
                        AuthorizedResponse = ResponseAction.LogOnly,
                        ProcessName = "SYSTEM", ProcessId = 0
                    });
                }
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[HardwareSecurityGuard] IOMMU check error"); }
        }

        private async Task CheckSecureBootAsync()
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Control\SecureBoot\State");
                var val = key?.GetValue("UEFISecureBootEnabled");
                bool secureBootDisabled = val is int enabled && enabled == 0;
                if (ShouldEmit("SecureBoot", secureBootDisabled))
                {
                    await _detectionEngine.EmitAsync(new DetectionEvent
                    {
                        RuleName = "Hardware Security: Secure Boot Disabled",
                        Evidence = "UEFISecureBootEnabled=0 in registry",
                        Reasoning = "UEFI Secure Boot is disabled, allowing unsigned bootloaders and rootkits " +
                                    "to execute before the OS. Combined with disabled IOMMU, the system has no " +
                                    "hardware-level integrity guarantees.",
                        Confidence = 0.60, Tier = DetectionTier.Tier2Indicator,
                        AuthorizedResponse = ResponseAction.LogOnly,
                        ProcessName = "SYSTEM", ProcessId = 0
                    });
                }
            }
            catch (Exception ex) { _logger.LogWarning(ex, "[HardwareSecurityGuard] CheckSecureBootAsync failed"); }
        }

        private async Task CheckBitLockerAsync(CancellationToken ct)
        {
            try
            {
                bool bitlockerActive = false;

                // Try registry first
                try
                {
                    using var key = Registry.LocalMachine.OpenSubKey(
                        @"SOFTWARE\Microsoft\BitLocker\FixedDrives");
                    if (key != null)
                    {
                        var cDrive = key.GetValue("C:");
                        if (cDrive != null) bitlockerActive = true;
                    }
                }
                catch (Exception ex) { _logger.LogDebug(ex, "[HardwareSecurityGuard] CheckBitLockerAsync failed"); }

                // Fallback: query manage-bde
                if (!bitlockerActive)
                {
                    try
                    {
                        var psi = new ProcessStartInfo(SystemTools.System32("manage-bde.exe"), "-status C:")
                        {
                            CreateNoWindow = true, UseShellExecute = false,
                            RedirectStandardOutput = true
                        };
                        using var proc = Process.Start(psi);
                        if (proc != null)
                        {
                            var output = await BoundedProcess.ReadOutputAsync(proc, 5000, CancellationToken.None);
                            // "Protection Status:    Protection On" or "Fully Encrypted"
                            bitlockerActive = output.Contains("Protection On")
                                || output.Contains("Fully Encrypted");
                        }
                    }
                    catch (Exception ex) { _logger.LogDebug(ex, "[HardwareSecurityGuard] CheckBitLockerAsync failed"); }
                }

                if (ShouldEmit("BitLocker", !bitlockerActive))
                {
                    await _detectionEngine.EmitAsync(new DetectionEvent
                    {
                        RuleName = "Hardware Security: BitLocker Disabled on C:",
                        Evidence = "C: drive does not appear to have BitLocker encryption active",
                        Reasoning = "The system drive is not encrypted with BitLocker. An attacker with physical " +
                                    "access can boot from external media and read/modify all files, extract SAM " +
                                    "hashes, or plant bootkits without any resistance.",
                        Confidence = 0.55, Tier = DetectionTier.Tier2Indicator,
                        AuthorizedResponse = ResponseAction.LogOnly,
                        ProcessName = "SYSTEM", ProcessId = 0
                    });
                }
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[HardwareSecurityGuard] BitLocker check error"); }
        }

        private async Task CheckProtectionPostureAsync(CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            if (_auditSource == null)
            {
                _logger.LogDebug("[HardwareSecurityGuard] Runtime protection source unavailable; enforcement is unknown");
                return;
            }
            foreach (var check in _auditSource.ReadRuntimeChecks(ct).Where(c =>
                c.Name == ProtectionPosture.MemoryIntegrity ||
                c.Name == ProtectionPosture.LsassProtection))
            {
                ct.ThrowIfCancellationRequested();
                if (!ShouldEmit(check.Name, check.State != "ObservedActive")) continue;
                await _detectionEngine.EmitAsync(new DetectionEvent
                {
                    RuleName = "Hardware Security: " + check.Name + " " + check.State,
                    Evidence = check.Observed,
                    Reasoning = check.Detail + " Read-only posture observation; no response authority.",
                    Confidence = 0.45, Tier = DetectionTier.Tier2Indicator,
                    AuthorizedResponse = ResponseAction.LogOnly, SignalType = SignalType.Generic,
                    ProcessName = "SYSTEM", ProcessId = 0,
                    Metadata = new Dictionary<string, string> { ["WeakObserveSeed"] = "true", ["ProtectionState"] = check.State }
                }).ConfigureAwait(false);
            }
        }

    }

    // 
    // 
    // USB HID Whitelist - protects physical USB keyboard/mouse input against replacement devices.
    // Baselines devices that are present at startup and groups HID child collections by USB parent.
    // 
    public sealed class UsbHidWhitelist : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly GnyidaConfig _config;
        private readonly ILogger<UsbHidWhitelist> _logger;

        private readonly HashSet<string> _baselineDevices = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _baselineUsbParents = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _currentDevices = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _currentUsbParents = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _nonUsbDevices = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _alertedDevices = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _alertedUsbParents = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _reportedDisabled = new(StringComparer.OrdinalIgnoreCase);

        private const int CrSuccess = 0;
        private const int CrNoSuchDevNode = 0x0000000D;
        private const int CmLocateDevNodeNormal = 0x00000000;
        private const int CmLocateDevNodePhantom = 0x00000001;
        private const int MaxPnpAncestryDepth = 32;

        private enum UsbAncestryState
        {
            Unknown,
            NonUsb,
            Usb
        }

        private readonly struct UsbAncestry
        {
            public UsbAncestry(UsbAncestryState state, string? usbDeviceId = null)
            {
                State = state;
                UsbDeviceId = usbDeviceId;
            }

            public UsbAncestryState State { get; }
            public string? UsbDeviceId { get; }
        }

        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode, EntryPoint = "CM_Locate_DevNodeW", ExactSpelling = true)]
        private static extern int CM_Locate_DevNode(out int devInst, string deviceId, int flags);

        [DllImport("cfgmgr32.dll")]
        private static extern int CM_Get_Parent(out int parentDevInst, int devInst, int flags);

        [DllImport("cfgmgr32.dll")]
        private static extern int CM_Disable_DevNode(int devInst, int flags);

        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode, EntryPoint = "CM_Get_Device_IDW", ExactSpelling = true)]
        private static extern int CM_Get_Device_ID(int devInst, StringBuilder buffer, int bufferLength, int flags);

        // Built-in HID receivers - extended at runtime from Gnyida:TrustedUsbDevices
        private readonly HashSet<string> _trustedDevices;

        public UsbHidWhitelist(DetectionEngine de, GnyidaConfig config, ILogger<UsbHidWhitelist> l)
        {
            _detectionEngine = de; _config = config; _logger = l;
            _trustedDevices = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            // Only an explicit operator allowlist can trust a newly connected VID:PID.
            foreach (var entry in config.TrustedUsbDevices ?? Array.Empty<string>())
            {
                var n = UsbDeviceFingerprinter.NormalizeVidPid(entry);
                if (n == null) continue;
                var parts = n.Split(':');
                if (parts.Length == 2)
                    _trustedDevices.Add($"VID_{parts[0]}&PID_{parts[1]}");
            }
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[UsbHidWhitelist] Started");

            // Baseline all currently connected HID nodes, but keep non-USB collections out of
            // the USB enforcement path. ACPI-backed and Windows-converted devices also live
            // under Enum\HID; their presence does not establish a physical USB attachment.
            var current = EnumerateHidDevices();
            foreach (var dev in current)
            {
                _baselineDevices.Add(dev);
                _currentDevices.Add(dev);
                var ancestry = ResolveUsbAncestry(dev);
                if (ancestry.State == UsbAncestryState.NonUsb)
                    _nonUsbDevices.Add(dev);
                else if (ancestry.State == UsbAncestryState.Usb && ancestry.UsbDeviceId != null)
                {
                    _baselineUsbParents.Add(ancestry.UsbDeviceId);
                    _currentUsbParents.Add(ancestry.UsbDeviceId);
                }
            }
            _logger.LogInformation(
                "[UsbHidWhitelist] Baseline: {UsbParents} physical USB HID parents across {HidNodes} HID collections; {NonUsbCount} non-USB collections excluded; unresolved ancestry remains fail-closed",
                _baselineUsbParents.Count, _baselineDevices.Count, _nonUsbDevices.Count);
            // Baseline physical USB parents are trusted implicitly; log their inventory once.
            // This lets an operator review what was trusted and allowlist a device via TrustedUsbDevices.
            foreach (var vp in _baselineUsbParents.Select(ExtractVidPid).Where(v => v != null).Distinct(StringComparer.OrdinalIgnoreCase))
                _logger.LogInformation("[UsbHidWhitelist] Baseline VID/PID: {VidPid}", vp);

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(2000, ct);

                    var nowDevices = EnumerateHidDevices();
                    var previouslyPresentDevices = new HashSet<string>(_currentDevices, StringComparer.OrdinalIgnoreCase);
                    var previouslyPresentUsbParents = new HashSet<string>(_currentUsbParents, StringComparer.OrdinalIgnoreCase);
                    var ancestryByDevice = nowDevices.ToDictionary(dev => dev, ResolveUsbAncestry, StringComparer.OrdinalIgnoreCase);
                    var nowUsbParents = new HashSet<string>(
                        ancestryByDevice.Values
                            .Where(a => a.State == UsbAncestryState.Usb && a.UsbDeviceId != null)
                            .Select(a => a.UsbDeviceId!),
                        StringComparer.OrdinalIgnoreCase);

                    // Baseline devices are trusted, but a trusted device that is later disabled (ConfigFlags bit 0x1)
                    // was changed by something. Report it once so it is not silent.
                    foreach (var dev in nowDevices)
                    {
                        if (_nonUsbDevices.Contains(dev)) continue;
                        if (!_baselineDevices.Contains(dev)) continue;
                        if (_reportedDisabled.Contains(dev)) continue;
                        if (!IsDisabledInRegistry(dev, ancestryByDevice[dev])) continue;

                        _reportedDisabled.Add(dev);
                        var disabledVidPid = ExtractVidPid(dev);
                        _logger.LogWarning("[UsbHidWhitelist] Baseline HID device is disabled (Code 22): {Dev}", dev);
                        await _detectionEngine.EmitAsync(new DetectionEvent
                        {
                            RuleName = "HID: Trusted Device Disabled",
                            Evidence = $"HID device '{dev}' (VID:PID={disabledVidPid ?? "none"}) is disabled (ConfigFlags=1). It was present at startup, so the new-device check did not cover it.",
                            Reasoning = "Informational. Something disabled an input device that was already trusted. This is usually a driver, " +
                                        "a hardware-button converter, or an earlier lockdown, and can also indicate tampering with input devices. " +
                                        "No action is taken.",
                            Confidence = 0.40, Tier = DetectionTier.Tier2Indicator,
                            AuthorizedResponse = ResponseAction.LogOnly,
                            ProcessName = "SYSTEM", ProcessId = 0,
                            SignalType = SignalType.PhantomKeystroke,
                            Metadata = new Dictionary<string, string>
                            {
                                ["DeviceId"] = dev,
                                ["VidPid"] = disabledVidPid ?? "none",
                                ["Action"] = "LogOnly"
                            }
                        });
                    }
                    foreach (var dev in nowDevices)
                    {
                        if (previouslyPresentDevices.Contains(dev)) continue;

                        var ancestry = ancestryByDevice[dev];
                        if (ancestry.State == UsbAncestryState.NonUsb)
                        {
                            _baselineDevices.Add(dev);
                            _nonUsbDevices.Add(dev);
                            _logger.LogInformation(
                                "[UsbHidWhitelist] New non-USB HID collection excluded from USB lockdown: {Dev}", dev);
                            continue;
                        }

                        if (ancestry.State == UsbAncestryState.Usb && ancestry.UsbDeviceId != null)
                        {
                            // Composite hardware exposes multiple HID child collections. Track
                            // the physical USB parent so one device is handled once.
                            if (previouslyPresentUsbParents.Contains(ancestry.UsbDeviceId) ||
                                _alertedUsbParents.Contains(ancestry.UsbDeviceId))
                            {
                                _baselineDevices.Add(dev);
                                continue;
                            }

                            // A USB device seen at service startup is trusted when that exact
                            // PnP identity reconnects. A different identity remains subject to
                            // automatic disable, even when it reports an already-seen VID:PID.
                            if (IsBaselineUsbReconnection(ancestry.UsbDeviceId, _baselineUsbParents))
                            {
                                _baselineDevices.Add(dev);
                                _currentUsbParents.Add(ancestry.UsbDeviceId);
                                continue;
                            }
                        }
                        else if (_alertedDevices.Contains(dev))
                        {
                            continue;
                        }

                        // Prefer the VID/PID on the verified USB ancestor. Some HID child
                        // collections (including converted keyboard collections) have a
                        // synthetic ID that must not be treated as the USB device identity.
                        var vidPid = ExtractVidPid(ancestry.UsbDeviceId ?? dev);
                        if (ancestry.State == UsbAncestryState.Usb &&
                            vidPid != null && _trustedDevices.Contains(vidPid))
                        {
                            if (ancestry.UsbDeviceId != null)
                                _baselineUsbParents.Add(ancestry.UsbDeviceId);
                            _baselineDevices.Add(dev);
                            continue;
                        }

                        if (ancestry.State == UsbAncestryState.Usb && ancestry.UsbDeviceId != null)
                            _alertedUsbParents.Add(ancestry.UsbDeviceId);
                        else
                            _alertedDevices.Add(dev);
                        _logger.LogWarning(
                            "[UsbHidWhitelist] New untrusted HID with {AncestryState} USB ancestry: {Dev}",
                            ancestry.State, dev);

                        bool lockdown = ProductPosture.AllowsProactiveHostLockdown(_config);
                        string disableTarget = ancestry.State == UsbAncestryState.Usb && ancestry.UsbDeviceId != null
                            ? ancestry.UsbDeviceId
                            : "HID\\" + dev;
                        string detectionId = Guid.NewGuid().ToString("N");
                        if (lockdown)
                        {
                            await _detectionEngine.LogAuditBeforeActionAsync(
                                detectionId, "BadUSB", "BadUSB: Unauthorized HID Device Connected",
                                ResponseAction.DisableDevice, 0.88, "SYSTEM", 0,
                                $"Disable newly connected untrusted keyboard/mouse PnP target '{disableTarget}'.");
                        }
                        var disableResult = lockdown
                            ? DisablePnpDevice(disableTarget)
                            : (Disabled: false, PnpResult: -1);
                        string? fallbackTarget = null;
                        var fallbackResult = (Disabled: false, PnpResult: -1);
                        if (lockdown && !disableResult.Disabled && ancestry.State == UsbAncestryState.Usb)
                        {
                            // A USB parent may refuse disable (for example, a shared hub policy).
                            // Still try to stop the keyboard/mouse collection that triggered the alert.
                            fallbackTarget = "HID\\" + dev;
                            fallbackResult = DisablePnpDevice(fallbackTarget);
                        }
                        bool disabled = disableResult.Disabled;
                        if (!disabled && fallbackResult.Disabled)
                            disabled = true;
                        if (lockdown)
                        {
                            await _detectionEngine.LogAuditActionOutcomeAsync(
                                detectionId, ResponseAction.DisableDevice, disabled,
                                disabled ? null : $"PnP disable failed: parent={disableResult.PnpResult}; fallback={fallbackResult.PnpResult}");
                        }
                        string ancestryNote = ancestry.State == UsbAncestryState.Usb
                            ? $"verified USB parent '{ancestry.UsbDeviceId}'"
                            : "unresolved PnP ancestry (fail-closed)";
                        string actionNote = !lockdown
                            ? "logged only because proactive lockdown is unavailable"
                            : disabled
                                ? fallbackResult.Disabled
                                    ? $"USB parent disable failed; HID collection '{fallbackTarget}' disabled immediately"
                                    : $"PnP device '{disableTarget}' disabled immediately"
                                : $"immediate PnP disable failed for '{disableTarget}' (result={disableResult.PnpResult})" +
                                  (fallbackTarget == null ? string.Empty : $"; HID fallback failed (result={fallbackResult.PnpResult})");

                        await _detectionEngine.EmitAsync(new DetectionEvent
                        {
                            RuleName = "BadUSB: Unauthorized HID Device Connected",
                            Evidence = $"New untrusted HID device '{dev}' (VID:PID={vidPid ?? "unknown"}); {ancestryNote}; {actionNote}.",
                            Reasoning = "A newly appearing HID node is eligible for USB lockdown only when its PnP ancestry " +
                                        "does not resolve to a non-USB root. ACPI-backed and Windows-converted HID collections " +
                                        "are baselined as non-USB and are not disabled by this rule. A verified unknown USB HID, " +
                                        "or a device whose ancestry cannot be resolved, remains untrusted and is disabled under " +
                                        "the always-on proactive lockdown policy. Operator-approved VID:PID entries remain " +
                                        "available through TrustedUsbDevices.",
                            Confidence = 0.88, Tier = DetectionTier.Tier1Behavioral,
                            AuthorizedResponse = ResponseAction.LogOnly,
                            ProcessName = "SYSTEM", ProcessId = 0,
                            SignalType = SignalType.PhantomKeystroke,
                            Metadata = new Dictionary<string, string>
                            {
                                ["DeviceId"] = dev,
                                ["VidPid"] = vidPid ?? "unknown",
                                ["UsbAncestry"] = ancestry.State.ToString(),
                                ["UsbParent"] = ancestry.UsbDeviceId ?? "unknown",
                                ["Disabled"] = disabled.ToString(),
                                ["PnpDisableResult"] = disableResult.PnpResult.ToString(),
                                ["FallbackDeviceId"] = fallbackTarget ?? "none",
                                ["FallbackPnpDisableResult"] = fallbackTarget == null ? "not-attempted" : fallbackResult.PnpResult.ToString(),
                                ["Action"] = !lockdown ? "LogOnly" : disabled ? "PnpDisable" : "PnpDisableFailed"
                            }
                        });
                    }

                    _currentDevices.Clear();
                    _currentDevices.UnionWith(nowDevices);
                    _currentUsbParents.Clear();
                    _currentUsbParents.UnionWith(nowUsbParents);
                    _alertedUsbParents.RemoveWhere(parent => !nowUsbParents.Contains(parent));
                    _alertedDevices.RemoveWhere(device => !nowDevices.Contains(device));
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[UsbHidWhitelist] Error"); }
            }
        }

        private static List<string> EnumerateHidDevices()
        {
            var devices = new List<string>();
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\HID");
                if (key == null) return devices;

                foreach (var subKeyName in key.GetSubKeyNames())
                {
                    try
                    {
                        using var deviceKey = key.OpenSubKey(subKeyName);
                        if (deviceKey == null) continue;
                        foreach (var instanceName in deviceKey.GetSubKeyNames())
                        {
                            using var instanceKey = deviceKey.OpenSubKey(instanceName);
                            if (instanceKey == null || !IsKeyboardOrMouseInstance(instanceKey)) continue;

                            string deviceId = $"{subKeyName}\\{instanceName}";
                            // Enum\HID also retains unplugged/phantom instances. Only present
                            // nodes participate in the live baseline and replacement checks.
                            string pnpDeviceId = "HID\\" + deviceId;
                            if (CM_Locate_DevNode(out _, pnpDeviceId, CmLocateDevNodeNormal) == CrSuccess)
                                devices.Add(deviceId);
                        }
                    }
                    catch (Exception ex) { BestEffort.Debug(ex, "UsbHidWhitelist.EnumerateHidDevices()"); }
                }
            }
            catch (Exception ex) { BestEffort.Debug(ex, "UsbHidWhitelist.EnumerateHidDevices()"); }
            return devices;
        }

        private static bool IsKeyboardOrMouseInstance(RegistryKey instanceKey)
        {
            var className = instanceKey.GetValue("Class") as string;
            if (string.Equals(className, "Keyboard", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(className, "Mouse", StringComparison.OrdinalIgnoreCase))
                return true;

            // Some HID keyboard/mouse collections are registered as generic HIDClass nodes.
            // Their standard usage IDs still identify them as keyboard or mouse interfaces.
            if (instanceKey.GetValue("HardwareID") is string[] hardwareIds)
            {
                return hardwareIds.Any(id =>
                    id.IndexOf("HID_DEVICE_SYSTEM_KEYBOARD", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    id.IndexOf("HID_DEVICE_SYSTEM_MOUSE", StringComparison.OrdinalIgnoreCase) >= 0);
            }

            return false;
        }

        private static UsbAncestry ResolveUsbAncestry(string deviceId)
        {
            if (string.IsNullOrWhiteSpace(deviceId))
                return new UsbAncestry(UsbAncestryState.Unknown);

            string pnpDeviceId = deviceId.StartsWith("HID\\", StringComparison.OrdinalIgnoreCase)
                ? deviceId
                : "HID\\" + deviceId;

            try
            {
                int result = CM_Locate_DevNode(out int devInst, pnpDeviceId, CmLocateDevNodeNormal);
                if (result != CrSuccess)
                    result = CM_Locate_DevNode(out devInst, pnpDeviceId, CmLocateDevNodePhantom);
                if (result != CrSuccess)
                    return new UsbAncestry(UsbAncestryState.Unknown);

                string? usbInterfaceId = null;
                for (int depth = 0; depth < MaxPnpAncestryDepth; depth++)
                {
                    var idBuffer = new StringBuilder(512);
                    result = CM_Get_Device_ID(devInst, idBuffer, idBuffer.Capacity, 0);
                    if (result != CrSuccess)
                        return new UsbAncestry(UsbAncestryState.Unknown);

                    string currentId = idBuffer.ToString();
                    if (IsUsbVendorDeviceId(currentId))
                    {
                        if (!IsUsbInterfaceId(currentId))
                            return new UsbAncestry(UsbAncestryState.Usb, currentId);
                        usbInterfaceId ??= currentId;
                    }

                    result = CM_Get_Parent(out int parentDevInst, devInst, 0);
                    if (result == CrNoSuchDevNode)
                        return usbInterfaceId != null
                            ? new UsbAncestry(UsbAncestryState.Usb, usbInterfaceId)
                            : new UsbAncestry(UsbAncestryState.NonUsb);
                    if (result != CrSuccess || parentDevInst == devInst)
                        return usbInterfaceId != null
                            ? new UsbAncestry(UsbAncestryState.Usb, usbInterfaceId)
                            : new UsbAncestry(UsbAncestryState.Unknown);

                    devInst = parentDevInst;
                }
            }
            catch (Exception ex)
            {
                BestEffort.Debug(ex, "UsbHidWhitelist.ResolveUsbAncestry");
            }

            // An incomplete or unavailable ancestry is not proof that the HID node is safe.
            // The caller keeps the existing fail-closed disable behavior in this case.
            return new UsbAncestry(UsbAncestryState.Unknown);
        }

        private static bool IsUsbVendorDeviceId(string deviceId)
        {
            if (string.IsNullOrWhiteSpace(deviceId)) return false;
            var parts = deviceId.Split('\\');
            return parts.Length >= 2 &&
                   string.Equals(parts[0], "USB", StringComparison.OrdinalIgnoreCase) &&
                   ExtractVidPid(parts[1]) != null;
        }

        private static bool IsUsbInterfaceId(string deviceId)
        {
            var parts = deviceId.Split('\\');
            return parts.Length >= 2 &&
                   parts[1].IndexOf("&MI_", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        internal static bool IsBaselineUsbReconnection(string usbDeviceId, ISet<string> baselineUsbParents)
        {
            return !string.IsNullOrWhiteSpace(usbDeviceId) && baselineUsbParents.Contains(usbDeviceId);
        }

        private static string? ExtractVidPid(string deviceId)
        {
            // Device IDs look like: VID_046D&PID_C52B\7&12345678&0&0000
            var upper = deviceId.ToUpperInvariant();
            var vidIdx = upper.IndexOf("VID_", StringComparison.Ordinal);
            var pidIdx = upper.IndexOf("PID_", StringComparison.Ordinal);
            if (vidIdx < 0 || pidIdx < 0) return null;

            try
            {
                var vid = upper.Substring(vidIdx, 8); // VID_XXXX
                var pid = upper.Substring(pidIdx, 8); // PID_XXXX
                return $"{vid}&{pid}";
            }
            catch { return null; }
        }

        private static bool IsDisabledInRegistry(string deviceId, UsbAncestry ancestry)
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Enum\HID\{deviceId}");
                if (key?.GetValue("ConfigFlags") is int flags && (flags & 1) != 0)
                    return true;

                if (ancestry.State != UsbAncestryState.Usb || string.IsNullOrWhiteSpace(ancestry.UsbDeviceId))
                    return false;

                using var usbKey = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Enum\{ancestry.UsbDeviceId}");
                return usbKey?.GetValue("ConfigFlags") is int usbFlags && (usbFlags & 1) != 0;
            }
            catch (Exception ex) { BestEffort.Debug(ex, "UsbHidWhitelist.IsDisabledInRegistry()"); return false; }
        }
        private (bool Disabled, int PnpResult) DisablePnpDevice(string pnpInstanceId)
        {
            int pnpResult;
            try
            {
                int locateResult = CM_Locate_DevNode(out int devInst, pnpInstanceId, CmLocateDevNodeNormal);
                if (locateResult != CrSuccess)
                    locateResult = CM_Locate_DevNode(out devInst, pnpInstanceId, CmLocateDevNodePhantom);
                pnpResult = locateResult == CrSuccess
                    ? CM_Disable_DevNode(devInst, 0)
                    : locateResult;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "[UsbHidWhitelist] PnP API disable failed for {Dev}", pnpInstanceId);
                pnpResult = -1;
            }

            bool disabled = pnpResult == CrSuccess;
            _logger.LogWarning(
                "[UsbHidWhitelist] Temporary PnP disable result for {Dev}: Disabled={Disabled}, Result={Result}",
                pnpInstanceId, disabled, pnpResult);
            return (disabled, pnpResult);
        }
    }

    // 
    // Traffic Volume Baseline - detects anomalous upload spikes from NIC-level implants
    // Monitors raw network interface BytesSent to catch exfiltration invisible to process monitoring
    // 
    public sealed class TrafficVolumeBaseline : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly GnyidaConfig _config;
        private readonly ILogger<TrafficVolumeBaseline> _logger;

        private readonly List<long> _baselineSamples = new();
        private long _lastBytesSent;
        private bool _baselineComplete;
        private double _baselineAverage;

        private const int BaselinePeriodSamples = 10; // 10 samples x 30s = 5 minutes
        private const double SpikeMultiplier = 3.0;

        public TrafficVolumeBaseline(DetectionEngine de, GnyidaConfig config, ILogger<TrafficVolumeBaseline> l)
        {
            _detectionEngine = de; _config = config; _logger = l;
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[TrafficVolumeBaseline] Started");

            // Initialize last bytes sent
            _lastBytesSent = GetTotalBytesSent();

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(30000, ct);

                    var currentBytesSent = GetTotalBytesSent();
                    var delta = currentBytesSent - _lastBytesSent;
                    _lastBytesSent = currentBytesSent;

                    if (delta < 0) delta = 0; // Counter reset

                    if (!_baselineComplete)
                    {
                        _baselineSamples.Add(delta);
                        if (_baselineSamples.Count >= BaselinePeriodSamples)
                        {
                            _baselineAverage = _baselineSamples.Average();
                            _baselineComplete = true;
                            _logger.LogInformation(
                                "[TrafficVolumeBaseline] Baseline complete: avg {Avg:F0} bytes/30s over {N} samples",
                                _baselineAverage, _baselineSamples.Count);
                        }
                        continue;
                    }

                    // After baseline: check for spikes
                    if (_baselineAverage > 0 && delta > _baselineAverage * SpikeMultiplier)
                    {
                        // v1.9.9: Torrent seeding / P2P / downloaders explain most home-user spikes.
                        // Observe only - never Exfil terminal, never Tier1.
                        if (BulkTransferNoise.IsAnyBulkTransferProcessRunning(out var bulkClient))
                        {
                            await _detectionEngine.EmitAsync(new DetectionEvent
                            {
                                RuleName = "Traffic Anomaly: Bulk Transfer Upload (Observe)",
                                Evidence =
                                    $"Upload bytes in last 30s: {delta:N0} while bulk-transfer client '{bulkClient}' is running " +
                                    $"(baseline avg: {_baselineAverage:N0}).",
                                Reasoning =
                                    "Upload volume spike coincides with a known torrent/P2P/downloader. " +
                                    "Seeding and bulk transfers are normal user activity - observe only.",
                                Confidence = 0.40,
                                Tier = DetectionTier.Tier2Indicator,
                                AuthorizedResponse = ResponseAction.LogOnly,
                                ProcessName = bulkClient ?? "SYSTEM",
                                ProcessId = 0,
                                SignalType = SignalType.Generic,
                                Metadata = new Dictionary<string, string>
                                {
                                    ["BulkTransfer"] = "true",
                                    ["BulkTransferClient"] = bulkClient ?? "",
                                    ["ObserveOnly"] = "true",
                                    ["WeakObserveSeed"] = "true",
                                    ["ActualBytes"] = delta.ToString(),
                                    ["BaselineAvg"] = _baselineAverage.ToString("F0"),
                                    ["Ratio"] = (delta / _baselineAverage).ToString("F1")
                                }
                            });
                        }
                        else
                        {
                            await _detectionEngine.EmitAsync(new DetectionEvent
                            {
                                RuleName = "Traffic Anomaly: Upload Volume Spike Detected",
                                Evidence = $"Upload bytes in last 30s: {delta:N0} (baseline avg: {_baselineAverage:N0}, " +
                                           $"threshold: {_baselineAverage * SpikeMultiplier:N0}, ratio: {delta / _baselineAverage:F1}x)",
                                Reasoning =
                                    "Network upload volume exceeded 3x the baseline average (no known bulk-transfer client detected). " +
                                    "Observe-only host-wide signal - not process-attributed. " +
                                    "May indicate heavy upload or rare process-invisible stack abuse; does not alone authorize response.",
                                Confidence = 0.55,
                                Tier = DetectionTier.Tier2Indicator,
                                AuthorizedResponse = ResponseAction.LogOnly,
                                ProcessName = "SYSTEM",
                                ProcessId = 0,
                                SignalType = SignalType.Generic,
                                Metadata = new Dictionary<string, string>
                                {
                                    ["ActualBytes"] = delta.ToString(),
                                    ["BaselineAvg"] = _baselineAverage.ToString("F0"),
                                    ["Ratio"] = (delta / _baselineAverage).ToString("F1"),
                                    ["ObserveOnly"] = "true",
                                    ["WeakObserveSeed"] = "true"
                                }
                            });
                        }
                    }

                    // Slowly adapt baseline (exponential moving average)
                    _baselineAverage = _baselineAverage * 0.9 + delta * 0.1;
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[TrafficVolumeBaseline] Error"); }
            }
        }

        /// <summary>
        /// Bytes sent on every up, non-loopback, NON-tunnel adapter. With a VPN active the same
        /// payload is counted once on the tunnel adapter (plaintext) and again on the physical
        /// adapter (encrypted), so summing both doubled the volume on every VPN connect and broke
        /// the baseline. Counting only non-tunnel adapters measures what actually leaves the host.
        /// </summary>
        private static long GetTotalBytesSent()
        {
            long total = 0;
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    if (VpnTunnelClassifier.IsTunnel(ni)) continue;
                    var stats = ni.GetIPStatistics();
                    total += stats.BytesSent;
                }
            }
            catch (Exception ex) { BestEffort.Debug(ex, "TrafficVolumeBaseline.GetTotalBytesSent()"); }
            return total;
        }
    }

    // 
    // Public TCP observations only. Administrative outbound policy is separate.
    public sealed class OutboundConnectionWhitelist : BackgroundService, ISensorProgressSource
    {
        public SensorProgress Progress { get; } = new(TimeSpan.FromMinutes(2)) { Scope = "TCP table snapshots and hosted service inventory. Policy preview has separate health." };

        internal static string Attribution(IReadOnlyList<string> hosted, string? module, IDictionary<string, string> metadata)
        {
            if (string.IsNullOrEmpty(module) || !hosted.Contains(module!, StringComparer.OrdinalIgnoreCase))
                return hosted.Count == 0 ? "Unknown" : hosted.Count == 1 ? "SingleHosted" : "SharedHost";
            metadata["ServiceModule"] = module!;
            return "SocketModuleMatch";
        }
        private readonly JsonlEventLogger _journal;
        private readonly ILogger<OutboundConnectionWhitelist> _logger;
        private readonly OutboundPolicyAudit _policyAudit;
        private readonly Stopwatch _clock = Stopwatch.StartNew();
        private readonly Dictionary<(int Pid, long Born, string Address, int Port, string Local, int LocalPort), TimeSpan> _recent = new();

        internal static bool IsAuditPeer(ConnectionRow row) =>
            row.IsEstablished && SanityCheckupService.IsPublicAddress(row.RemoteAddress);

        private readonly ServiceProcessMap _serviceMap;

        public OutboundConnectionWhitelist(JsonlEventLogger journal, ServiceProcessMap serviceMap, ILogger<OutboundConnectionWhitelist> l, OutboundPolicyAudit policyAudit)
        {
            _journal = journal; _serviceMap = serviceMap; _logger = l; _policyAudit = policyAudit;
        }

        /// <summary>
        /// Builds the Tier2 record for a public TCP peer, attributed to the PID that owns the
        /// socket (from the TCP table) and the services that PID hosts. Earlier releases reported every hit as
        /// "SYSTEM"/PID 0, which hid the owner. Pure (InternalsVisibleTo Gnyida.Tests).
        /// </summary>
        internal static DetectionEvent BuildDetection(string remoteEndpoint, string remoteIp, int pid,
            string? processName, IReadOnlyList<string> services)
        {
            string name = string.IsNullOrWhiteSpace(processName) ? "unknown" : processName!;
            string owner = services.Count > 0
                ? $"'{name}' (PID {pid}, hosted services: {string.Join(", ", services)})"
                : $"'{name}' (PID {pid})";
            var metadata = new Dictionary<string, string>
            {
                ["RemoteIP"] = remoteIp,
                ["TargetIP"] = remoteIp,
                ["OwningPid"] = pid.ToString(System.Globalization.CultureInfo.InvariantCulture),
            };
            if (services.Count > 0) metadata["Services"] = string.Join(",", services);
            return new DetectionEvent
            {
                RuleName = "Network audit: Public TCP peer",
                Evidence = $"Established TCP connection to {remoteEndpoint} by {owner}",
                Reasoning = "A TCP snapshot identifies a peer, not connection direction, service ownership or malicious intent.",
                Confidence = 0.65, Tier = DetectionTier.Tier2Indicator,
                AuthorizedResponse = ResponseAction.LogOnly,
                ProcessName = name, ProcessId = pid,
                Metadata = metadata
            };
        }

        private string? TryGetProcessName(int pid)
        {
            if (pid <= 4) return pid == 4 ? "System" : null;
            try
            {
                using var p = Process.GetProcessById(pid);
                return p.ProcessName;
            }
            catch (Exception ex)
            {
                // The process can exit between the table read and this lookup.
                _logger.LogDebug(ex, "[OutboundConnectionWhitelist] Process name lookup failed for PID {Pid}", pid);
                return null;
            }
        }

        protected override Task ExecuteAsync(CancellationToken ct) =>
            Task.WhenAll(SampleAsync(ct), _policyAudit.RunAsync(ct));

        private async Task SampleAsync(CancellationToken ct)
        {
            _logger.LogInformation("[OutboundConnectionWhitelist] Started");

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(30000, ct);

                    foreach (var key in _recent.Where(kv => _clock.Elapsed - kv.Value >= TimeSpan.FromMinutes(5)).Select(kv => kv.Key).ToArray())
                        _recent.Remove(key);
                    await ScanOutboundConnections(ct);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[OutboundConnectionWhitelist] Error"); }
            }
        }

        private async Task ScanOutboundConnections(CancellationToken ct)
        {
            try
            {
                // Native TCP table instead of "netstat -n -p TCP": the state word is localized in netstat output,
                // so "ESTABLISHED" was never found on a non-English Windows. Collect first, emit after: the visitor
                // cannot await.
                var candidates = new List<ConnectionRow>();
                var generations = new Dictionary<int, long>();
                bool readable = NativeConnectionTable.Enumerate(includeUdp: false, row =>
                {
                    if (!IsAuditPeer(row)) return true;
                    if (!generations.TryGetValue(row.Pid, out long born))
                        generations[row.Pid] = born = SecurityValidation.TryGetProcessCreationTime(row.Pid);
                    var key = (row.Pid, born, row.RemoteAddress, row.RemotePort, row.LocalAddress, row.LocalPort);
                    if (_recent.ContainsKey(key)) return true;
                    if (_recent.Count >= 4096) _recent.Clear();
                    _recent[key] = _clock.Elapsed;
                    candidates.Add(row);
                    return candidates.Count < 256; // bounded per scan
                });
                if (!readable) { Progress.Failed("TCP tables unavailable"); return; }
                bool mapped = candidates.Count == 0 || _serviceMap.TryRefresh(TimeSpan.Zero, ct);
                var modules = new Dictionary<ConnectionRow, string?>();
                if (mapped)
                {
                    foreach (var socket in candidates)
                        if (_serviceMap.TryGetServicesForPid(socket.Pid, out _)) modules[socket] = null;
                    try { NativeConnectionTable.ReadServiceModules(modules); }
                    catch (Exception ex) { _logger.LogDebug(ex, "TCP module lookup unavailable"); }
                }
                var peers = new List<object>();
                foreach (var row in candidates)
                {
                    if (ct.IsCancellationRequested) return;
                    int pid = row.Pid;
                    var name = TryGetProcessName(pid);
                    string? image = null;
                    if (mapped && pid > 4)
                    {
                        try { image = SecurityValidation.GetProcessImagePath(pid); }
                        catch (Exception ex) { _logger.LogDebug(ex, "TCP owner image unavailable"); }
                    }
                    bool stable = pid == 4 || (generations[pid] > 0 &&
                        SecurityValidation.TryGetProcessCreationTime(pid) == generations[pid]);
                    IReadOnlyList<string> services = mapped && stable && _serviceMap.TryGetServicesForPid(pid, out var hosted)
                        ? hosted : Array.Empty<string>();
                    var entry = BuildDetection(row.RemoteAddress + ":" + row.RemotePort,
                        row.RemoteAddress.Trim('[', ']'), pid, stable ? name : null, services);
                    modules.TryGetValue(row, out string? module);
                    entry.Metadata["ServiceAttribution"] = Attribution(services, module, entry.Metadata);
                    if (_policyAudit.Filters is InternetFilterAudit filters)
                    {
                        entry.Metadata.TryGetValue("ServiceModule", out var service);
                        entry.Metadata["FirewallPermitEvidence"] = filters.Observe(_policyAudit.Snapshot, pid,
                            stable ? image : null, services.Count != 0, service, row.RemoteAddress, row.RemotePort);
                    }
                    peers.Add(new { row.LocalAddress, row.LocalPort, entry.ProcessName, entry.ProcessId, entry.Metadata, row.RemotePort });
                }
                // One bounded journal record per scan, never a popup or detection input.
                if (peers.Count > 0)
                    await _journal.LogEventAsync("public_tcp_sample", new
                    {
                        Peers = peers, SampleLimitReached = peers.Count == 256,
                        ServiceAttribution = "PerPeer", Direction = "Unknown", Enforcement = "None"
                    });
                if (mapped) Progress.Succeeded(peers.Count);
                else Progress.Failed("Service inventory unavailable");
            }
            catch (Exception ex) { Progress.Failed(ex.GetType().Name); _logger.LogDebug(ex, "[OutboundConnectionWhitelist] Scan error"); }
        }
    }
}
