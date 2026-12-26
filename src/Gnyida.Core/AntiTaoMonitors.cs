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
    // Outbound Connection Whitelist - enforces or monitors outbound connections
    // against a whitelist of allowed subnets. Nuclear option for implant exfiltration.
    // 
    public sealed class OutboundConnectionWhitelist : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly GnyidaConfig _config;
        private readonly ILogger<OutboundConnectionWhitelist> _logger;

        private readonly ConcurrentDictionary<string, DateTime> _alertedIps = new();

        // Hardcoded defaults - in production, read from Gnyida.AllowedOutboundSubnets
        private static readonly (uint Network, uint Mask)[] AllowedSubnets = new[]
        {
            ParseCidr("142.250.0.0/16"),   // Google
            ParseCidr("162.159.0.0/16"),   // Cloudflare
            ParseCidr("54.84.0.0/16"),     // AWS us-east-1
            ParseCidr("35.0.0.0/8"),       // Google Cloud
            ParseCidr("140.82.0.0/16"),    // GitHub
            ParseCidr("185.199.0.0/16"),   // GitHub Pages
            ParseCidr("20.0.0.0/8"),       // Microsoft Azure
            ParseCidr("52.0.0.0/8"),       // AWS
            ParseCidr("104.0.0.0/8"),      // Cloudflare/Akamai
            ParseCidr("13.0.0.0/8"),       // Microsoft
            ParseCidr("192.168.0.0/16"),   // LAN
            ParseCidr("10.0.0.0/8"),       // LAN
            ParseCidr("172.16.0.0/12"),    // LAN
            ParseCidr("127.0.0.0/8"),      // Localhost
        };

        // Whether to actively enforce via Windows Firewall (nuclear option)
        private bool _enforcementMode;
        private bool _firewallRuleCreated;

        private const string FirewallRuleName = "Gnyida-OutboundWhitelist-Block";

        private readonly ServiceProcessMap _serviceMap;

        public OutboundConnectionWhitelist(DetectionEngine de, GnyidaConfig config, ServiceProcessMap serviceMap, ILogger<OutboundConnectionWhitelist> l)
        {
            _detectionEngine = de; _config = config; _serviceMap = serviceMap; _logger = l;
        }

        /// <summary>
        /// Builds the Tier2 detection for one non-allow-listed connection, attributed to the PID that owns the
        /// socket (from the TCP table) and the services that PID hosts. Earlier releases reported every hit as
        /// "SYSTEM"/PID 0, which hid the owner. Pure (InternalsVisibleTo Gnyida.Tests).
        /// </summary>
        internal static DetectionEvent BuildDetection(string remoteEndpoint, string remoteIp, int pid,
            string? processName, IReadOnlyList<string> services)
        {
            string name = string.IsNullOrWhiteSpace(processName) ? "unknown" : processName!;
            string owner = services.Count > 0
                ? $"'{name}' (PID {pid}, services: {string.Join(", ", services)})"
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
                RuleName = "Outbound Whitelist: Connection to Non-Whitelisted IP",
                Evidence = $"Established TCP connection to {remoteEndpoint} by {owner} - IP not in allowed subnets",
                Reasoning = "An outbound connection was established to an IP address not in the configured " +
                            "whitelist of allowed subnets. This may indicate implant C2 communication, " +
                            "data exfiltration, or unauthorized network activity.",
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

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[OutboundConnectionWhitelist] Started");

            // Check enforcement mode from registry (Gnyida.OutboundWhitelistEnforced)
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\Gnyida\Config");
                var val = key?.GetValue("OutboundWhitelistEnforced");
                _enforcementMode = val is int v && v == 1;
            }
            catch { _enforcementMode = false; }

            if (_enforcementMode)
            {
                _logger.LogWarning("[OutboundConnectionWhitelist] ENFORCEMENT MODE - creating firewall block rule");
                CreateFirewallBlockRule();
            }
            else
            {
                _logger.LogInformation("[OutboundConnectionWhitelist] Monitor-only mode - scanning netstat");
            }

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(30000, ct);

                    if (!_enforcementMode)
                    {
                        await ScanOutboundConnections(ct);
                    }

                    // Prune old alerted IPs (older than 5 minutes)
                    var stale = _alertedIps.Where(kv => DateTime.UtcNow - kv.Value > TimeSpan.FromMinutes(5))
                        .Select(kv => kv.Key).ToList();
                    foreach (var ip in stale) _alertedIps.TryRemove(ip, out _);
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
                var candidates = new List<(string Endpoint, string RemoteIp, int Pid)>();
                NativeConnectionTable.Enumerate(includeUdp: false, row =>
                {
                    if (!row.IsEstablished || row.IsIpv6) return true; // the allow-list is IPv4 subnets
                    if (!IPAddress.TryParse(row.RemoteAddress, out var remoteIp)) return true;
                    if (IsAllowed(remoteIp)) return true;
                    if (_alertedIps.ContainsKey(row.RemoteAddress)) return true;
                    candidates.Add((row.RemoteAddress + ":" + row.RemotePort, row.RemoteAddress, row.Pid));
                    return candidates.Count < 256; // bounded per scan
                });
                if (candidates.Count > 0)
                    _serviceMap.Refresh(ct: ct);
                foreach (var (remoteEndpoint, remoteIpStr, pid) in candidates)
                {
                    if (ct.IsCancellationRequested) return;
                    if (_alertedIps.ContainsKey(remoteIpStr)) continue;
                    _alertedIps[remoteIpStr] = DateTime.UtcNow;
                    IReadOnlyList<string> services = _serviceMap.TryGetServicesForPid(pid, out var hosted)
                        ? hosted : Array.Empty<string>();
                    await _detectionEngine.EmitAsync(
                        BuildDetection(remoteEndpoint, remoteIpStr, pid, TryGetProcessName(pid), services));
                }
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[OutboundConnectionWhitelist] Scan error"); }
        }

        /// <summary>
        /// Creates a Windows Firewall outbound block rule that blocks ALL traffic
        /// except whitelisted subnets + localhost + LAN. The nuclear option.
        /// </summary>
        private void CreateFirewallBlockRule()
        {
            if (_firewallRuleCreated) return;
            try
            {
                // Build allowed remote addresses string for the allow rule
                var allowedAddresses = string.Join(",",
                    AllowedSubnets.Select(s =>
                    {
                        var network = new IPAddress(BitConverter.GetBytes(s.Network)).ToString();
                        int prefix = CountBits(s.Mask);
                        return $"{network}/{prefix}";
                    }));

                // Strategy: Create a BLOCK ALL outbound rule, then an ALLOW rule for whitelisted
                // Windows Firewall processes rules in order: Allow rules take precedence over Block

                // First: Allow rule for whitelisted subnets
                var allowPsi = new ProcessStartInfo(SystemTools.System32("netsh.exe"),
                    $"advfirewall firewall add rule name=\"Gnyida-OutboundWhitelist-Allow\" " +
                    $"dir=out action=allow remoteip=\"{allowedAddresses}\"")
                {
                    CreateNoWindow = true, UseShellExecute = false
                };
                using (var p = Process.Start(allowPsi))
                    p?.WaitForExit(5000);

                // Then: Block everything else
                var blockPsi = new ProcessStartInfo(SystemTools.System32("netsh.exe"),
                    $"advfirewall firewall add rule name=\"{FirewallRuleName}\" " +
                    "dir=out action=block remoteip=any")
                {
                    CreateNoWindow = true, UseShellExecute = false
                };
                using (var p = Process.Start(blockPsi))
                    p?.WaitForExit(5000);

                _firewallRuleCreated = true;
                _logger.LogWarning("[OutboundConnectionWhitelist] Firewall enforcement rules created");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[OutboundConnectionWhitelist] Failed to create firewall rules");
            }
        }

        private static bool IsAllowed(IPAddress ip)
        {
            var bytes = ip.GetAddressBytes();
            if (bytes.Length != 4) return true; // Only check IPv4

            uint ipInt = (uint)(bytes[0] << 24 | bytes[1] << 16 | bytes[2] << 8 | bytes[3]);

            foreach (var (network, mask) in AllowedSubnets)
            {
                if ((ipInt & mask) == network)
                    return true;
            }
            return false;
        }

        private static (uint Network, uint Mask) ParseCidr(string cidr)
        {
            var parts = cidr.Split('/');
            var ip = IPAddress.Parse(parts[0]);
            var prefixLen = int.Parse(parts[1]);
            var ipBytes = ip.GetAddressBytes();
            uint ipInt = (uint)(ipBytes[0] << 24 | ipBytes[1] << 16 | ipBytes[2] << 8 | ipBytes[3]);
            uint mask = prefixLen == 0 ? 0 : 0xFFFFFFFF << (32 - prefixLen);
            return (ipInt & mask, mask);
        }

        private static int CountBits(uint mask)
        {
            int count = 0;
            while (mask != 0)
            {
                count += (int)(mask & 1);
                mask >>= 1;
            }
            return count;
        }
    }
}
