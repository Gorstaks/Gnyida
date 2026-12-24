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
}
