using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core
{
    public class UsbDevice
    {
        public string DeviceId { get; set; } = string.Empty;
        public string Name { get; set; } = string.Empty;
        public string Vid { get; set; } = string.Empty;
        public string Pid { get; set; } = string.Empty;
        public string SerialNumber { get; set; } = string.Empty;
        public bool IsHid { get; set; }
        public bool IsMassStorage { get; set; }
        public bool IsComposite { get; set; }
        public bool IsFailedEnumeration { get; set; }
    }

    public class UsbDeviceFingerprinter : Microsoft.Extensions.Hosting.BackgroundService
    {
        private readonly HashSet<string> _baseline = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _trustedVidPid;
        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<UsbDeviceFingerprinter>? _logger;

        // Built-in trusted storage VID:PID (operator can extend via Gnyida:TrustedUsbDevices)
        private static readonly string[] DefaultTrustedUsb = new[]
        {
            "0951:1666", // Kingston DataTraveler 3.0 (common Ventoy stick)
        };

        public UsbDeviceFingerprinter(
            DetectionEngine detectionEngine,
            GnyidaConfig? config = null,
            ILogger<UsbDeviceFingerprinter>? logger = null)
        {
            _detectionEngine = detectionEngine;
            _logger = logger;
            _trustedVidPid = BuildTrustedSet(config?.TrustedUsbDevices);
        }

        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            foreach (var d in GetConnectedUsbDevices()) _baseline.Add(d.DeviceId);
            _logger?.LogInformation("[UsbDeviceFingerprinter] Baseline {Count} USB devices; {Trusted} trusted VID:PID.",
                _baseline.Count, _trustedVidPid.Count);
            while (!stoppingToken.IsCancellationRequested)
            {
                try { await Task.Delay(TimeSpan.FromSeconds(30), stoppingToken).ConfigureAwait(false); }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { break; }
                await PollUsbDevicesAsync(stoppingToken).ConfigureAwait(false);
            }
        }

        private static HashSet<string> BuildTrustedSet(string[]? configured)
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var entry in DefaultTrustedUsb.Concat(configured ?? Array.Empty<string>()))
            {
                var normalized = NormalizeVidPid(entry);
                if (normalized != null)
                    set.Add(normalized);
            }
            return set;
        }

        /// <summary>Accepts "0951:1666", "VID_0951&PID_1666", "0951-1666".</summary>
        internal static string? NormalizeVidPid(string? raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return null;
            var s = raw!.Trim().ToUpperInvariant()
                .Replace("VID_", "")
                .Replace("PID_", "")
                .Replace("&", ":")
                .Replace("-", ":")
                .Replace(" ", "");
            var parts = s.Split(new[] { ':' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length != 2) return null;
            if (parts[0].Length != 4 || parts[1].Length != 4) return null;
            return $"{parts[0]}:{parts[1]}";
        }

        private async Task PollUsbDevicesAsync(CancellationToken cancellationToken)
        {
            try
            {
                var currentDevices = GetConnectedUsbDevices();
                foreach (var dev in currentDevices)
                {
                    if (!_baseline.Contains(dev.DeviceId))
                    {
                        await ProcessNewDeviceAsync(dev, cancellationToken).ConfigureAwait(false);
                        _baseline.Add(dev.DeviceId);
                    }
                }

            }
            catch (Exception ex)
            {
                _logger?.LogDebug(ex, "[UsbDeviceFingerprinter] Poll error");
            }
        }

        /// <summary>
        /// v1.6.9 / v1.7.2: True failed-enumeration only - VID_0000 or real Windows failure
        /// descriptions. Never treats blank friendly names as failed (that caused disable FPs).
        /// </summary>
        internal static bool IsFailedEnumerationDevice(UsbDevice dev)
        {
            if (dev.IsFailedEnumeration) return true;
            return IsFailedEnumerationSignals(dev.Vid, dev.Name);
        }

        /// <summary>
        /// Pure classification used by enumeration and tests.
        /// Windows labels real failures as e.g. "Unknown USB Device (Device Descriptor Request Failed)".
        /// A bare blank name is NOT a failure.
        /// </summary>
        internal static bool IsFailedEnumerationSignals(string? vid, string? name)
        {
            if (vid != null && vid.Equals("0000"))
                return true;

            if (string.IsNullOrWhiteSpace(name))
                return false;

            // Exact Windows USB failure substrings (usb.inf device_descriptor_failure etc.)
            if (name!.Contains("Device Descriptor Request Failed"))
                return true;
            if (name.Contains("Device Descriptor Failure"))
                return true;
            if (name.Contains("Port Reset Failed"))
                return true;
            if (name.Contains("Set Address Failed"))
                return true;

            // Windows always appends a parenthetical reason for unknown/failed USB devices.
            // Require the parenthesis so we never match an invented bare "Unknown USB Device".
            if (name.StartsWith("Unknown USB Device (", StringComparison.Ordinal))
                return true;

            return false;
        }

        private async Task ProcessNewDeviceAsync(UsbDevice dev, CancellationToken cancellationToken)
        {
            string ruleName = "USB: New Device Connected";
            string evidence = $"USB device '{dev.Name}' with VID {dev.Vid} PID {dev.Pid} connected.";
            double confidence = 0.40;
            DetectionTier tier = DetectionTier.Tier2Indicator;
            ResponseAction response = ResponseAction.LogOnly;
            var vidPid = $"{dev.Vid}:{dev.Pid}";

            // Failed enumeration is an observation here; this legacy poller is not an action owner.
            if (IsFailedEnumerationDevice(dev))
            {
                ruleName = "USB: Failed Device Enumeration";
                evidence = $"USB device failed descriptor enumeration: '{dev.Name}' " +
                           $"(VID {dev.Vid} PID {dev.Pid}, InstanceId={dev.DeviceId}). " +
                           "Windows could not read the device identity - flaky port/cable, " +
                           "or hostile hardware that refuses to identify.";
                confidence = 0.82;
                tier = DetectionTier.Tier1Behavioral;
            }
            else if (_trustedVidPid.Contains(vidPid))
            {
                ruleName = "USB: Trusted Device Connected";
                evidence = $"Trusted USB device '{dev.Name}' (VID {dev.Vid} PID {dev.Pid}) connected - allowlisted.";
                confidence = 0.15;
                tier = DetectionTier.Tier2Indicator;
                response = ResponseAction.LogOnly;
            }
            else if (dev.IsComposite)
            {
                ruleName = "USB: New Composite Device";
                evidence = $"New composite USB device '{dev.Name}' (VID {dev.Vid}) connected.";
                confidence = 0.75;
                tier = DetectionTier.Tier1Behavioral;
            }
            else if (dev.IsMassStorage)
            {
                ruleName = "USB: New Mass Storage Device";
                evidence = $"New mass storage USB device '{dev.Name}' (VID {dev.Vid} PID {dev.Pid}) connected.";
                confidence = 0.50;
                tier = DetectionTier.Tier2Indicator;
            }

            var detection = new DetectionEvent
            {
                RuleName = ruleName,
                ProcessName = "GnyidaService.exe",
                ProcessId = System.Net48Environment.ProcessId,
                Confidence = confidence,
                Tier = tier,
                AuthorizedResponse = response,
                Evidence = evidence,
                Reasoning = $"New unbaselined USB device detected at runtime. Action tier resolved to {tier}.",
                Metadata = new Dictionary<string, string>
                {
                    { "VID", dev.Vid },
                    { "PID", dev.Pid },
                    { "DeviceName", dev.Name ?? "" },
                    { "Serial", dev.SerialNumber ?? "" },
                    { "DeviceId", dev.DeviceId ?? "" },
                    { "FailedEnumeration", IsFailedEnumerationDevice(dev).ToString() },
                    { "Trusted", _trustedVidPid.Contains(vidPid).ToString() }
                }
            };

            cancellationToken.ThrowIfCancellationRequested();
            await _detectionEngine.EmitAsync(detection).ConfigureAwait(false);
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SP_DEVINFO_DATA
        {
            public int cbSize;
            public Guid classGuid;
            public int devInst;
            public IntPtr reserved;
        }

        [DllImport("setupapi.dll", CharSet = CharSet.Auto)]
        private static extern IntPtr SetupDiGetClassDevs(
            ref Guid ClassGuid,
            string? Enumerator,
            IntPtr hwndParent,
            int Flags);

        [DllImport("setupapi.dll", SetLastError = true)]
        private static extern bool SetupDiEnumDeviceInfo(
            IntPtr DeviceInfoSet,
            int MemberIndex,
            ref SP_DEVINFO_DATA DeviceInfoData);

        [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern bool SetupDiGetDeviceInstanceId(
            IntPtr DeviceInfoSet,
            ref SP_DEVINFO_DATA DeviceInfoData,
            [Out] System.Text.StringBuilder? DeviceInstanceId,
            int DeviceInstanceIdSize,
            out int RequiredSize);

        [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern bool SetupDiGetDeviceRegistryProperty(
            IntPtr DeviceInfoSet,
            ref SP_DEVINFO_DATA DeviceInfoData,
            int Property,
            out int PropertyRegDataType,
            byte[]? PropertyBuffer,
            int PropertyBufferSize,
            out int RequiredSize);

        [DllImport("setupapi.dll", SetLastError = true)]
        private static extern bool SetupDiDestroyDeviceInfoList(IntPtr DeviceInfoSet);

        private const int DIGCF_PRESENT = 0x00000002;
        private const int DIGCF_ALLCLASSES = 0x00000004;

        private const int SPDRP_DEVICEDESC = 0x00000000;
        private const int SPDRP_CLASSGUID = 0x00000008;
        private static readonly Guid HidClassGuid = new("745a17a0-74d3-11d0-b6fe-00a0c90f57da");
        private const int SPDRP_SERVICE = 0x00000004;
        private const int SPDRP_FRIENDLYNAME = 0x0000000C;

        private static string GetDeviceProperty(IntPtr deviceInfoSet, ref SP_DEVINFO_DATA deviceInfoData, int property)
        {
            int requiredSize = 0;
            SetupDiGetDeviceRegistryProperty(deviceInfoSet, ref deviceInfoData, property, out _, null, 0, out requiredSize);
            if (requiredSize > 0)
            {
                byte[] buffer = new byte[requiredSize];
                if (SetupDiGetDeviceRegistryProperty(deviceInfoSet, ref deviceInfoData, property, out _, buffer, buffer.Length, out _))
                {
                    return System.Text.Encoding.Unicode.GetString(buffer).TrimEnd('\0');
                }
            }
            return string.Empty;
        }

        private static string GetDeviceInstanceId(IntPtr deviceInfoSet, ref SP_DEVINFO_DATA deviceInfoData)
        {
            int requiredSize = 0;
            SetupDiGetDeviceInstanceId(deviceInfoSet, ref deviceInfoData, null, 0, out requiredSize);
            if (requiredSize > 0)
            {
                var sb = new System.Text.StringBuilder(requiredSize);
                if (SetupDiGetDeviceInstanceId(deviceInfoSet, ref deviceInfoData, sb, sb.Capacity, out _))
                {
                    return sb.ToString();
                }
            }
            return string.Empty;
        }

        private List<UsbDevice> GetConnectedUsbDevices()
        {
            var list = new List<UsbDevice>();
            IntPtr deviceInfoSet;
            try
            {
                // setupapi.dll is absent on some heavily stripped Windows images. Guard the very
                // first P/Invoke so a DllNotFoundException degrades to "no USB devices" instead of
                // faulting the constructor (which would take down service startup via DI).
                Guid emptyGuid = Guid.Empty;
                deviceInfoSet = SetupDiGetClassDevs(ref emptyGuid, "USB", IntPtr.Zero, DIGCF_PRESENT | DIGCF_ALLCLASSES);
            }
            catch
            {
                return list; // USB enumeration facility unavailable - skip gracefully.
            }
            if (deviceInfoSet == (IntPtr)(-1))
            {
                return list;
            }

            try
            {
                var deviceInfoData = new SP_DEVINFO_DATA();
                deviceInfoData.cbSize = Marshal.SizeOf(deviceInfoData);
                int index = 0;

                while (SetupDiEnumDeviceInfo(deviceInfoSet, index, ref deviceInfoData))
                {
                    index++;
                    string instanceId = GetDeviceInstanceId(deviceInfoSet, ref deviceInfoData);
                    if (string.IsNullOrEmpty(instanceId)) continue;

                    string vid = "";
                    string pid = "";
                    string serial = "";

                    var parts = instanceId.Split('\\');
                    if (parts.Length >= 2)
                    {
                        var hardwareId = parts[1];
                        var vidIdx = hardwareId.IndexOf("VID_", StringComparison.Ordinal);
                        if (vidIdx != -1 && hardwareId.Length >= vidIdx + 8)
                        {
                            vid = hardwareId.Substring(vidIdx + 4, 4);
                        }
                        var pidIdx = hardwareId.IndexOf("PID_", StringComparison.Ordinal);
                        if (pidIdx != -1 && hardwareId.Length >= pidIdx + 8)
                        {
                            pid = hardwareId.Substring(pidIdx + 4, 4);
                        }
                    }
                    if (parts.Length >= 3)
                    {
                        serial = parts[2];
                    }

                    string name = GetDeviceProperty(deviceInfoSet, ref deviceInfoData, SPDRP_FRIENDLYNAME);
                    if (string.IsNullOrEmpty(name))
                    {
                        name = GetDeviceProperty(deviceInfoSet, ref deviceInfoData, SPDRP_DEVICEDESC);
                    }
                    // v1.7.2: Do NOT invent "Unknown USB Device" for blank descriptions.
                    // That string was previously treated as failed-enumeration and caused
                    // legitimate devices with empty friendly/device names to be disabled.

                    string classGuidStr = GetDeviceProperty(deviceInfoSet, ref deviceInfoData, SPDRP_CLASSGUID);
                    string service = GetDeviceProperty(deviceInfoSet, ref deviceInfoData, SPDRP_SERVICE);

                    // GUIDs and service names are case-insensitive; SetupAPI does not fix their casing.
                    bool isHid = (Guid.TryParse(classGuidStr, out var classGuid) && classGuid == HidClassGuid) ||
                                 string.Equals(service, "HidUsb", StringComparison.OrdinalIgnoreCase);

                    bool isMassStorage = string.Equals(service, "USBSTOR", StringComparison.OrdinalIgnoreCase);
                    bool isComposite = string.Equals(service, "usbccgp", StringComparison.OrdinalIgnoreCase);

                    bool isFailedEnum = IsFailedEnumerationSignals(vid, name);

                    list.Add(new UsbDevice
                    {
                        DeviceId = instanceId,
                        Name = name,
                        Vid = vid,
                        Pid = pid,
                        SerialNumber = serial,
                        IsHid = isHid,
                        IsMassStorage = isMassStorage,
                        IsComposite = isComposite,
                        IsFailedEnumeration = isFailedEnum
                    });
                }
            }
            catch (Exception ex) {
                // Degrade gracefully
                _logger?.LogDebug(ex, "[UsbDeviceFingerprinter] GetConnectedUsbDevices failed");
            }
            finally
            {
                SetupDiDestroyDeviceInfoList(deviceInfoSet);
            }

            return list;
        }

    }
}
