using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace Gnyida.Core
{
    /// <summary>
    /// Remote-input source monitor (SYSTEM service). Complements UsbHidWhitelist (physical HID only)
    /// and InputIntegrityGuard (injected-input bursts, user session). Three signals, all Tier2 / LogOnly:
    ///
    ///   1. New non-physical input device: a Keyboard/Mouse/HIDClass device enumerated under ROOT or SWD
    ///      (software-enumerated) that was not present at startup. Virtual HID drivers (vmulti, ViGEm,
    ///      virtual-keyboard/mouse drivers used by remote tools) install this way.
    ///   2. Remote session: an active Windows session whose client protocol is not the local console
    ///      (RDP). Detected from the session protocol, not from a process name.
    ///   3. Remote-control tool running: a process whose name matches a known remote-control tool.
    ///      This is a HINT only, because an attacker controls the binary name. It is reported at lower
    ///      confidence and says so. A renamed tool will not match.
    ///
    /// None of these prove malice; remote control is often legitimate. They exist so an operator sees
    /// remote input sources and so the correlation engine can chain them with injected-input events.
    /// Devices and sessions present at startup are baselined (and logged) like UsbHidWhitelist.
    /// </summary>
    public sealed class RemoteInputSourceMonitor : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<RemoteInputSourceMonitor> _logger;

        private readonly HashSet<string> _baselineVirtualDevices = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _alertedVirtualDevices = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _alertedSessions = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _alertedTools = new(StringComparer.OrdinalIgnoreCase);

        private static readonly string[] InputClasses = { "Keyboard", "Mouse", "HIDClass" };

        // Name hints only. See class summary.
        private static readonly string[] RemoteToolNames =
        {
            "anydesk", "teamviewer", "teamviewer_service", "rustdesk", "ultraviewer", "ultraviewer_service",
            "winvnc", "tvnserver", "vncserver", "tightvnc", "uvnc_service", "radmin", "rserver3",
            "parsecd", "splashtop", "srservice", "supremo", "screenconnect.clientservice", "mstsc",
            "meshagent", "synergys", "barrier", "deskflow", "sunshine", "spacedeskservice", "msra"
        };

        #region P/Invoke
        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSEnumerateSessions(IntPtr hServer, int reserved, int version, out IntPtr ppSessionInfo, out int count);

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSQuerySessionInformation(IntPtr hServer, int sessionId, int infoClass, out IntPtr ppBuffer, out int bytesReturned);

        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr memory);

        [StructLayout(LayoutKind.Sequential)]
        private struct WTS_SESSION_INFO
        {
            public int SessionId;
            [MarshalAs(UnmanagedType.LPStr)] public string pWinStationName;
            public int State;
        }

        private const int WTSActive = 0;
        private const int WTSClientProtocolType = 16;     // 0 = console, 1 = legacy, 2 = RDP
        #endregion

        public RemoteInputSourceMonitor(DetectionEngine de, ILogger<RemoteInputSourceMonitor> l)
        {
            _detectionEngine = de;
            _logger = l;
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[RemoteInputSourceMonitor] Started");

            foreach (var dev in EnumerateVirtualInputDevices())
            {
                _baselineVirtualDevices.Add(dev);
                _logger.LogInformation("[RemoteInputSourceMonitor] Baseline virtual input device: {Dev}", dev);
            }
            // Sessions and tools present at startup are reported once, not baselined silently.
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await CheckVirtualDevicesAsync().ConfigureAwait(false);
                    await CheckRemoteSessionsAsync().ConfigureAwait(false);
                    await CheckRemoteToolsAsync().ConfigureAwait(false);
                    await Task.Delay(15000, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[RemoteInputSourceMonitor] Error"); }
            }
        }

        #region 1. Virtual input devices
        internal static List<string> EnumerateVirtualInputDevices()
        {
            var result = new List<string>();
            foreach (var enumerator in new[] { "ROOT", "SWD" })
            {
                try
                {
                    using var root = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Enum\{enumerator}");
                    if (root == null) continue;
                    foreach (var devName in root.GetSubKeyNames())
                    {
                        try
                        {
                            using var dev = root.OpenSubKey(devName);
                            if (dev == null) continue;
                            foreach (var inst in dev.GetSubKeyNames())
                            {
                                using var instKey = dev.OpenSubKey(inst);
                                var cls = instKey?.GetValue("Class") as string;
                                if (cls != null && InputClasses.Contains(cls, StringComparer.OrdinalIgnoreCase))
                                    result.Add($"{enumerator}\\{devName}\\{inst}");
                            }
                        }
                        catch (Exception ex) { BestEffort.Debug(ex, "RemoteInputSourceMonitor.EnumerateVirtualInputDevices.device"); }
                    }
                }
                catch (Exception ex) { BestEffort.Debug(ex, "RemoteInputSourceMonitor.EnumerateVirtualInputDevices"); }
            }
            return result;
        }

        private async Task CheckVirtualDevicesAsync()
        {
            foreach (var dev in EnumerateVirtualInputDevices())
            {
                if (_baselineVirtualDevices.Contains(dev) || !_alertedVirtualDevices.Add(dev)) continue;

                _logger.LogWarning("[RemoteInputSourceMonitor] New software-enumerated input device: {Dev}", dev);
                await _detectionEngine.EmitAsync(new DetectionEvent
                {
                    RuleName = "Remote Input: New Virtual Input Device",
                    Evidence = $"Software-enumerated input device '{dev}' appeared after startup.",
                    Reasoning = "A Keyboard/Mouse/HID device was enumerated by software (ROOT/SWD) rather than by physical " +
                                "hardware. Virtual HID drivers installed by remote-control, game-streaming and input-sharing " +
                                "tools do this, and so can a rogue driver that feeds keystrokes. Common legitimate causes " +
                                "exist, so no action is taken.",
                    Confidence = 0.55,
                    Tier = DetectionTier.Tier2Indicator,
                    AuthorizedResponse = ResponseAction.LogOnly,
                    ProcessName = "SYSTEM", ProcessId = 0,
                    SignalType = SignalType.PhantomKeystroke,
                    Metadata = new Dictionary<string, string> { ["DeviceId"] = dev, ["Action"] = "LogOnly" }
                }).ConfigureAwait(false);
            }
        }
        #endregion

        #region 2. Remote sessions
        private async Task CheckRemoteSessionsAsync()
        {
            foreach (var (sessionId, protocol) in GetActiveRemoteSessions())
            {
                var key = $"{sessionId}:{protocol}";
                if (!_alertedSessions.Add(key)) continue;

                _logger.LogWarning("[RemoteInputSourceMonitor] Active remote session {Id} (protocol {Protocol})", sessionId, protocol);
                await _detectionEngine.EmitAsync(new DetectionEvent
                {
                    RuleName = "Remote Input: Active Remote Session",
                    Evidence = $"Session {sessionId} is active with client protocol {protocol} (2 = RDP). Input in this session comes from a remote client.",
                    Reasoning = "Detected from the Windows session protocol, not from a process name. Remote Desktop is a " +
                                "legitimate feature, so this is informational. Unexpected remote sessions should be investigated.",
                    Confidence = 0.50,
                    Tier = DetectionTier.Tier2Indicator,
                    AuthorizedResponse = ResponseAction.LogOnly,
                    ProcessName = "SYSTEM", ProcessId = 0,
                    SignalType = SignalType.PhantomKeystroke,
                    Metadata = new Dictionary<string, string>
                    {
                        ["SessionId"] = sessionId.ToString(),
                        ["ClientProtocol"] = protocol.ToString(),
                        ["Action"] = "LogOnly"
                    }
                }).ConfigureAwait(false);
            }
        }

        private static List<(int SessionId, int Protocol)> GetActiveRemoteSessions()
        {
            var list = new List<(int, int)>();
            IntPtr buf = IntPtr.Zero;
            try
            {
                if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out buf, out int count)) return list;
                int size = Marshal.SizeOf<WTS_SESSION_INFO>();
                for (int i = 0; i < count; i++)
                {
                    var info = Marshal.PtrToStructure<WTS_SESSION_INFO>(IntPtr.Add(buf, i * size));
                    if (info.State != WTSActive) continue;
                    if (!WTSQuerySessionInformation(IntPtr.Zero, info.SessionId, WTSClientProtocolType, out var p, out int len)) continue;
                    try
                    {
                        if (len >= 2)
                        {
                            int protocol = Marshal.ReadInt16(p);
                            if (protocol != 0) list.Add((info.SessionId, protocol));
                        }
                    }
                    finally { WTSFreeMemory(p); }
                }
            }
            catch (Exception ex) { BestEffort.Debug(ex, "RemoteInputSourceMonitor.GetActiveRemoteSessions"); }
            finally { if (buf != IntPtr.Zero) WTSFreeMemory(buf); }
            return list;
        }
        #endregion

        #region 3. Remote-control tool processes (name hint)
        private async Task CheckRemoteToolsAsync()
        {
            foreach (var proc in Process.GetProcesses())
            {
                try
                {
                    var name = proc.ProcessName;
                    if (!RemoteToolNames.Contains(name, StringComparer.OrdinalIgnoreCase)) continue;
                    var key = $"{name}:{proc.Id}";
                    if (!_alertedTools.Add(key)) continue;

                    await _detectionEngine.EmitAsync(new DetectionEvent
                    {
                        RuleName = "Remote Input: Remote-Control Tool Running",
                        Evidence = $"Process '{name}' (PID {proc.Id}) matches a known remote-control tool name.",
                        Reasoning = "Name hint only: an attacker controls the binary name, so a renamed tool will not match and a " +
                                    "match does not prove remote control is in use. Treat as context for injected-input events " +
                                    "from InputIntegrityGuard.",
                        Confidence = 0.35,
                        Tier = DetectionTier.Tier2Indicator,
                        AuthorizedResponse = ResponseAction.LogOnly,
                        ProcessName = name, ProcessId = proc.Id,
                        SignalType = SignalType.PhantomKeystroke,
                        Metadata = new Dictionary<string, string> { ["Match"] = "name-hint", ["Action"] = "LogOnly" }
                    }).ConfigureAwait(false);
                }
                catch (Exception ex) { BestEffort.Debug(ex, "RemoteInputSourceMonitor.CheckRemoteToolsAsync"); }
                finally { proc.Dispose(); }
            }
        }
        #endregion
    }
}
