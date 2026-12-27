using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core
{
    /// <summary>
    /// Hidden-desktop (hVNC) watch. Hidden-VNC malware creates an extra desktop in the user's window station
    /// (CreateDesktop) and runs a browser or Explorer there, so it can use the victim's signed-in sessions
    /// while nothing appears on the screen the user sees.
    ///
    /// Runs in the user-session Agent: desktops belong to a window station of one session, and the service's
    /// session 0 cannot see the user's WinSta0. Every 15 s it lists the desktops of its own window station;
    /// any desktop other than Default/Winlogon/Disconnect/Screen-saver is reported once per appearance with
    /// the processes that own windows on it (a browser or explorer there scores higher). Names are never
    /// trusted as an allowlist: tools such as Sysinternals Desktops are reported too.
    /// Observe-only, Tier2 / LogOnly.
    /// </summary>
    public sealed class HiddenDesktopMonitor : BackgroundService
    {
        private static readonly TimeSpan ScanInterval = TimeSpan.FromSeconds(15);
        private const int MaxOwnersReported = 16;

        private static readonly HashSet<string> StandardDesktops = new(StringComparer.OrdinalIgnoreCase)
        {
            "Default", "Winlogon", "Disconnect", "Screen-saver",
        };

        private static readonly HashSet<string> HighValueOwners = new(StringComparer.OrdinalIgnoreCase)
        {
            "chrome", "msedge", "firefox", "brave", "opera", "vivaldi", "iexplore", "explorer",
            "outlook", "thunderbird",
        };

        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<HiddenDesktopMonitor> _logger;
        // Desktop names reported while present; a desktop that disappears and returns is reported again.
        private readonly ConcurrentDictionary<string, byte> _reported = new(StringComparer.OrdinalIgnoreCase);

        public HiddenDesktopMonitor(DetectionEngine detectionEngine, ILogger<HiddenDesktopMonitor> logger)
        {
            _detectionEngine = detectionEngine;
            _logger = logger;
        }

        internal static bool IsStandardDesktop(string? name) =>
            !string.IsNullOrEmpty(name) && StandardDesktops.Contains(name!);

        /// <summary>Builds the Tier2 report for one non-standard desktop. Pure (InternalsVisibleTo Gnyida.Tests).</summary>
        internal static DetectionEvent BuildDetection(string windowStation, string desktop,
            IReadOnlyList<(int Pid, string Name)> owners)
        {
            var shown = owners.Take(MaxOwnersReported).ToList();
            bool highValue = shown.Any(o => HighValueOwners.Contains(o.Name));
            var primary = shown.FirstOrDefault(o => HighValueOwners.Contains(o.Name));
            if (primary.Pid == 0 && shown.Count > 0) primary = shown[0];
            string ownerText = shown.Count == 0
                ? "no windows on it"
                : "windows owned by " + string.Join(", ", shown.Select(o => $"{o.Name} (PID {o.Pid})")) +
                  (owners.Count > shown.Count ? $" and {owners.Count - shown.Count} more" : "");

            var metadata = new Dictionary<string, string>
            {
                ["WindowStation"] = windowStation,
                ["Desktop"] = desktop,
                ["OwnerCount"] = owners.Count.ToString(System.Globalization.CultureInfo.InvariantCulture),
            };
            if (shown.Count > 0)
                metadata["Owners"] = string.Join(",", shown.Select(o => o.Name + ":" + o.Pid.ToString(System.Globalization.CultureInfo.InvariantCulture)));

            return new DetectionEvent
            {
                RuleName = "Hidden Desktop: Extra Desktop in User Session",
                ProcessName = primary.Pid > 0 ? primary.Name : "unknown",
                ProcessId = primary.Pid,
                Tier = DetectionTier.Tier2Indicator,
                AuthorizedResponse = ResponseAction.LogOnly,
                SignalType = SignalType.SecurityEvasion,
                Confidence = highValue ? 0.85 : shown.Count > 0 ? 0.60 : 0.45,
                Evidence = $"Desktop '{windowStation}\\{desktop}' exists next to the visible one; {ownerText}",
                Reasoning = "Hidden-VNC malware runs a browser or Explorer on a desktop the user never sees, to use " +
                            "signed-in sessions unnoticed. Some legitimate tools (virtual-desktop utilities, secure " +
                            "password prompts) also create desktops, so this is a Tier2 indicator only (LogOnly).",
                Metadata = metadata
            };
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[HiddenDesktopMonitor] Started - extra desktops in the user window station, observe-only");
            try { await Task.Delay(TimeSpan.FromSeconds(10), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }

            while (!ct.IsCancellationRequested)
            {
                try { await SweepAsync(ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[HiddenDesktopMonitor] Sweep failed"); }
                try { await Task.Delay(ScanInterval, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
        }

        private async Task SweepAsync(CancellationToken ct)
        {
            IntPtr station = GetProcessWindowStation(); // not owned by the caller; never closed
            if (station == IntPtr.Zero) return;
            string stationName = GetObjectName(station);

            var desktops = new List<string>();
            EnumDesktopProc collect = (name, _) => { if (desktops.Count < 64) desktops.Add(name); return true; };
            if (!EnumDesktopsW(station, collect, IntPtr.Zero))
            {
                _logger.LogDebug("[HiddenDesktopMonitor] EnumDesktops failed: {Error}", Marshal.GetLastWin32Error());
                return;
            }
            GC.KeepAlive(collect);

            var present = new HashSet<string>(desktops, StringComparer.OrdinalIgnoreCase);
            foreach (var gone in _reported.Keys.Where(k => !present.Contains(k)).ToList())
                _reported.TryRemove(gone, out _);

            foreach (var desktop in desktops)
            {
                ct.ThrowIfCancellationRequested();
                if (IsStandardDesktop(desktop) || _reported.ContainsKey(desktop)) continue;
                var owners = WindowOwners(desktop);
                _reported[desktop] = 0;
                await _detectionEngine.EmitAsync(BuildDetection(stationName, desktop, owners)).ConfigureAwait(false);
            }
        }

        private List<(int Pid, string Name)> WindowOwners(string desktop)
        {
            var owners = new List<(int Pid, string Name)>();
            IntPtr handle = OpenDesktopW(desktop, 0, false, DesktopReadObjects | DesktopEnumerate);
            if (handle == IntPtr.Zero)
            {
                _logger.LogDebug("[HiddenDesktopMonitor] OpenDesktop({Desktop}) failed: {Error}", desktop, Marshal.GetLastWin32Error());
                return owners;
            }
            try
            {
                var pids = new HashSet<int>();
                EnumWindowsProc collect = (hwnd, _) =>
                {
                    GetWindowThreadProcessId(hwnd, out uint pid);
                    if (pid > 0 && pids.Count < 256) pids.Add((int)pid);
                    return true;
                };
                EnumDesktopWindows(handle, collect, IntPtr.Zero);
                GC.KeepAlive(collect);
                foreach (var pid in pids)
                {
                    string name = "unknown";
                    try
                    {
                        using var p = Process.GetProcessById(pid);
                        name = p.ProcessName;
                    }
                    catch (Exception ex) { _logger.LogDebug(ex, "[HiddenDesktopMonitor] Name lookup failed for PID {Pid}", pid); }
                    owners.Add((pid, name));
                }
            }
            finally { CloseDesktop(handle); }
            return owners;
        }

        private string GetObjectName(IntPtr handle)
        {
            try
            {
                var buffer = new byte[512];
                if (GetUserObjectInformationW(handle, UoiName, buffer, buffer.Length, out int needed) && needed > 2)
                    return System.Text.Encoding.Unicode.GetString(buffer, 0, Math.Min(needed, buffer.Length)).TrimEnd('\0');
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[HiddenDesktopMonitor] Window station name lookup failed"); }
            return "WinSta0";
        }

        #region P/Invoke
        private const uint DesktopReadObjects = 0x0001;
        private const uint DesktopEnumerate = 0x0040;
        private const int UoiName = 2;

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Unicode)]
        private delegate bool EnumDesktopProc(string lpszDesktop, IntPtr lParam);

        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        private delegate bool EnumWindowsProc(IntPtr hwnd, IntPtr lParam);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr GetProcessWindowStation();

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool EnumDesktopsW(IntPtr hwinsta, EnumDesktopProc lpEnumFunc, IntPtr lParam);

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr OpenDesktopW(string lpszDesktop, uint dwFlags,
            [MarshalAs(UnmanagedType.Bool)] bool fInherit, uint dwDesiredAccess);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool EnumDesktopWindows(IntPtr hDesktop, EnumWindowsProc lpfn, IntPtr lParam);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseDesktop(IntPtr hDesktop);

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetUserObjectInformationW(IntPtr hObj, int nIndex, byte[] pvInfo, int nLength, out int lpnLengthNeeded);
        #endregion
    }
}
