using System;
using System.Collections.Generic;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
namespace Gnyida.Core
{
    /// <summary>
    /// Read-only check of the host conditions that decide whether an online login cracker (THC Hydra and similar)
    /// can work against this machine and whether Gnyida can see it:
    ///   - Failed-logon auditing off: <see cref="BruteForceLogonMonitor"/> reads the Security log, so with failure
    ///     auditing disabled, remote failures may be absent from that channel.
    ///   - No account lockout: nothing slows a guesser. (Lockout also lets an attacker lock the owner out on purpose,
    ///     so this monitor reports and never changes it. The owner decides.)
    ///   - Remote Desktop enabled without Network Level Authentication: the guesser can reach the logon screen.
    ///   - Remote logon services listening on all interfaces.
    /// Tier2 / LogOnly unconditionally. It changes no setting. A finding is a fact about configuration, not evidence of an attack.
    /// </summary>
    public sealed class LogonGuessingExposureMonitor : BackgroundService
    {
        private static readonly TimeSpan CheckInterval = TimeSpan.FromMinutes(15);
        private static readonly TimeSpan ReemitInterval = TimeSpan.FromHours(24);
        private static readonly Guid LogonSubcategory = new("0CCE9215-69AE-11D9-BED3-505054503030");
        private const uint AuditSuccess = 1, AuditFailure = 2;
        private static readonly Dictionary<int, string> RemoteLogonPorts = new()
        {
            [21] = "FTP", [22] = "SSH", [23] = "Telnet", [445] = "SMB", [3389] = "Remote Desktop", [5900] = "VNC",
            [5985] = "WinRM", [5986] = "WinRM over TLS", [1433] = "SQL Server", [3306] = "MySQL", [5432] = "PostgreSQL"
        };
        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<LogonGuessingExposureMonitor> _logger;
        private string _lastFingerprint = "";
        private DateTime _lastEmit = DateTime.MinValue;
        public LogonGuessingExposureMonitor(DetectionEngine detectionEngine, ILogger<LogonGuessingExposureMonitor> logger)
        {
            _detectionEngine = detectionEngine;
            _logger = logger;
        }
        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[LogonGuessingExposureMonitor] Started - read-only audit, lockout, NLA and listener posture");
            try { await Task.Delay(TimeSpan.FromSeconds(40), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
            while (!ct.IsCancellationRequested)
            {
                try { await CheckAsync().ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[LogonGuessingExposureMonitor] Check failed"); }
                try { await Task.Delay(CheckInterval, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
        }
        private async Task CheckAsync()
        {
            var findings = Collect();
            if (findings.Count == 0) { _lastFingerprint = ""; return; }
            var fingerprint = string.Join("|", findings);
            var now = DateTime.UtcNow;
            if (fingerprint == _lastFingerprint && now - _lastEmit < ReemitInterval) return;
            _lastFingerprint = fingerprint;
            _lastEmit = now;
            _logger.LogWarning("[LogonGuessingExposureMonitor] {Count} exposure finding(s): {Findings}", findings.Count, fingerprint);
            await _detectionEngine.EmitAsync(new DetectionEvent
            {
                RuleName = "Posture: Remote Logon Guessing Exposure",
                ProcessName = "SYSTEM",
                ProcessId = 0,
                SignalType = SignalType.Generic,
                Confidence = 0.40,
                Tier = DetectionTier.Tier2Indicator,
                AuthorizedResponse = ResponseAction.LogOnly,
                Evidence = string.Join(" ", findings),
                Reasoning = "These settings decide whether an online password-guessing tool can work against this PC and whether Gnyida can see it. " +
                            "Gnyida reports them and changes nothing. Account lockout in particular can be used to lock the owner out, so the owner decides.",
                Metadata = new Dictionary<string, string>
                {
                    ["AuthenticationObservation"] = "true",
                    ["FindingCount"] = findings.Count.ToString(CultureInfo.InvariantCulture),
                    ["Technique"] = "T1110"
                }
            }).ConfigureAwait(false);
        }
        internal static List<string> Collect()
        {
            var findings = new List<string>();
            findings.AddRange(AuditFindings(ReadLogonAuditFlags()));
            var lockout = ReadLockoutThreshold();
            if (lockout == 0)
                findings.Add("No account lockout is configured, so nothing slows an online password guesser.");
            if (IsRdpEnabledWithoutNla())
                findings.Add("Remote Desktop is enabled without Network Level Authentication, so a guesser can reach the logon screen without authenticating first.");
            var exposed = ListExposedServices();
            if (exposed.Count > 0)
                findings.Add("Remote logon services listening on all interfaces: " + string.Join(", ", exposed) + ".");
            return findings;
        }
        internal static IEnumerable<string> AuditFindings(uint? flags)
        {
            if (!flags.HasValue)
            {
                yield return "Windows logon audit policy could not be read. Sign-in coverage is unknown.";
                yield break;
            }
            if ((flags.Value & AuditFailure) == 0)
                yield return "Windows logon failure auditing is off. Event 4625 may be missing.";
            if ((flags.Value & AuditSuccess) == 0)
                yield return "Windows logon success auditing is off. Event 4624 may be missing, preventing success correlation.";
        }

        private static uint? ReadLogonAuditFlags()
        {
            IntPtr buffer = IntPtr.Zero;
            try
            {
                if (!AuditQuerySystemPolicy(new[] { LogonSubcategory }, 1, out buffer) || buffer == IntPtr.Zero) return null;
                var info = Marshal.PtrToStructure<AuditPolicyInformation>(buffer);
                return info.AuditingInformation;
            }
            catch (Exception) { return null; }
            finally { if (buffer != IntPtr.Zero) AuditFree(buffer); }
        }
        /// <summary>Failed-logon count before lockout (0 = never lock out), or null when it could not be read.</summary>
        internal static uint? ReadLockoutThreshold()
        {
            IntPtr buffer = IntPtr.Zero;
            try
            {
                if (NetUserModalsGet(null, 3, out buffer) != 0 || buffer == IntPtr.Zero) return null;
                return Marshal.PtrToStructure<UserModalsInfo3>(buffer).LockoutThreshold;
            }
            catch (Exception) { return null; }
            finally { if (buffer != IntPtr.Zero) _ = NetApiBufferFree(buffer); }
        }
        internal static bool IsRdpEnabledWithoutNla()
        {
            try
            {
                using var terminal = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Terminal Server", false);
                if (terminal == null) return false;
                if (terminal.GetValue("fDenyTSConnections") is not int deny || deny != 0) return false; // disabled or unreadable
                using var rdp = terminal.OpenSubKey(@"WinStations\RDP-Tcp", false);
                return rdp?.GetValue("UserAuthentication") is int nla && nla == 0;
            }
            catch (Exception) { return false; }
        }
        private static List<string> ListExposedServices()
        {
            var seen = new SortedSet<int>();
            NativeConnectionTable.Enumerate(includeUdp: false, row =>
            {
                if (row.IsListening && (row.LocalAddress == "0.0.0.0" || row.LocalAddress == "[::]") && RemoteLogonPorts.ContainsKey(row.LocalPort))
                    seen.Add(row.LocalPort);
                return true;
            });
            var result = new List<string>();
            foreach (var port in seen) result.Add(RemoteLogonPorts[port] + " (" + port.ToString(CultureInfo.InvariantCulture) + ")");
            return result;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct AuditPolicyInformation
        {
            public Guid AuditSubCategoryGuid;
            public uint AuditingInformation;
            public Guid AuditCategoryGuid;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct UserModalsInfo3
        {
            public uint LockoutDuration;
            public uint LockoutObservationWindow;
            public uint LockoutThreshold;
        }
        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool AuditQuerySystemPolicy([In] Guid[] subCategoryGuids, uint count, out IntPtr policy);
        [DllImport("advapi32.dll")]
        private static extern void AuditFree(IntPtr buffer);
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int NetUserModalsGet(string? server, int level, out IntPtr buffer);
        [DllImport("netapi32.dll")]
        private static extern int NetApiBufferFree(IntPtr buffer);
    }
}
