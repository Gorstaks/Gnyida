using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;

using System.Runtime.InteropServices;

namespace Gnyida.Core
{
    public class AppNetworkPolicyMonitor : IDisposable, ISensorProgressSource
    {
        public SensorProgress Progress { get; } = new(TimeSpan.FromSeconds(30)) { Scope = "IPv4 and IPv6 application TCP table scans" };
        private readonly DateTime _startTime = DateTime.UtcNow;
        private readonly ConcurrentDictionary<string, HashSet<string>> _processSubnets = new();
        private readonly DetectionEngine _detectionEngine;
        private readonly ProcessAncestryCache _ancestryCache;
        private readonly SignerTrustService? _signerTrust;
        private readonly ContextBus? _contextBus;
        private readonly System.Threading.Timer _timer;

        // Reusable iphlpapi table buffer. Each scan used to query the size and then allocate
        // a fresh buffer for both families; the buffer now persists and is only reallocated
        // when the connection table grows. Guarded by _tcpTableLock because timer callbacks can overlap.
        private readonly object _tcpTableLock = new();
        private IntPtr _tcpTable = IntPtr.Zero;
        private uint _tcpTableSize;
        private bool _disposed;

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCPROW_OWNER_PID
        {
            public uint dwState;
            public uint dwLocalAddr;
            public uint dwLocalPort;
            public uint dwRemoteAddr;
            public uint dwRemotePort;
            public uint dwOwningPid;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCP6ROW_OWNER_PID
        {
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] ucLocalAddr;
            public uint dwLocalScopeId;
            public uint dwLocalPort;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] ucRemoteAddr;
            public uint dwRemoteScopeId;
            public uint dwRemotePort;
            public uint dwState;
            public uint dwOwningPid;
        }

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(
            IntPtr pTcpTable,
            ref uint pdwSize,
            bool bOrder,
            uint ulAf,
            int tableClass,
            uint reserved = 0);

        private const int AF_INET = 2;
        private const int TCP_TABLE_OWNER_PID_ALL = 5;
        private const int MIB_TCP_STATE_ESTAB = 5;

        private const int LearningPhaseDurationMinutes = 30;
        private const int MaxSubnetsPerProcess = 1000;
        private const int MaxProcesses = 5000;

        private static readonly HashSet<string> NetworkAllowlist = new(StringComparer.OrdinalIgnoreCase)
        {
            // Browsers
            "chrome", "msedge", "firefox", "brave", "opera", "vivaldi", "msedgewebview2",
            // Windows system
            "svchost", "lsass", "sihost", "taskhostw", "RuntimeBroker", "SystemSettings",
            "SearchHost", "backgroundTaskHost", "usocoreworker", "System",
            "StartMenuExperienceHost", "ShellExperienceHost", "WidgetService", "widgets",
            // Microsoft services
            "MsMpEng", "MpDefenderCoreService", "NisSrv", "SgrmBroker",
            "OneDrive", "OneDriveStandaloneUpdater",
            "MicrosoftStartFeedProvider",
            // Dev tools & Electron apps
            "code", "cursor", "Devin", "kiro", "Antigravity IDE",
            "Slack", "Discord", "Teams", "Spotify",
            "steamwebhelper", "steam",
            // Hardware / GPU
            "NVDisplay.Container", "nvcontainer",
            "RazerCentralService", "CorsairService",
            // Gnyida itself
            "Gnyida.Service", "Gnyida.Agent",
            // GVPN - VPN manager module and the OpenVPN client it drives to VPNGate servers.
            // Allowlisting still requires a valid Authenticode signature (IsVerifiedAllowlistProcess):
            // openvpn.exe is signed by OpenVPN Inc.; GVPN.exe only matches once release signing is in place.
            "GVPN", "openvpn"
        };

        public AppNetworkPolicyMonitor(DetectionEngine detectionEngine, ProcessAncestryCache ancestryCache, SignerTrustService? signerTrust = null, ContextBus? contextBus = null)
        {
            _detectionEngine = detectionEngine;
            _ancestryCache = ancestryCache;
            _signerTrust = signerTrust;
            _contextBus = contextBus;
            // Scan TCP connections every 500 milliseconds to prevent TOCTOU gaps
            _timer = new System.Threading.Timer(ScanNetworkConnections, null, TimeSpan.FromMilliseconds(500), TimeSpan.FromMilliseconds(500));
        }

        private void ScanNetworkConnections(object? state)
        {
            // Skip this tick instead of queuing behind a slow pass; the next tick rescans.
            if (!Monitor.TryEnter(_tcpTableLock)) return;
            try
            {
                if (_disposed) return;
                PruneSignedInstances();

                // Helper to resolve process name and register the connection
                void ProcessEstabConnection(int pid, string remoteIp)
                {
                    if (pid <= 0) return;

                    var processName = _ancestryCache.SocketOwnerName(pid);

                    RegisterConnection(pid, processName + ".exe", remoteIp);
                }

                // 1. Scan IPv4 connections
                int families = 0;
                if (QueryTcpTable(AF_INET) == 0) // NO_ERROR
                {
                    families++;
                    int numEntries = Marshal.ReadInt32(_tcpTable);
                    IntPtr rowPtr = _tcpTable + Marshal.SizeOf<int>();
                    int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();

                    for (int i = 0; i < numEntries; i++)
                    {
                        var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                        rowPtr += rowSize;

                        if (row.dwState == MIB_TCP_STATE_ESTAB)
                        {
                            var remoteIp = new System.Net.IPAddress(row.dwRemoteAddr).ToString();
                            ProcessEstabConnection((int)row.dwOwningPid, remoteIp);
                        }
                    }
                }

                // 2. Scan IPv6 connections
                if (QueryTcpTable(23 /* AF_INET6 */) == 0) // NO_ERROR
                {
                    families++;
                    int numEntries = Marshal.ReadInt32(_tcpTable);
                    IntPtr rowPtr = _tcpTable + Marshal.SizeOf<int>();
                    int rowSize = Marshal.SizeOf<MIB_TCP6ROW_OWNER_PID>();

                    for (int i = 0; i < numEntries; i++)
                    {
                        var row = Marshal.PtrToStructure<MIB_TCP6ROW_OWNER_PID>(rowPtr);
                        rowPtr += rowSize;

                        if (row.dwState == MIB_TCP_STATE_ESTAB)
                        {
                            var remoteIp = new System.Net.IPAddress(row.ucRemoteAddr).ToString();
                            ProcessEstabConnection((int)row.dwOwningPid, remoteIp);
                        }
                    }
                }
                if (families == 2) Progress.Succeeded();
                else Progress.Failed("Incomplete TCP family coverage");
            }
            catch (Exception ex) {
                Progress.Failed(ex.GetType().Name);
                BestEffort.Debug(ex, "AppNetworkPolicyMonitor.ScanNetworkConnections()");
            }
            finally
            {
                Monitor.Exit(_tcpTableLock);
            }
        }

        // Fills _tcpTable with the owner-PID table for one address family. Must be called under _tcpTableLock.
        // Returns NO_ERROR (0) when _tcpTable holds a complete table. Reallocates only when the table grew.
        private uint QueryTcpTable(uint addressFamily)
        {
            uint ret = GetExtendedTcpTable(_tcpTable, ref _tcpTableSize, true, addressFamily, TCP_TABLE_OWNER_PID_ALL, 0);
            if (ret != 122) // ERROR_INSUFFICIENT_BUFFER: _tcpTableSize now holds the required size
                return ret;

            if (_tcpTable != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(_tcpTable);
                _tcpTable = IntPtr.Zero;
            }
            _tcpTable = Marshal.AllocHGlobal((int)_tcpTableSize);
            return GetExtendedTcpTable(_tcpTable, ref _tcpTableSize, true, addressFamily, TCP_TABLE_OWNER_PID_ALL, 0);
        }

        public void RegisterConnection(int pid, string processName, string remoteAddress)
        {
            if (string.IsNullOrWhiteSpace(remoteAddress)) return;

            var stem = Gnyida.Core.StringNet48.ReplaceIgnoreCase(processName, ".exe", "");
            if (string.IsNullOrWhiteSpace(stem) || string.Equals(stem, "unknown", StringComparison.OrdinalIgnoreCase)) return;

            // HARDENING v1.3.0: NetworkAllowlist now requires Authenticode signature verification.
            // Previously, name-only matching meant an attacker could name their binary "chrome.exe"
            // or "svchost.exe" and bypass all network policy monitoring.
            // Now: name must match AND the binary must be signed (or reside in a system directory).
            if (NetworkAllowlist.Contains(stem) && IsVerifiedAllowlistProcess(pid, stem))
                return;

            // v1.8.3: UUP dump / portable download tools (often unsigned aria2c under Downloads)
            // pull from many Microsoft CDN /24s. Do not treat as unusual-destination policy noise.
            string? imagePathForPortable = null;
            try { imagePathForPortable = SecurityValidation.GetProcessImagePath(pid); } catch (Exception ex) { /* ignore */ BestEffort.Debug(ex, "AppNetworkPolicyMonitor.RegisterConnection()"); }
            if (InstallerHeuristics.IsBenignPortableWorkContext(stem, imagePathForPortable))
                return;

            // Determine /24 subnet (IPv4) or /32 prefix (IPv6)
            string subnet;
            if (remoteAddress.IndexOf(':') >= 0)
            {
                // IPv6 subnet determination (take first two segments for a /32 subnet equivalent)
                var parts = remoteAddress.Split(':');
                if (parts.Length >= 2)
                {
                    subnet = $"{parts[0]}:{parts[1]}::/32";
                }
                else
                {
                    subnet = remoteAddress;
                }
            }
            else
            {
                // IPv4 subnet determination
                var parts = remoteAddress.Split('.');
                if (parts.Length == 4)
                {
                    subnet = $"{parts[0]}.{parts[1]}.{parts[2]}.0";
                }
                else
                {
                    return;
                }
            }

            if (_processSubnets.Count >= MaxProcesses && !_processSubnets.ContainsKey(processName))
            {
                // Prune or reject new processes to prevent memory exhaustion
                return;
            }

            var subnets = _processSubnets.GetOrAdd(processName, _ => new HashSet<string>());

            lock (subnets)
            {
                if (DateTime.UtcNow - _startTime < TimeSpan.FromMinutes(LearningPhaseDurationMinutes))
                {
                    // Learning phase: record subnet - but NEVER learn from unsigned binaries
                    // in suspicious staging paths. Malware that activates during the learning
                    // window (e.g., via Run key persistence) would otherwise have its C2 subnets
                    // baselined as "normal" and never trigger enforcement-phase alerts.
                    if (pid > 4 && IsUntrustedStagingProcess(pid))
                    {
                        EmitPolicyAlert(pid, processName, remoteAddress, subnet);
                        return;
                    }

                    if (subnets.Count < MaxSubnetsPerProcess)
                    {
                        subnets.Add(subnet);
                    }
                }
                else
                {
                    // Enforcement phase: alert on new subnet
                    if (!subnets.Contains(subnet))
                    {
                        EmitPolicyAlert(pid, processName, remoteAddress, subnet);

                        // Add it to prevent alert flood
                        if (subnets.Count < MaxSubnetsPerProcess)
                        {
                            subnets.Add(subnet);
                        }
                    }
                }
            }
        }

        private void EmitPolicyAlert(int pid, string processName, string ipAddress, string subnet)
        {
            // Base confidence for unknown subnet connection
            double confidence = 0.55;

            // If the binary is signed, lower confidence - signed software connecting
            // to new subnets is less suspicious (games, updaters, etc.) but still tracked.
            if (_signerTrust != null && pid > 4)
            {
                confidence = _signerTrust.AdjustConfidence(confidence, pid);
            }

            var alert = new DetectionEvent
            {
                RuleName = "Network Policy: Unusual Destination",
                ProcessName = processName,
                ProcessId = pid,
                Confidence = confidence,
                Tier = DetectionTier.Tier2Indicator,
                Evidence = $"Process '{processName}' connected to unfamiliar /24 subnet: {subnet} (IP: {ipAddress})",
                Reasoning = "Outbound network connection to a subnet not baselined during the initial 30-minute learning phase.",
                Metadata = new Dictionary<string, string>
                {
                    { "RemoteIp", ipAddress },
                    { "Subnet", subnet }
                }
            };

            _ = _detectionEngine.EmitAsync(alert);

            _contextBus?.Publish(new NetworkPolicyViolationSignal
            {
                ProcessId = pid,
                ProcessName = processName,
                SourceMonitor = "AppNetworkPolicyMonitor",
                RemoteAddress = ipAddress,
                Subnet = subnet,
                IsEnforcementPhase = DateTime.UtcNow - _startTime >= TimeSpan.FromMinutes(LearningPhaseDurationMinutes)
            });
        }

        /// <summary>
        /// Verifies that a process claiming to be in the NetworkAllowlist is actually
        /// the legitimate binary - not malware renamed to "chrome.exe" or "svchost.exe".
        /// Requires EITHER a valid Authenticode signature OR residence in a system/protected directory.
        /// Results are cached per process lifetime and image path to avoid repeated verification (expensive).
        /// </summary>
        private readonly ConcurrentDictionary<(int Pid, long StartTicks), (string Path, bool Verified)> _allowlistVerificationCache = new();

        // Case-insensitive: "SVCHOST" must get the Windows-directory check, not the signer check.
        private static readonly HashSet<string> SystemEntryStems = new(StringComparer.OrdinalIgnoreCase)
        {
            "svchost", "lsass", "sihost", "taskhostw", "RuntimeBroker", "SearchHost", "System"
        };

        // Catalog-signed OS binaries (svchost, lsass) carry no embedded signature, so WinVerifyTrust
        // is consulted as well as the cached signer lookup.
        private bool IsSignedImage(string path) =>
            (_signerTrust != null && _signerTrust.IsSignedFile(path)) ||
            SecurityValidation.VerifyAuthenticodeSignature(path);

        private bool IsVerifiedAllowlistProcess(int pid, string stem)
        {
            bool verified = false;
            try
            {
                long start = SecurityValidation.TryGetProcessCreationTime(pid);
                if (start <= 0) return false;
                var imagePath = SecurityValidation.GetProcessImagePath(pid);
                if (string.IsNullOrEmpty(imagePath) ||
                    !string.Equals(System.IO.Path.GetFileNameWithoutExtension(imagePath), stem, StringComparison.OrdinalIgnoreCase))
                    return false;
                if (_allowlistVerificationCache.TryGetValue((pid, start), out var cached) &&
                    string.Equals(cached.Path, imagePath, StringComparison.OrdinalIgnoreCase))
                    return cached.Verified && SecurityValidation.TryGetProcessCreationTime(pid) == start;

                // System processes (svchost, lsass, etc.) must be a signed binary in a Windows location
                // that non-administrators cannot write. The process name ("stem") is attacker-chosen and
                // a path under C:\Windows is not enough on its own: Tasks, Temp and tracing are writable.
                bool isSystemEntry = SystemEntryStems.Contains(stem);

                if (isSystemEntry)
                {
                    var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                    verified = OsImageTrust.IsSignedWindowsImage(imagePath, winDir, IsSignedImage);
                }
                else
                {
                    // Non-system allowlisted processes must be Authenticode signed
                    verified = _signerTrust != null && _signerTrust.IsSignedFile(imagePath!);
                }
                if (SecurityValidation.TryGetProcessCreationTime(pid) != start) return false;
                if (_allowlistVerificationCache.Count >= MaxSignedInstances) _allowlistVerificationCache.Clear();
                _allowlistVerificationCache[(pid, start)] = (imagePath!, verified);
            }
            catch (Exception ex)
            {
                // Fail closed: verified stays false when the image cannot be resolved or checked.
                BestEffort.Debug(ex, "AppNetworkPolicyMonitor.IsVerifiedAllowlistProcess");
                return false;
            }

            return verified;
        }

        /// <summary>
        /// Checks if a process is unsigned and running from a suspicious staging directory.
        /// Used to prevent learning-phase baseline poisoning by malware that activates early.
        /// An attacker with persistence (Run key, scheduled task) would otherwise have their
        /// C2 subnets learned as normal within the first 30 minutes.
        /// </summary>
        // Signature verdict per running process instance (PID + creation time + image path). Every established
        // connection used to re-check, and re-hash, its process image every 500 ms. The verdict describes the image
        // the process was started from: Windows refuses writes to an executable while it is mapped as a running
        // image, and renaming it and dropping another file at that path does not change the running process. A new
        // process (new creation time) or a different image path is verified again. Unknown creation time is never
        // memoized. Pruned when processes exit.
        private readonly ConcurrentDictionary<(int Pid, long StartTicks), (string ImagePath, bool Signed)> _signedByInstance = new();
        private const int MaxSignedInstances = 4096;
        private int _scansSincePrune;

        private bool IsSignedStagingImage(int pid, string imagePath)
        {
            long start = SecurityValidation.TryGetProcessCreationTime(pid);
            if (start <= 0) return _signerTrust!.IsSignedFile(imagePath);
            var key = (pid, start);
            if (_signedByInstance.TryGetValue(key, out var known) &&
                string.Equals(known.ImagePath, imagePath, StringComparison.OrdinalIgnoreCase))
                return known.Signed;
            bool signed = _signerTrust!.IsSignedFile(imagePath);
            // Re-read: if the PID was reused during verification, do not attribute the verdict to the new process.
            if (SecurityValidation.TryGetProcessCreationTime(pid) == start)
            {
                if (_signedByInstance.Count >= MaxSignedInstances) _signedByInstance.Clear();
                _signedByInstance[key] = (imagePath, signed);
            }
            return signed;
        }

        private void PruneSignedInstances()
        {
            if (++_scansSincePrune < 120) return; // about once a minute at 500 ms per scan
            _scansSincePrune = 0;
            ProcessInstanceTable.Prune(_signedByInstance, pid =>
            {
                long start = SecurityValidation.TryGetProcessCreationTime(pid);
                return start > 0 ? start : (long?)null;
            });
        }

        private bool IsUntrustedStagingProcess(int pid)
        {
            try
            {
                var imagePath = SecurityValidation.GetProcessImagePath(pid);
                if (string.IsNullOrEmpty(imagePath)) return true; // No path = suspicious

                // If the binary is Authenticode-signed, allow it into the learning phase
                if (_signerTrust != null && IsSignedStagingImage(pid, imagePath!))
                    return false;

                // v1.8.3: known portable UUP/download tools may be unsigned under Downloads -
                // still allow subnet learning so enforcement does not alert-storm mid-download.
                if (InstallerHeuristics.IsBenignPortableWorkContext(null, imagePath))
                    return false;

                // Unsigned binary - check if it's in a suspicious staging location
                var pathLower = imagePath!.ToLowerInvariant();
                return pathLower.Contains(@"\temp\") ||
                       pathLower.Contains(@"\tmp\") ||
                       pathLower.Contains(@"\downloads\") ||
                       pathLower.Contains(@"\appdata\local\temp\") ||
                       pathLower.Contains(@"\users\public\") ||
                       pathLower.Contains(@"\programdata\") ||
                       pathLower.Contains(@"\windows\temp\") ||
                       pathLower.Contains(@"\recycle");
            }
            catch
            {
                return false; // Err on side of allowing learning if we can't check
            }
        }

        public void Dispose()
        {
            _timer.Dispose();
            lock (_tcpTableLock)
            {
                _disposed = true;
                if (_tcpTable != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(_tcpTable);
                    _tcpTable = IntPtr.Zero;
                }
                _tcpTableSize = 0;
            }
            GC.SuppressFinalize(this);
        }
    }
}
