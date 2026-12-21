using System;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core
{
    /// <summary>
    /// v2.0 RT-HIGH-4 - Authenticated local named-pipe IPC between Service (SYSTEM) and Agent (user).
    ///
    /// Auth model:
    ///   1. Service generates a random 32-byte token at start, writes
    ///      %ProgramData%\Gnyida\Secure\.ipc_token (SYSTEM full, Authenticated Users read).
    ///   2. Client proves possession via HMAC-SHA256 over timestamp|nonce|op|body.
    ///   3. 60-second timestamp window blocks replay.
    ///
    /// Ops: ping / ops / health (read-only) plus scan / scan_status (on-demand audit).
    /// No ActiveResponse toggle over IPC.
    /// </summary>
    public static class ServiceAgentIpc
    {
        public const string PipeName = "GnyidaIpc-v2";
        public const string ProtocolVersion = "2.0";
        private static readonly TimeSpan MaxSkew = TimeSpan.FromSeconds(60);

        /// <summary>v2.0.4: Expose MaxSkew for nonce pruning in IpcHost.</summary>
        internal static TimeSpan MaxSkewInternal => MaxSkew;

        // v2.0.4 MED-5: Instance-unique pipe name suffix derived from machine GUID.
        // Prevents fingerprinting via static pipe name while remaining consistent across reboots.
        private static readonly Lazy<string> _instancePipeName = new(() =>
        {
            try
            {
                using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\Microsoft\Cryptography");
                var guid = key?.GetValue("MachineGuid")?.ToString() ?? "";
                if (!string.IsNullOrEmpty(guid))
                {
                    using var sha = SHA256.Create();
                    var hash = sha.ComputeHash(Encoding.UTF8.GetBytes(guid + "-GnyidaIpc"));
                    return PipeName + "-" + BitConverter.ToString(hash, 0, 4).Replace("-", "").ToLowerInvariant();
                }
            }
            catch (Exception ex) { BestEffort.Debug(ex, "ServiceAgentIpc.InstancePipeName()"); }
            return PipeName;
        });

        /// <summary>
        /// v2.0.4: Returns machine-specific pipe name (static base + 8-char hex suffix from MachineGuid).
        /// </summary>
        public static string InstancePipeName => _instancePipeName.Value;

        public static string TokenPath
        {
            get
            {
                var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                return Path.Combine(programData, "Gnyida", "Secure", ".ipc_token");
            }
        }

        public static byte[]? TryLoadToken()
        {
            try
            {
                var path = TokenPath;
                if (!File.Exists(path)) return null;
                // 3.7.1: a token file that is not SYSTEM/Administrators-owned, or that someone else
                // can write, may have been planted. Do not sign requests with a key we cannot trust.
                if (!ProgramDataGuard.IsTrustedFile(path)) return null;
                var bytes = File.ReadAllBytes(path);
                return bytes.Length == 32 ? bytes : null;
            }
            catch
            {
                return null;
            }
        }

        public static byte[] EnsureServerToken()
        {
            var path = TokenPath;
            var dir = Path.GetDirectoryName(path)!;

            // 3.7.1: a pre-created data root or Secure directory is owned by whoever made it. Take
            // ownership, rewrite a protected ACL and verify, failing closed if that cannot be proven.
            ProgramDataGuard.EnsureProtectedDirectory(Path.GetDirectoryName(dir)!, interactiveReadExecute: true);
            if (!Directory.Exists(dir))
                Directory.CreateDirectory(dir);

            // Lock directory ACL to SYSTEM + Admins (prevent creation-time token read by non-admins)
            LockDirectoryAcl(dir);

            if (File.Exists(path))
            {
                try
                {
                    var existing = File.ReadAllBytes(path);
                    // Only reuse a key that has the right size AND a trusted owner/ACL. A planted
                    // token with a key the attacker chose is discarded and regenerated below.
                    if (existing.Length == 32 && ProgramDataGuard.IsTrustedFile(path))
                    {
                        LockTokenAcl(path);
                        return existing;
                    }
                }
                catch (IOException ex)
                {
                    System.Diagnostics.Trace.TraceWarning("[ServiceAgentIpc] Existing IPC token unreadable, regenerating: " + ex.Message);
                }
            }

            var token = new byte[32];
            using (var rng = RandomNumberGenerator.Create())
                rng.GetBytes(token);

            // v2.0.3 RT-MED-1: Atomic token write - create temp file with restricted ACL
            // BEFORE writing bytes, then rename into place. Eliminates the window where
            // the token file exists with inherited (potentially world-readable) permissions.
            var tempPath = path + "." + Guid.NewGuid().ToString("N").Substring(0, 8) + ".tmp";
            try
            {
                // Create file with explicit restricted ACL from the start
                var security = CreateTokenFileSecurity();
                using (var fs = new FileStream(
                    tempPath,
                    FileMode.CreateNew,
                    FileSystemRights.Write,
                    FileShare.None,
                    4096,
                    FileOptions.None,
                    security))
                {
                    fs.Write(token, 0, token.Length);
                    fs.Flush(true);
                }

                // Atomic replace: if target exists (corrupt/short), delete first
                if (File.Exists(path))
                    File.Delete(path);
                File.Move(tempPath, path);

                // Ensure final ACL is correct (Move preserves source ACL on same volume)
                LockTokenAcl(path);
            }
            catch
            {
                // Fallback: direct write + immediate ACL lock (original behavior)
                try { File.Delete(tempPath); } catch (Exception ex) { BestEffort.Debug(ex, "ServiceAgentIpc.EnsureServerToken()"); }
                File.WriteAllBytes(path, token);
                LockTokenAcl(path);
            }

            return token;
        }

        /// <summary>
        /// v2.0.3 / v2.0.8: Build a FileSecurity descriptor for the token file BEFORE creation.
        /// SYSTEM=Full, Admins=Full, Interactive=Read (not all Authenticated Users).
        /// </summary>
        private static FileSecurity CreateTokenFileSecurity()
        {
            var security = new FileSecurity();
            security.SetAccessRuleProtection(true, false);

            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            security.AddAccessRule(new FileSystemAccessRule(
                system, FileSystemRights.FullControl, AccessControlType.Allow));

            var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            security.AddAccessRule(new FileSystemAccessRule(
                admins, FileSystemRights.FullControl, AccessControlType.Allow));

            var interactive = new SecurityIdentifier(WellKnownSidType.InteractiveSid, null);
            security.AddAccessRule(new FileSystemAccessRule(
                interactive, FileSystemRights.Read, AccessControlType.Allow));

            return security;
        }

        /// <summary>
        /// v2.0.3 / v2.0.8: Lock Secure directory to SYSTEM + Admins only.
        /// v2.0.8: Removed Authenticated Users from the directory - listing Secure
        /// must not be possible for standard users (entropy / machine_secret live here).
        /// Token file gets a separate Interactive-user read ACE via <see cref="LockTokenAcl"/>.
        /// </summary>
        private static void LockDirectoryAcl(string dirPath)
        {
            // 3.7.1: fail closed. The token directory must provably be SYSTEM/Administrators-only
            // before a key is stored in it; a swallowed ACL failure used to leave it exposed.
            ProgramDataGuard.EnsureProtectedDirectory(dirPath, interactiveReadExecute: false);
        }

        /// <summary>
        /// SYSTEM + Admins full; Interactive Users read (tray Agent in console session).
        /// v2.0.8: No longer grants Authenticated Users - service accounts and non-interactive
        /// malware cannot read the IPC token for recon of ops/health.
        /// </summary>
        public static void LockTokenAcl(string path)
        {
            try
            {
                var fi = new FileInfo(path);
                var security = fi.GetAccessControl();
                security.SetAccessRuleProtection(true, false);
                foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                    security.RemoveAccessRuleAll(rule);

                var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                security.AddAccessRule(new FileSystemAccessRule(
                    system, FileSystemRights.FullControl, AccessControlType.Allow));

                var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                security.AddAccessRule(new FileSystemAccessRule(
                    admins, FileSystemRights.FullControl, AccessControlType.Allow));

                // Interactive logon sessions only (S-1-5-4) - the human desktop Agent
                var interactive = new SecurityIdentifier(WellKnownSidType.InteractiveSid, null);
                security.AddAccessRule(new FileSystemAccessRule(
                    interactive, FileSystemRights.Read, AccessControlType.Allow));

                fi.SetAccessControl(security);
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"[ServiceAgentIpc] LockTokenAcl failed for '{path}': {ex.Message}");
            }
        }

        public static string Sign(byte[] token, string payload)
        {
            using var hmac = new HMACSHA256(token);
            var hash = hmac.ComputeHash(Encoding.UTF8.GetBytes(payload));
            return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
        }

        public static bool Verify(byte[] token, string payload, string? providedHex)
        {
            if (string.IsNullOrEmpty(providedHex) || providedHex!.Length != 64)
                return false;
            var expected = Sign(token, payload);
            return SecurityValidation.SecureCompare(
                Encoding.ASCII.GetBytes(expected),
                Encoding.ASCII.GetBytes(providedHex.ToLowerInvariant()));
        }

        public static bool IsTimestampFresh(long unixSeconds)
        {
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            return Math.Abs(now - unixSeconds) <= (long)MaxSkew.TotalSeconds;
        }

        public static string BuildAuthPayload(long ts, string nonce, string op, string body)
            => $"{ts}|{nonce}|{op}|{body}";
    }

    /// <summary>Service-side named pipe host (SYSTEM).</summary>
    public sealed class ServiceAgentIpcHost : BackgroundService
    {
        private readonly GnyidaMetrics _metrics;
        private readonly MonitorRegistry? _registry;
        private readonly WeightedCorrelationConfig _weighted;
        private readonly Plugins.PluginRegistry _plugins;
        private readonly ScanEngine _scanEngine;
        private readonly CertRemediator? _certRemediator;
        private readonly ILogger<ServiceAgentIpcHost> _logger;
        private readonly JsonlEventLogger? _eventLogger;
        private readonly DetectionEngine? _detectionEngine;
        private readonly UnifiedEtwSession? _etw;
        private readonly FirewallPolicyStatus? _firewallPolicy;
        private readonly DnsRepairService? _dnsRepair;
        private readonly GFocusService? _gfocus;
        private byte[] _token = Array.Empty<byte>();

        // v2.0.4 CRIT-1: Server-side nonce tracking to prevent replay attacks within the 60s window.
        // Bounded to MaxNonceEntries; oldest entries pruned when capacity reached.
        private const int MaxNonceEntries = 2048;
        private readonly System.Collections.Concurrent.ConcurrentDictionary<string, long> _usedNonces = new();
        private long _lastNoncePruneTs;

        // Cache last scan result so the dashboard can poll for it
        private ScanResult? _lastScanResult;

        public ServiceAgentIpcHost(
            GnyidaMetrics metrics,
            WeightedCorrelationConfig weighted,
            Plugins.PluginRegistry plugins,
            ScanEngine scanEngine,
            ILogger<ServiceAgentIpcHost> logger,
            MonitorRegistry? registry = null,
            CertRemediator? certRemediator = null,
            JsonlEventLogger? eventLogger = null, DetectionEngine? detectionEngine = null, UnifiedEtwSession? etw = null, FirewallPolicyStatus? firewallPolicy = null, DnsRepairService? dnsRepair = null,
            GFocusService? gfocus = null)
        {
            _gfocus = gfocus;
            _metrics = metrics;
            _weighted = weighted;
            _plugins = plugins;
            _scanEngine = scanEngine;
            _logger = logger;
            _registry = registry;
            _eventLogger = eventLogger;
            _detectionEngine = detectionEngine;
            _etw = etw;
            _firewallPolicy = firewallPolicy;
            _dnsRepair = dnsRepair;
            _certRemediator = certRemediator;
        }

        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            try
            {
                _token = ServiceAgentIpc.EnsureServerToken();
                _logger.LogInformation("[IPC] Named pipe host ready ({Pipe})", ServiceAgentIpc.InstancePipeName);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "[IPC] Failed to create IPC token - host disabled");
                return;
            }

            // 3.7.1: claim the pipe name with FirstPipeInstance so a process that squatted it before
            // the service started is detected (creation fails) rather than silently served.
            NamedPipeServerStream? current = null;
            for (int attempt = 0; attempt < 10 && current == null && !stoppingToken.IsCancellationRequested; attempt++)
            {
                try { current = CreatePipe(firstInstance: true); }
                catch (Exception ex) when (!(ex is OperationCanceledException))
                {
                    _logger.LogError(ex, "[IPC] Pipe name '{Pipe}' is held by another process (attempt {Attempt}); possible squatter or stale instance",
                        ServiceAgentIpc.InstancePipeName, attempt + 1);
                    try { await Task.Delay(TimeSpan.FromSeconds(2), stoppingToken).ConfigureAwait(false); }
                    catch (OperationCanceledException) { return; }
                }
            }
            if (current == null)
            {
                _logger.LogError("[IPC] Could not claim the IPC pipe name; IPC host disabled (fail closed).");
                return;
            }

            while (!stoppingToken.IsCancellationRequested)
            {
                NamedPipeServerStream? next = null;
                try
                {
                    await current.WaitForConnectionAsync(stoppingToken).ConfigureAwait(false);
                    // Standing instance: the next listener exists before this client is served, so
                    // the name is never unowned between clients.
                    next = CreatePipe(firstInstance: false);
                    await HandleClientAsync(current, stoppingToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    try { next?.Dispose(); } catch (ObjectDisposedException ex) { _logger.LogDebug(ex, "[ServiceAgentIpcHost] ExecuteAsync failed"); }
                    break;
                }
                catch (Exception ex)
                {
                    _logger.LogDebug(ex, "[IPC] Client session error");
                }
                finally
                {
                    try { current.Dispose(); } catch (ObjectDisposedException ex) { _logger.LogDebug(ex, "[ServiceAgentIpcHost] ExecuteAsync failed"); }
                }

                current = next ?? TryCreateStandingPipe();
                if (current == null)
                {
                    _logger.LogError("[IPC] Could not re-create the IPC pipe instance; IPC host stopping.");
                    break;
                }
            }
            try { current?.Dispose(); } catch (ObjectDisposedException ex) { _logger.LogDebug(ex, "[ServiceAgentIpcHost] ExecuteAsync failed"); }
        }

        private NamedPipeServerStream? TryCreateStandingPipe()
        {
            try { return CreatePipe(firstInstance: false); }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[IPC] Failed to create pipe instance");
                return null;
            }
        }

        private static NamedPipeServerStream CreatePipe(bool firstInstance)
        {
            var security = new PipeSecurity();
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            security.AddAccessRule(new PipeAccessRule(
                system, PipeAccessRights.FullControl, AccessControlType.Allow));
            var network = new SecurityIdentifier(WellKnownSidType.NetworkSid, null);
            security.AddAccessRule(new PipeAccessRule(network, PipeAccessRights.ReadWrite, AccessControlType.Deny));
            var interactive = new SecurityIdentifier(WellKnownSidType.InteractiveSid, null);
            security.AddAccessRule(new PipeAccessRule(
                interactive, PipeAccessRights.ReadWrite, AccessControlType.Allow));
            var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            security.AddAccessRule(new PipeAccessRule(
                admins, PipeAccessRights.ReadWrite, AccessControlType.Allow));

            if (firstInstance)
                return CreateFirstInstance(ServiceAgentIpc.InstancePipeName, security);

            return new NamedPipeServerStream(
                ServiceAgentIpc.InstancePipeName,
                PipeDirection.InOut,
                2,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous,
                0,
                0,
                security);
        }

        // .NET Framework only maps FILE_FLAG_FIRST_PIPE_INSTANCE when maxInstances == 1, which would
        // forbid the standing second instance. Create the first instance natively instead.
        private const uint PipeAccessDuplex = 0x00000003;
        private const uint FileFlagOverlapped = 0x40000000;
        private const uint FileFlagFirstPipeInstance = 0x00080000;

        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        private struct SecurityAttributes
        {
            public int nLength;
            public IntPtr lpSecurityDescriptor;
            public int bInheritHandle;
        }

        [System.Runtime.InteropServices.DllImport("kernel32.dll", EntryPoint = "CreateNamedPipeW", SetLastError = true,
            CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        private static extern Microsoft.Win32.SafeHandles.SafePipeHandle CreateNamedPipeNative(
            string name, uint openMode, uint pipeMode, uint maxInstances, uint outBuffer, uint inBuffer,
            uint defaultTimeout, ref SecurityAttributes attributes);

        private static NamedPipeServerStream CreateFirstInstance(string pipeName, PipeSecurity security)
        {
            var descriptor = security.GetSecurityDescriptorBinaryForm();
            var buffer = System.Runtime.InteropServices.Marshal.AllocHGlobal(descriptor.Length);
            try
            {
                System.Runtime.InteropServices.Marshal.Copy(descriptor, 0, buffer, descriptor.Length);
                var attributes = new SecurityAttributes
                {
                    nLength = System.Runtime.InteropServices.Marshal.SizeOf(typeof(SecurityAttributes)),
                    lpSecurityDescriptor = buffer,
                    bInheritHandle = 0,
                };
                var handle = CreateNamedPipeNative(@"\\.\pipe\" + pipeName,
                    PipeAccessDuplex | FileFlagOverlapped | FileFlagFirstPipeInstance,
                    0, 2, 0, 0, 0, ref attributes);
                if (handle.IsInvalid)
                {
                    var error = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                    handle.Dispose();
                    // ERROR_ACCESS_DENIED / ERROR_PIPE_BUSY here mean the name already exists.
                    throw new UnauthorizedAccessException("CreateNamedPipe(first instance) failed with Win32 error " + error);
                }
                return new NamedPipeServerStream(PipeDirection.InOut, true, false, handle);
            }
            finally
            {
                System.Runtime.InteropServices.Marshal.FreeHGlobal(buffer);
            }
        }

        private async Task HandleClientAsync(NamedPipeServerStream pipe, CancellationToken ct)
        {
            using var reader = new StreamReader(pipe, Encoding.UTF8, false, 4096, leaveOpen: true);
            using var writer = new StreamWriter(pipe, new UTF8Encoding(false), 4096, leaveOpen: true) { AutoFlush = true };

            // One request per connection (simple + avoids session fixation).
            var line = await BoundedIpcRequest.ReadAsync(reader, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(line))
            {
                await writer.WriteLineAsync("{\"ok\":false,\"error\":\"empty\"}").ConfigureAwait(false);
                return;
            }

            try
            {
                using var doc = JsonDocument.Parse(line);
                var root = doc.RootElement;
                var op = root.TryGetProperty("op", out var opEl) ? opEl.GetString() ?? "" : "";
                var ts = root.TryGetProperty("ts", out var tsEl) ? tsEl.GetInt64() : 0;
                var nonce = root.TryGetProperty("nonce", out var nEl) ? nEl.GetString() ?? "" : "";
                var sig = root.TryGetProperty("sig", out var sEl) ? sEl.GetString() : null;
                var body = root.TryGetProperty("body", out var bEl) ? (bEl.ValueKind == JsonValueKind.String ? bEl.GetString() ?? "" : bEl.GetRawText()) : "";

                if (!ServiceAgentIpc.IsTimestampFresh(ts) || string.IsNullOrEmpty(nonce) || nonce.Length < 8)
                {
                    await writer.WriteLineAsync("{\"ok\":false,\"error\":\"auth_freshness\"}").ConfigureAwait(false);
                    return;
                }

                var payload = ServiceAgentIpc.BuildAuthPayload(ts, nonce, op, body);
                if (!ServiceAgentIpc.Verify(_token, payload, sig))
                {
                    await writer.WriteLineAsync("{\"ok\":false,\"error\":\"auth_sig\"}").ConfigureAwait(false);
                    return;
                }

                // v2.0.4 CRIT-1: Reject replayed nonces within the timestamp window.
                if (!TryConsumeNonce(nonce, ts))
                {
                    await writer.WriteLineAsync("{\"ok\":false,\"error\":\"auth_replay\"}").ConfigureAwait(false);
                    return;
                }

                string response;
                switch (op.ToLowerInvariant())
                {
                    case "ping":
                        response = JsonSerializer.Serialize(new
                        {
                            ok = true,
                            protocol = ServiceAgentIpc.ProtocolVersion,
                            version = ProductInfo.Version,
                            pong = true
                        });
                        break;
                    case "ops":
                        _metrics.TickRates();
                        var snap = _metrics.CreateSnapshot();
                        snap.ProductVersion = ProductInfo.Version;
                        snap.WeightedCorrelationEnabled = _weighted.Enabled;
                        snap.WeightedThreshold = _weighted.Threshold;
                        snap.PluginCount = _plugins.TotalCount;
                        snap.Pipeline = _detectionEngine?.GetTelemetryHealth() ?? new TelemetryPipelineSnapshot();
            snap.Etw = _etw?.LastHealthSnapshot ?? new EtwHealthSnapshot();
                        snap.AuditIntegrityDegraded = _eventLogger?.AuditIntegrityDegraded ?? true;
                        if (_registry != null)
                        {
                            var st = _registry.GetStats();
                            snap.RegisteredMonitors = st.TotalRegistered;
                            snap.RunningMonitors = st.Running;
                            foreach (var monitor in _registry.GetAllStatuses())
                                snap.SensorProgress[monitor.Name] = monitor.Progress;
                        }
                        response = JsonSerializer.Serialize(new { ok = true, ops = snap });
                        break;
                    case "health":
                        var stats = _registry?.GetStats();
                        response = JsonSerializer.Serialize(new
                        {
                            ok = true,
                            version = ProductInfo.Version,
                            monitorsRegistered = stats?.TotalRegistered ?? 0,
                            monitorsRunning = stats?.Running ?? 0,
                            monitorsLivenessConfirmed = stats?.TaskLivenessConfirmed ?? 0,
                            monitorsFailed = stats?.Failed ?? 0,
                            // Monitors intentionally off (optional feature disabled / capability
                            // absent). Reported so the dashboard shows an honest breakdown rather
                            // than treating a deliberately-off monitor as missing or failed.
                            monitorsDisabled = stats?.Disabled ?? 0,
                            startupTasksCompleted = stats?.Completed ?? 0,
                            monitorsStandby = stats?.Standby ?? 0,
                            monitorsUnhealthy = stats?.Unhealthy ?? 0,
                            collectionHealthy = stats?.CollectionHealthy ?? 0,
                            collectionUnverified = stats?.CollectionUnverified ?? 0,
                            etwHealth = _etw?.LastHealthSnapshot,
                            monitorDetails = _registry?.GetAllStatuses().Select(m => new
                            {
                                name = m.Name, state = m.State.ToString(), reason = m.LastError,
                                taskAlive = MonitorRegistry.IsTaskLivenessConfirmed(m, DateTimeOffset.UtcNow),
                                heartbeatCount = m.HeartbeatCount, lastHeartbeatUtc = m.LastHeartbeat,
                                collection = m.Progress,
                                queriesProcessed = (m.ServiceInstance as DnsQueryMonitor)?.QueriesProcessed
                            }).ToArray(),
                            plugins = _plugins.TotalCount,
                            firewallPolicy = _firewallPolicy?.Json
                        });
                        break;
                    case "scan":
                        // Trigger a one-time system scan (non-blocking - returns immediately)
                        if (_scanEngine.IsRunning)
                        {
                            response = JsonSerializer.Serialize(new { ok = true, status = "already_running" });
                        }
                        else
                        {
                            _ = Task.Run(async () =>
                            {
                                _lastScanResult = await _scanEngine.RunFullScanAsync().ConfigureAwait(false);
                            });
                            response = JsonSerializer.Serialize(new { ok = true, status = "started" });
                        }
                        break;
                    case "scan_status":
                        // Return scan progress/results
                        if (_scanEngine.IsRunning)
                        {
                            response = JsonSerializer.Serialize(new { ok = true, status = "running" });
                        }
                        else if (_lastScanResult != null)
                        {
                            response = JsonSerializer.Serialize(new
                            {
                                ok = true,
                                status = "completed",
                                result = _lastScanResult
                            });
                        }
                        else
                        {
                            response = JsonSerializer.Serialize(new { ok = true, status = "idle" });
                        }
                        break;
                    case "gfocus":
                        response = HandleGFocus(pipe, body);
                        break;
                    case "gfocus_status":
                        response = _gfocus == null ? JsonSerializer.Serialize(new { ok = false, error = "gfocus_unavailable" })
                            : JsonSerializer.Serialize(new { ok = true, path = GFocusAllowlist.DefaultPath,
                                text = _gfocus.AllowlistText(), status = _gfocus.Status });
                        break;
                    case "gfocus_allowlist":
                        // Changing the only exception list is host policy: elevated administrator caller only.
                        if (_gfocus == null || !IsAdministratorClient(pipe))
                        {
                            response = JsonSerializer.Serialize(new { ok = false, error = "Elevated administrator approval is required." });
                            break;
                        }
                        using (var allowDoc = JsonDocument.Parse(body))
                        {
                            var text = allowDoc.RootElement.TryGetProperty("text", out var textEl) ? textEl.GetString() ?? "" : "";
                            _gfocus.SaveAllowlist(text);
                        }
                        response = JsonSerializer.Serialize(new { ok = true });
                        break;
                    case "dns_inspect":
                        response = _dnsRepair == null ? JsonSerializer.Serialize(new { ok = false, error = "DNS repair unavailable" })
                            : JsonSerializer.Serialize(new { ok = true, data = _dnsRepair.Inspect() });
                        break;
                    case "dns_repair":
                    case "dns_restore":
                    case "dns_recover":
                        if (_dnsRepair == null || !IsAdministratorClient(pipe))
                        {
                            response = JsonSerializer.Serialize(new { ok = false, error = "Elevated administrator approval is required." });
                            break;
                        }
                        var dnsRequest = JsonSerializer.Deserialize<DnsRepairRequest>(body)
                            ?? throw new ArgumentException("Invalid DNS request.");
                        var dnsResult = await _dnsRepair.ExecuteAsync(dnsRequest, op.Equals("dns_restore", StringComparison.OrdinalIgnoreCase), ct, op.Equals("dns_recover", StringComparison.OrdinalIgnoreCase)).ConfigureAwait(false);
                        response = JsonSerializer.Serialize(new { ok = dnsResult.Status == "Verified", result = dnsResult });
                        break;
                    case "cert_distrust":
                        // Remediate a distrusted certificate: remove from Root, pin to Disallowed.
                        // Mirrors Registry\Certificates.reg. Fail-closed: CertRemediator refuses
                        // any thumbprint not on the authoritative distrust list.
                        // SECURITY (audit #3): removing a certificate from the machine Root store
                        // is privileged host mutation with the same blast radius as DNS repair,
                        // so it requires an elevated administrator caller - matching the dns_*
                        // gate. Possession of the IPC token (granted to any interactive session)
                        // is necessary but NOT sufficient for this operation.
                        if (!IsAdministratorClient(pipe))
                        {
                            response = JsonSerializer.Serialize(new { ok = false, error = "Elevated administrator approval is required." });
                            break;
                        }
                        response = HandleCertDistrust(body);
                        break;
                    default:
                        response = "{\"ok\":false,\"error\":\"unknown_op\"}";
                        break;
                }

                await writer.WriteLineAsync(response).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[IPC] Bad request");
                await writer.WriteLineAsync("{\"ok\":false,\"error\":\"bad_request\"}").ConfigureAwait(false);
            }
        }

        // Sensor facts from the Agent in an interactive session. The token alone is not enough: the
        // client must be the installed Agent image, and its pipe session bounds what it may report.
        private string HandleGFocus(NamedPipeServerStream pipe, string body)
        {
            if (_gfocus == null) return JsonSerializer.Serialize(new { ok = false, error = "gfocus_unavailable" });
            var session = PipeClientIdentity.AgentSession(pipe.SafePipeHandle);
            if (session == null) return JsonSerializer.Serialize(new { ok = false, error = "gfocus_client" });
            var report = JsonSerializer.Deserialize<GFocusReportBody>(body);
            if (report == null || report.Pid <= 4 || report.Born <= 0 || string.IsNullOrWhiteSpace(report.Image)
                || report.Image.Length > 1024 || !Enum.IsDefined(typeof(GFocusReportKind), report.Kind))
                return JsonSerializer.Serialize(new { ok = false, error = "gfocus_body" });
            bool queued = _gfocus.Report(new GFocusReport(report.Kind, session.Value, report.Pid, report.Born, report.Image));
            return JsonSerializer.Serialize(new { ok = queued });
        }

        internal static bool IsAdministratorClient(NamedPipeServerStream pipe)
        {
            bool administrator = false;
            try
            {
                pipe.RunAsClient(() =>
                {
                    using var identity = WindowsIdentity.GetCurrent(true);
                    if (identity == null)
                        return;

                    // SECURITY (audit #4): the UAC boundary. A non-elevated admin's process
                    // carries the *filtered* token, whose Administrators group is present only
                    // in a deny-only (SE_GROUP_USE_FOR_DENY_ONLY) state - IsInRole can still
                    // report true for it on some configurations. To genuinely require elevation
                    // (not merely admin-group membership), also check the token elevation type:
                    // a Limited token (split-token admin who has NOT elevated) is rejected even
                    // if IsInRole(Administrator) is true. Default/Full tokens pass.
                    bool inRole = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
                    if (!inRole)
                        return;

                    administrator = IsTokenElevated(identity.Token);
                });
            }
            catch (System.Security.SecurityException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
            catch (IOException) { return false; }
            catch (InvalidOperationException) { return false; }
            return administrator;
        }

        private enum TokenElevationType { Default = 1, Full = 2, Limited = 3 }
        private const int TokenInformationElevationType = 18;

        [System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError = true)]
        [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
        private static extern bool GetTokenInformation(
            IntPtr tokenHandle,
            int tokenInformationClass,
            out int tokenInformation,
            int tokenInformationLength,
            out int returnLength);

        /// <summary>
        /// Returns true when the token represents an elevated (Full) or non-split
        /// (Default) admin context, and false for a Limited split token (admin who has
        /// not gone through UAC). Fails closed to false on any error so a privileged op
        /// is never authorized on an inconclusive elevation check.
        /// </summary>
        private static bool IsTokenElevated(IntPtr tokenHandle)
        {
            try
            {
                if (tokenHandle == IntPtr.Zero)
                    return false;
                if (!GetTokenInformation(tokenHandle, TokenInformationElevationType,
                        out int typeValue, sizeof(int), out _))
                    return false;
                var elevationType = (TokenElevationType)typeValue;
                // Full = elevated split token. Default = non-split (e.g. built-in Administrator
                // or UAC disabled) where the single token is already fully privileged.
                // Limited = split-token admin that has NOT elevated -> reject.
                return elevationType == TokenElevationType.Full
                    || elevationType == TokenElevationType.Default;
            }
            catch { return false; }
        }

        /// <summary>
        /// Handles the <c>cert_distrust</c> op: parses a thumbprint from the signed request
        /// body and runs <see cref="CertRemediator.Distrust"/> (remove from Root, pin to
        /// Disallowed). Returns a JSON result the dashboard can surface.
        /// </summary>
        private string HandleCertDistrust(string body)
        {
            if (_certRemediator == null)
                return "{\"ok\":false,\"error\":\"remediator_unavailable\"}";

            string thumbprint = string.Empty;
            try
            {
                if (!string.IsNullOrWhiteSpace(body))
                {
                    using var bodyDoc = JsonDocument.Parse(body);
                    if (bodyDoc.RootElement.ValueKind == JsonValueKind.Object &&
                        bodyDoc.RootElement.TryGetProperty("thumbprint", out var tEl))
                    {
                        thumbprint = tEl.GetString() ?? string.Empty;
                    }
                }
            }
            catch
            {
                return "{\"ok\":false,\"error\":\"bad_body\"}";
            }

            if (string.IsNullOrWhiteSpace(thumbprint))
                return "{\"ok\":false,\"error\":\"missing_thumbprint\"}";

            // Fail-closed guard also lives in CertRemediator; check here for a clean 4xx-style reply.
            if (!CertDistrustList.IsDistrusted(thumbprint))
                return "{\"ok\":false,\"error\":\"not_distrusted\"}";

            try
            {
                var res = _certRemediator.Distrust(thumbprint);
                return JsonSerializer.Serialize(new
                {
                    ok = res.Success,
                    thumbprint = res.Thumbprint,
                    removedFromTrust = res.RemovedFromTrust,
                    addedToDisallowed = res.AddedToDisallowed,
                    message = res.Message
                });
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "[IPC] cert_distrust failed");
                return "{\"ok\":false,\"error\":\"remediation_failed\"}";
            }
        }

        /// <summary>
        /// v2.0.4 CRIT-1: Returns true if the nonce has not been seen before within the replay window.
        /// Prunes expired entries periodically to bound memory.
        /// </summary>
        private bool TryConsumeNonce(string nonce, long requestTs)
        {
            // Try to add the nonce; if it already exists, it's a replay
            if (!_usedNonces.TryAdd(nonce, requestTs))
                return false;

            // Periodic pruning: remove nonces older than MaxSkew window
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var lastPrune = Interlocked.Read(ref _lastNoncePruneTs);
            if (now - lastPrune > 30 && Interlocked.CompareExchange(ref _lastNoncePruneTs, now, lastPrune) == lastPrune)
            {
                var cutoff = now - (long)ServiceAgentIpc.MaxSkewInternal.TotalSeconds;
                foreach (var kvp in _usedNonces)
                {
                    if (kvp.Value < cutoff)
                        _usedNonces.TryRemove(kvp.Key, out _);
                }
                // Hard cap to prevent unbounded growth under DoS
                if (_usedNonces.Count > MaxNonceEntries)
                {
                    var oldest = _usedNonces.OrderBy(x => x.Value).Take(_usedNonces.Count - MaxNonceEntries);
                    foreach (var kvp in oldest)
                        _usedNonces.TryRemove(kvp.Key, out _);
                }
            }

            return true;
        }
    }

    /// <summary>Agent-side client (user session).</summary>
    public static class ServiceAgentIpcClient
    {
        public static async Task<string?> RequestAsync(string op, string body = "", int timeoutMs = 3000)
        {
            var token = ServiceAgentIpc.TryLoadToken();
            if (token == null) return null;

            try
            {
                using var deadline = new CancellationTokenSource(timeoutMs);
                using var pipe = new NamedPipeClientStream(
                    ".", ServiceAgentIpc.InstancePipeName, PipeDirection.InOut, PipeOptions.Asynchronous,
                    op == "dns_repair" || op == "dns_restore" || op == "dns_recover" || op == "cert_distrust" || op == "gfocus_allowlist"
                        ? TokenImpersonationLevel.Identification : TokenImpersonationLevel.None);
                var connectTask = pipe.ConnectAsync(timeoutMs);
                await BoundedIpcRequest.WithinDeadlineAsync(connectTask, deadline.Token).ConfigureAwait(false);
                if (!pipe.IsConnected) return null;

                // 3.7.1: do not hand a signed request to whatever owns the pipe name.
                if (!PipeServerIdentity.IsLegitimateService(pipe.SafePipeHandle)) return null;

                var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                var nonce = Guid.NewGuid().ToString("N");
                var payload = ServiceAgentIpc.BuildAuthPayload(ts, nonce, op, body);
                var sig = ServiceAgentIpc.Sign(token, payload);

                var req = JsonSerializer.Serialize(new
                {
                    op,
                    ts,
                    nonce,
                    sig,
                    body
                });

                using var writer = new StreamWriter(pipe, new UTF8Encoding(false), 4096, leaveOpen: true) { AutoFlush = true };
                using var reader = new StreamReader(pipe, Encoding.UTF8, false, 4096, leaveOpen: true);
                await BoundedIpcRequest.WithinDeadlineAsync(writer.WriteLineAsync(req), deadline.Token).ConfigureAwait(false);
                // One deadline covers connect, write and read. A connected but stuck
                // service must not hold dashboard requests indefinitely. Replies can
                // contain the complete monitor roster; retain a separate bounded cap.
                return await BoundedIpcRequest.ReadAsync(reader, TimeSpan.FromMilliseconds(timeoutMs), deadline.Token,
                    4 * 1024 * 1024).ConfigureAwait(false);
            }
            catch
            {
                return null;
            }
        }

        /// <summary>Synchronous helper for STA Agent UI.</summary>
        public static string? Request(string op, string body = "", int timeoutMs = 3000)
        {
            try
            {
                return RequestAsync(op, body, timeoutMs).GetAwaiter().GetResult();
            }
            catch
            {
                return null;
            }
        }
    }
}
