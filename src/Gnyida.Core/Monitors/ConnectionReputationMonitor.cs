// Connection Reputation Monitor - GGuard feature port (bogon space + per-connection owner hash reputation).
//
// Ported from the standalone GGuard tool (F:\Gorstak\GGuard) into Gnyida's limits:
//   1. Team Cymru fullbogons: an established connection to unrouted/reserved public-shaped space is
//      always anomalous (spoofed routes, scanner staging, misrouted C2). RFC1918/link-local/CGNAT are
//      skipped first (they are LAN, not bogons) so only public-looking space is scored.
//   2. Team Cymru Malware Hash Registry on the *connecting* executable: the hash reputation verdict is
//      computed for the program that owns the connection, so a known-malware binary is observed the moment
//      it talks, even when no scan touched it. Uses the shared OnlineHashReputation pipeline (bounded,
//      cached, keyless DNS) - same source as FileVerdictScanner.
//
// Same transport boundary as FeodoC2Monitor: one fixed HTTPS URL for the feed, service-only, no upload,
// bounded size and time, no redirects, TLS 1.2 with revocation checks. A missing, stale or invalid list
// means "no coverage", never "clean". Both findings are Tier2 / LogOnly: reputation and routing anomalies
// are context for correlation, not behaviour; GGuard's blanket firewall blocking is NOT brought back
// (the retired ThreatIntelFeedBlocker decision stands). No file containment is triggered from here.
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
namespace Gnyida.Core
{
    public sealed class ConnectionReputationMonitor : BackgroundService
    {
        internal const string BogonFeedUrl = "https://www.team-cymru.org/Services/Bogons/fullbogons-ipv4.txt";
        private const int MaxFeedBytes = 2 * 1024 * 1024;
        private const int MaxBogonEntries = 100000;
        private const long MaxHashFileBytes = 512L * 1024 * 1024;
        private static readonly TimeSpan FeedRefresh = TimeSpan.FromHours(6);
        private static readonly TimeSpan RetryAfterFailure = TimeSpan.FromMinutes(30);
        private static readonly TimeSpan MaxListAge = TimeSpan.FromDays(7);
        private static readonly TimeSpan ConnectionPoll = TimeSpan.FromSeconds(30);
        private static readonly TimeSpan AlertCooldown = TimeSpan.FromHours(1);
        private readonly DetectionEngine _detectionEngine;
        private readonly OnlineHashReputation _reputation;
        private readonly ILogger<ConnectionReputationMonitor> _logger;
        private readonly HttpClient _client;
        private readonly bool _ownsClient;
        private List<CidrRange> _bogons = new();
        private DateTime _loadedUtc = DateTime.MinValue;
        private DateTime _nextRefreshUtc = DateTime.MinValue;
        private readonly ConcurrentDictionary<string, DateTime> _alerted = new(StringComparer.Ordinal);
        private readonly Dictionary<string, (string Hash, DateTime WriteUtc)> _hashCache = new(StringComparer.OrdinalIgnoreCase);
        private string _state = "Not loaded; no coverage";
        public static string CachePath => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Gnyida", "bogon-ipv4.txt");
        public ConnectionReputationMonitor(DetectionEngine detectionEngine, OnlineHashReputation reputation,
            ILogger<ConnectionReputationMonitor> logger)
            : this(detectionEngine, reputation, logger, CreateClient(), ownsClient: true) { }
        internal ConnectionReputationMonitor(DetectionEngine detectionEngine, OnlineHashReputation reputation,
            ILogger<ConnectionReputationMonitor> logger, HttpClient client, bool ownsClient)
        {
            _detectionEngine = detectionEngine; _reputation = reputation; _logger = logger;
            _client = client; _ownsClient = ownsClient;
        }
        private static HttpClient CreateClient() => new(new HttpClientHandler
        {
            AllowAutoRedirect = false, UseCookies = false, CheckCertificateRevocationList = true,
            SslProtocols = System.Security.Authentication.SslProtocols.Tls12,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate
        }) { Timeout = TimeSpan.FromSeconds(15) };
        public object Snapshot() => new { Feed = BogonFeedUrl, State = Volatile.Read(ref _state), Entries = Volatile.Read(ref _bogons).Count, LoadedUtc = _loadedUtc };

        /// <summary>True when the image path is one of Gnyida's own executables in the install directory.</summary>
        internal static bool IsGnyidaImage(string? path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            return path.StartsWith(AppContext.BaseDirectory, StringComparison.OrdinalIgnoreCase);
        }

        internal readonly struct CidrRange
        {
            public readonly uint Network;
            public readonly uint Mask;
            private CidrRange(uint network, uint mask) { Network = network; Mask = mask; }
            public bool Contains(uint ip) => (ip & Mask) == Network;
            public static uint ToUInt(IPAddress ip)
            {
                var b = ip.GetAddressBytes();
                return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
            }
            public static bool TryParse(string cidr, out CidrRange range)
            {
                range = default;
                var parts = cidr.Split('/');
                if (parts.Length != 2) return false;
                if (!IPAddress.TryParse(parts[0], out var ip) || ip.GetAddressBytes().Length != 4) return false;
                if (!int.TryParse(parts[1], out int prefix) || prefix < 0 || prefix > 32) return false;
                uint mask = prefix == 0 ? 0u : 0xFFFFFFFFu << (32 - prefix);
                range = new CidrRange(ToUInt(ip) & mask, mask);
                return true;
            }
        }
        internal static bool IsBogon(List<CidrRange> bogons, IPAddress ip)
        {
            uint v = CidrRange.ToUInt(ip);
            foreach (var r in bogons)
                if (r.Contains(v)) return true;
            return false;
        }
        /// <summary>
        /// Parses the Team Cymru fullbogons list: '#' comments, one IPv4 CIDR per line. Returns null for an
        /// empty or malformed body, so a captive-portal page or error HTML never replaces a good list.
        /// </summary>
        internal static List<CidrRange>? ParseBogons(string? body)
        {
            if (string.IsNullOrWhiteSpace(body)) return null;
            var ranges = new List<CidrRange>();
            int bad = 0;
            foreach (var raw in body!.Split('\n'))
            {
                var line = raw.Trim();
                if (line.Length == 0 || line[0] == '#') continue;
                if (!CidrRange.TryParse(line, out var r)) { if (++bad > 50) return null; continue; }
                ranges.Add(r);
                if (ranges.Count > MaxBogonEntries) return null;
            }
            return ranges.Count == 0 ? null : ranges;
        }
        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            LoadCache();
            try { await Task.Delay(TimeSpan.FromSeconds(60), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    if (DateTime.UtcNow >= _nextRefreshUtc) await RefreshAsync(ct).ConfigureAwait(false);
                    await CheckConnectionsAsync(ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[ConnectionReputationMonitor] cycle failed"); }
                try { await Task.Delay(ConnectionPoll, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
        }
        private void LoadCache()
        {
            try
            {
                var fi = new FileInfo(CachePath);
                if (!fi.Exists || fi.Length > MaxFeedBytes || DateTime.UtcNow - fi.LastWriteTimeUtc > MaxListAge) return;
                var parsed = ParseBogons(File.ReadAllText(fi.FullName));
                if (parsed == null) return;
                Volatile.Write(ref _bogons, parsed);
                _loadedUtc = fi.LastWriteTimeUtc;
                Volatile.Write(ref _state, "Cached list: " + parsed.Count + " bogon ranges");
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[ConnectionReputationMonitor] cache unreadable"); }
        }
        private async Task RefreshAsync(CancellationToken ct)
        {
            _nextRefreshUtc = DateTime.UtcNow + RetryAfterFailure;
            string? body = null;
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, BogonFeedUrl);
                request.Headers.UserAgent.ParseAdd("Gnyida/" + ProductInfo.Version);
                using var response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
                if (response.IsSuccessStatusCode && response.Content.Headers.ContentLength <= MaxFeedBytes)
                {
                    using var stream = await response.Content.ReadAsStreamAsync().ConfigureAwait(false);
                    using var data = new MemoryStream();
                    var buffer = new byte[8192];
                    int n;
                    bool tooBig = false;
                    while ((n = await stream.ReadAsync(buffer, 0, buffer.Length, ct).ConfigureAwait(false)) > 0)
                    {
                        if (data.Length + n > MaxFeedBytes) { tooBig = true; break; }
                        data.Write(buffer, 0, n);
                    }
                    if (!tooBig) body = new UTF8Encoding(false, true).GetString(data.ToArray());
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex) { _logger.LogDebug(ex, "[ConnectionReputationMonitor] bogon download failed"); }
            var parsed = ParseBogons(body);
            if (parsed == null)
            {
                if (DateTime.UtcNow - _loadedUtc > MaxListAge)
                {
                    Volatile.Write(ref _bogons, new List<CidrRange>());
                    Volatile.Write(ref _state, "Unavailable; no coverage");
                }
                return;
            }
            Volatile.Write(ref _bogons, parsed);
            _loadedUtc = DateTime.UtcNow;
            Volatile.Write(ref _state, "Downloaded list: " + parsed.Count + " bogon ranges");
            _nextRefreshUtc = DateTime.UtcNow + FeedRefresh;
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(CachePath)!);
                File.WriteAllText(CachePath, body!, new UTF8Encoding(false));
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[ConnectionReputationMonitor] cache write failed"); }
            _logger.LogInformation("[ConnectionReputationMonitor] Loaded {Count} bogon ranges", parsed.Count);
        }
        private string? HashOf(string path)
        {
            DateTime writeUtc;
            try { writeUtc = File.GetLastWriteTimeUtc(path); }
            catch (Exception ex) { _logger.LogDebug(ex, "[ConnectionReputationMonitor] stat failed: {Path}", path); return null; }
            if (_hashCache.TryGetValue(path, out var cached) && cached.WriteUtc == writeUtc) return cached.Hash;
            try
            {
                if (new FileInfo(path).Length > MaxHashFileBytes) return null;
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using var sha = SHA256.Create();
                var hash = BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "").ToLowerInvariant();
                if (_hashCache.Count > 4096) _hashCache.Clear();
                _hashCache[path] = (hash, writeUtc);
                return hash;
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[ConnectionReputationMonitor] hash failed: {Path}", path); return null; }
        }
        private bool Cooldown(string key)
        {
            if (_alerted.TryGetValue(key, out var last) && DateTime.UtcNow - last < AlertCooldown) return false;
            _alerted[key] = DateTime.UtcNow;
            if (_alerted.Count > 4096) _alerted.Clear();
            return true;
        }
        private async Task CheckConnectionsAsync(CancellationToken ct)
        {
            var rows = new List<ConnectionRow>();
            NativeConnectionTable.Enumerate(includeUdp: false, row =>
            {
                if (row.IsEstablished && !row.IsIpv6 && IPAddress.TryParse(row.RemoteAddress, out var ip) && !FeodoC2Monitor.IsNonPublic(ip))
                    rows.Add(row);
                return rows.Count < 512;
            });
            var bogons = Volatile.Read(ref _bogons);
            foreach (var row in rows)
            {
                if (ct.IsCancellationRequested) return;
                var remote = IPAddress.Parse(row.RemoteAddress);
                // Check 1 (GGuard port): bogon / unrouted space.
                if (bogons.Count > 0 && IsBogon(bogons, remote) && Cooldown("bogon|" + row.Pid + "|" + row.RemoteAddress))
                {
                    string name = "unknown";
                    try { using var p = Process.GetProcessById(row.Pid); name = p.ProcessName; }
                    catch (ArgumentException) { } catch (InvalidOperationException) { }
                    await _detectionEngine.EmitAsync(BuildBogonEvent(name, row, _loadedUtc)).ConfigureAwait(false);
                }
                // Check 2 (GGuard port): MHR verdict on the connecting executable.
                string? image = null;
                try { using var p = Process.GetProcessById(row.Pid); image = p.MainModule?.FileName; }
                catch (Exception ex) { _logger.LogDebug(ex, "[ConnectionReputationMonitor] owner lookup failed for PID {Pid}", row.Pid); }
                if (IsGnyidaImage(image) || string.IsNullOrEmpty(image)) continue;
                var hash = HashOf(image!);
                if (hash == null) continue;
                var verdict = await _reputation.QueryAsync(hash, ct).ConfigureAwait(false);
                if (verdict != HashVerdict.Unsafe || !Cooldown("mhr|" + hash)) continue;
                await _detectionEngine.EmitAsync(BuildMhrEvent(Path.GetFileName(image), row, image!, hash)).ConfigureAwait(false);
            }
        }
        /// <summary>The bogon detection shape. Tier2 / LogOnly: a routing anomaly for correlation, never a kill.</summary>
        internal static DetectionEvent BuildBogonEvent(string processName, ConnectionRow row, DateTime loadedUtc) => new DetectionEvent
        {
            RuleName = "Threat Intel: Connection to Bogon Address Space",
            Evidence = $"Process '{processName}' (PID {row.Pid}) has an established connection to {row.RemoteAddress}:{row.RemotePort}, inside Team Cymru fullbogons unrouted/reserved space (list loaded {loadedUtc:u}).",
            Reasoning = "The destination sits in address space that should never be routed publicly (unallocated or reserved). " +
                        "Legitimate services do not live there; scanners, spoofed routes and misdirected C2 do. " +
                        "Routing anomalies can also come from ISP or VPN configuration, so this is a Tier2 indicator for correlation.",
            Confidence = 0.85,
            Tier = DetectionTier.Tier2Indicator,
            AuthorizedResponse = ResponseAction.LogOnly,
            ProcessName = processName,
            ProcessId = row.Pid,
            SignalType = SignalType.NetworkC2,
            Metadata = new Dictionary<string, string>
            {
                ["RemoteIp"] = row.RemoteAddress, ["RemotePort"] = row.RemotePort.ToString(),
                ["Feed"] = "TeamCymruFullbogons", ["Source"] = "GGuard port", ["ObserveOnly"] = "true",
                ["MITRE"] = "T1071 (Application Layer Protocol)",
            }
        };
        /// <summary>The MHR connection-owner detection shape. Tier2 / LogOnly: hash reputation, not behaviour.</summary>
        internal static DetectionEvent BuildMhrEvent(string ownerName, ConnectionRow row, string image, string hash) => new DetectionEvent
        {
            RuleName = "Threat Intel: Connecting Executable Is Known Malware",
            Evidence = $"Process '{ownerName}' (PID {row.Pid}, {image}) connects to {row.RemoteAddress}:{row.RemotePort}; its SHA-256 {hash} is listed by the Team Cymru Malware Hash Registry as known malware.",
            Reasoning = "Exact public malware hash on the program that owns the connection. This is a reputation verdict on the file, " +
                        "not observed behaviour, so it is a Tier2 indicator: the correlation engine combines it with behavioural " +
                        "evidence on the same process. No file containment is triggered from this monitor.",
            Confidence = 0.9,
            Tier = DetectionTier.Tier2Indicator,
            AuthorizedResponse = ResponseAction.LogOnly,
            ProcessName = ownerName,
            ProcessId = row.Pid,
            SignalType = SignalType.NetworkC2,
            Metadata = new Dictionary<string, string>
            {
                ["RemoteIp"] = row.RemoteAddress, ["RemotePort"] = row.RemotePort.ToString(),
                ["ImagePath"] = image, ["Sha256"] = hash,
                ["Feed"] = "TeamCymruMHR", ["Source"] = "GGuard port", ["ObserveOnly"] = "true",
                ["MITRE"] = "T1071 (Application Layer Protocol)",
            }
        };
        public override void Dispose()
        {
            if (_ownsClient) _client.Dispose();
            base.Dispose();
        }
    }
}
