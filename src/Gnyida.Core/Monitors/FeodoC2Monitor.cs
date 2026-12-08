// FeodoC2Monitor - imported from standalone NanoAV 0.0.4 (NanoThreatIntelFeed.cs), within Gnyida's limits.
//
// abuse.ch Feodo Tracker publishes the IPs of currently active botnet C2 servers (Dridex, Emotet/Heodo,
// TrickBot, QakBot, BazarLoader, ...). The list needs no Auth-Key, unlike MalwareBazaar and ThreatFox.
//
// Same boundary as OnlineHashReputation: one fixed HTTPS URL, service-only, no upload of anything, bounded
// size and time, no redirects, TLS 1.2 with revocation checks. A missing, stale or invalid list means
// "no coverage", never "clean". Matching an established connection is Tier2 / LogOnly: an IP on a list is
// reputation, not behaviour, and the retired ThreatIntelFeedBlocker's blanket firewall blocking is NOT
// brought back. The correlation engine can combine the finding with behavioural evidence on the same PID.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core
{
    public sealed class FeodoC2Monitor : BackgroundService
    {
        internal const string FeedUrl = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt";
        private const int MaxBytes = 1024 * 1024;
        private const int MaxEntries = 20000;
        private static readonly TimeSpan Refresh = TimeSpan.FromHours(6);
        private static readonly TimeSpan RetryAfterFailure = TimeSpan.FromMinutes(30);
        private static readonly TimeSpan MaxListAge = TimeSpan.FromHours(48);
        private static readonly TimeSpan ConnectionPoll = TimeSpan.FromSeconds(30);
        private static readonly TimeSpan AlertCooldown = TimeSpan.FromHours(1);

        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<FeodoC2Monitor> _logger;
        private readonly HttpClient _client;
        private readonly bool _ownsClient;
        private HashSet<string> _ips = new(StringComparer.Ordinal);
        private DateTime _loadedUtc = DateTime.MinValue;
        private DateTime _nextRefreshUtc = DateTime.MinValue;
        private readonly ConcurrentDictionary<string, DateTime> _alerted = new(StringComparer.Ordinal);
        private string _state = "Not loaded; no coverage";

        public static string CachePath => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Gnyida", "feodo-ipblocklist.txt");

        public FeodoC2Monitor(DetectionEngine detectionEngine, ILogger<FeodoC2Monitor> logger)
            : this(detectionEngine, logger, CreateClient(), ownsClient: true) { }

        internal FeodoC2Monitor(DetectionEngine detectionEngine, ILogger<FeodoC2Monitor> logger, HttpClient client, bool ownsClient)
        {
            _detectionEngine = detectionEngine; _logger = logger; _client = client; _ownsClient = ownsClient;
        }

        private static HttpClient CreateClient() => new(new HttpClientHandler
        {
            AllowAutoRedirect = false, UseCookies = false, CheckCertificateRevocationList = true,
            SslProtocols = System.Security.Authentication.SslProtocols.Tls12,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate
        }) { Timeout = TimeSpan.FromSeconds(15) };

        public object Snapshot() => new { Feed = FeedUrl, State = Volatile.Read(ref _state), Entries = Volatile.Read(ref _ips).Count, LoadedUtc = _loadedUtc };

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
                    await CheckConnectionsAsync().ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[FeodoC2Monitor] cycle failed"); }
                try { await Task.Delay(ConnectionPoll, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
        }

        private void LoadCache()
        {
            try
            {
                var fi = new FileInfo(CachePath);
                if (!fi.Exists || fi.Length > MaxBytes || DateTime.UtcNow - fi.LastWriteTimeUtc > MaxListAge) return;
                var parsed = ParseFeed(File.ReadAllText(fi.FullName));
                if (parsed == null) return;
                Apply(parsed, fi.LastWriteTimeUtc, "Cached list");
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[FeodoC2Monitor] cache unreadable"); }
        }

        private void Apply(HashSet<string> ips, DateTime loadedUtc, string source)
        {
            Volatile.Write(ref _ips, ips);
            _loadedUtc = loadedUtc;
            Volatile.Write(ref _state, source + ": " + ips.Count + " botnet C2 IPs");
        }

        private async Task RefreshAsync(CancellationToken ct)
        {
            _nextRefreshUtc = DateTime.UtcNow + RetryAfterFailure;
            string? body = null;
            try { body = await GetBoundedAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex) { _logger.LogDebug(ex, "[FeodoC2Monitor] download failed"); }
            var parsed = ParseFeed(body);
            if (parsed == null)
            {
                if (DateTime.UtcNow - _loadedUtc > MaxListAge) { Volatile.Write(ref _ips, new HashSet<string>(StringComparer.Ordinal)); Volatile.Write(ref _state, "Unavailable; no coverage"); }
                return;
            }
            Apply(parsed, DateTime.UtcNow, "Downloaded list");
            _nextRefreshUtc = DateTime.UtcNow + Refresh;
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(CachePath)!);
                File.WriteAllText(CachePath, body!, new UTF8Encoding(false));
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[FeodoC2Monitor] cache write failed"); }
            _logger.LogInformation("[FeodoC2Monitor] Loaded {Count} Feodo Tracker botnet C2 IPs", parsed.Count);
        }

        private async Task<string?> GetBoundedAsync(CancellationToken ct)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, FeedUrl);
            request.Headers.UserAgent.ParseAdd("Gnyida/" + ProductInfo.Version);
            using var response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode || response.Content.Headers.ContentLength > MaxBytes) return null;
            using var stream = await response.Content.ReadAsStreamAsync().ConfigureAwait(false);
            using var data = new MemoryStream();
            var buffer = new byte[8192];
            int n;
            while ((n = await stream.ReadAsync(buffer, 0, buffer.Length, ct).ConfigureAwait(false)) > 0)
            {
                if (data.Length + n > MaxBytes) return null;
                data.Write(buffer, 0, n);
            }
            return new UTF8Encoding(false, true).GetString(data.ToArray());
        }

        /// <summary>
        /// Parses the Feodo Tracker text list: '#' comments, one IPv4 per line. Returns null for an empty or
        /// malformed body, so a captive-portal page or error HTML never replaces a good list. Private, loopback,
        /// link-local and multicast addresses are dropped, since a list entry there would match LAN traffic.
        /// </summary>
        internal static HashSet<string>? ParseFeed(string? body)
        {
            if (string.IsNullOrWhiteSpace(body)) return null;
            var ips = new HashSet<string>(StringComparer.Ordinal);
            int bad = 0;
            foreach (var raw in body!.Split('\n'))
            {
                var line = raw.Trim();
                if (line.Length == 0 || line[0] == '#') continue;
                if (!ThreatIntelFeedBlocker.IsValidIpOrCidr(line) || line.IndexOf('/') >= 0 || IsNonPublic(line)) { if (++bad > 50) return null; continue; }
                ips.Add(line);
                if (ips.Count > MaxEntries) return null;
            }
            return ips.Count == 0 ? null : ips;
        }

        internal static bool IsNonPublic(string ip)
        {
            if (!IPAddress.TryParse(ip, out var a)) return true;
            var b = a.GetAddressBytes();
            if (b.Length != 4) return true;
            return b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] >= 224 ||
                   (b[0] == 169 && b[1] == 254) || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                   (b[0] == 192 && b[1] == 168) || (b[0] == 100 && b[1] >= 64 && b[1] <= 127);
        }

        private async Task CheckConnectionsAsync()
        {
            var ips = Volatile.Read(ref _ips);
            if (ips.Count == 0) return;
            var hits = new List<ConnectionRow>();
            NativeConnectionTable.Enumerate(includeUdp: false, row =>
            {
                if (row.IsEstablished && !row.IsIpv6 && ips.Contains(row.RemoteAddress)) hits.Add(row);
                return hits.Count < 64;
            });
            foreach (var row in hits)
            {
                string key = row.Pid + "|" + row.RemoteAddress;
                if (_alerted.TryGetValue(key, out var last) && DateTime.UtcNow - last < AlertCooldown) continue;
                _alerted[key] = DateTime.UtcNow;
                if (_alerted.Count > 4096) _alerted.Clear();
                string name = "unknown";
                try { using var p = System.Diagnostics.Process.GetProcessById(row.Pid); name = p.ProcessName; } catch (ArgumentException) { } catch (InvalidOperationException) { }
                await _detectionEngine.EmitAsync(new DetectionEvent
                {
                    RuleName = "Threat Intel: Connection to Feodo Tracker Botnet C2",
                    Evidence = $"Process '{name}' (PID {row.Pid}) has an established connection to {row.RemoteAddress}:{row.RemotePort}, listed by abuse.ch Feodo Tracker as an active botnet C2 server (list loaded {_loadedUtc:u}).",
                    Reasoning = "IP reputation from a public botnet C2 list. A listed IP can be shared or reassigned hosting, so this is a Tier2 indicator for correlation; Gnyida does not firewall the list.",
                    Confidence = 0.85,
                    Tier = DetectionTier.Tier2Indicator,
                    AuthorizedResponse = ResponseAction.LogOnly,
                    ProcessName = name,
                    ProcessId = row.Pid,
                    SignalType = SignalType.NetworkC2,
                    Metadata = new Dictionary<string, string>
                    {
                        ["RemoteIp"] = row.RemoteAddress, ["RemotePort"] = row.RemotePort.ToString(),
                        ["Feed"] = "FeodoTracker", ["Source"] = "NanoAV 0.0.4 import", ["ObserveOnly"] = "true",
                        ["MITRE"] = "T1071 (Application Layer Protocol)",
                    }
                }).ConfigureAwait(false);
            }
        }

        public override void Dispose()
        {
            if (_ownsClient) _client.Dispose();
            base.Dispose();
        }
    }
}
