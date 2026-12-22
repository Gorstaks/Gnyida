using System;
using System.Collections.Concurrent;
using System.IO;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core
{
    /// <summary>
    /// Keyless hash reputation for execution-time or explicit on-demand analysis (file-arrival
    /// watchers remain metadata-only):
    /// - Team Cymru Malware Hash Registry (DNS API) supplies the known-malware verdict (<see cref="HashVerdict.Unsafe"/>),
    ///   which drives at-rest file containment only, never a process kill.
    /// - CIRCL hashlookup supplies known-file context (<see cref="HashVerdict.Known"/>), never trust.
    /// Anything else, including any failure, is <see cref="HashVerdict.Unknown"/>.
    /// </summary>
    public sealed class OnlineHashReputation : IDisposable
    {
        internal const string CirclLookup = "https://hashlookup.circl.lu/lookup/sha256/";
        private const int MaxResponseBytes = 64 * 1024;
        private const int MaxRequestsPerMinute = 60;

        private readonly HttpClient _client;
        private readonly ILogger<OnlineHashReputation> _logger;
        private readonly bool _ownsClient;
        private readonly SemaphoreSlim _queries = new(2, 2);
        private readonly ConcurrentDictionary<string, (HashVerdict verdict, DateTimeOffset until)> _cache = new();
        private readonly object _budget = new();
        private long _budgetStartTicks;
        private int _requestsThisMinute;
        private string _state = "Not checked";

        public OnlineHashReputation(HttpClient client, ILogger<OnlineHashReputation> logger,
            bool ownsClient = false, string? ignoredLegacyApiKey = null)
        {
            _client = client ?? throw new ArgumentNullException(nameof(client));
            _logger = logger ?? throw new ArgumentNullException(nameof(logger));
            _ownsClient = ownsClient;
            // Deliberately ignore the legacy key parameter. Gnyida no longer integrates
            // Auth-Key-required malware feeds.
        }

        public object Snapshot() => new
        {
            Enabled = true,
            HashOnly = true,
            Source = "Team Cymru Malware Hash Registry (DNS) + CIRCL hashlookup",
            Scope = "Known-malware verdict (MHR, file containment only) and known-file context (CIRCL, no trust)",
            State = Volatile.Read(ref _state),
            CacheEntries = _cache.Count,
            MaxRequestsPerMinute
        };

        internal static bool ValidHash(string hash)
        {
            if (hash == null || hash.Length != 64) return false;
            foreach (char c in hash)
                if (!(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F')) return false;
            return true;
        }

        public async Task<HashVerdict> QueryAsync(string hash, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            if (!ValidHash(hash)) return HashVerdict.Unknown;
            hash = hash.ToLowerInvariant();

            if (_cache.TryGetValue(hash, out var cached) && cached.until > DateTimeOffset.UtcNow)
                return cached.verdict;

            bool admitted;
            lock (_budget)
            {
                long now = DateTime.UtcNow.Ticks;
                if (now - _budgetStartTicks >= TimeSpan.FromMinutes(1).Ticks)
                {
                    _budgetStartTicks = now;
                    _requestsThisMinute = 0;
                }
                admitted = _requestsThisMinute < MaxRequestsPerMinute;
                if (admitted) _requestsThisMinute++;
            }
            if (!admitted || !await _queries.WaitAsync(0, ct).ConfigureAwait(false))
            {
                Volatile.Write(ref _state, "Query budget busy; result unknown");
                return HashVerdict.Unknown;
            }

            HashVerdict verdict = HashVerdict.Unknown;
            try
            {
                // 1. Team Cymru Malware Hash Registry (keyless DNS API): the malware verdict.
                int? avHits = null;
                try
                {
                    avHits = await QueryMalwareHashRegistryAsync(hash, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                catch (Exception ex)
                {
                    _logger.LogDebug(ex, "Team Cymru MHR unavailable; no malware verdict inferred");
                }
                if (avHits is int pct && IsMalwareVerdict(pct))
                {
                    verdict = HashVerdict.Unsafe;
                    Volatile.Write(ref _state, $"Team Cymru MHR: known malware ({pct}% AV detection)");
                    _logger.LogWarning("[HashReputation] {Hash} is known malware in Team Cymru MHR ({Pct}% AV detection)", hash, pct);
                }
                else
                {
                    // 2. CIRCL hashlookup: known-file context only.
                    string? body = await GetBoundedAsync(CirclLookup + hash, ct).ConfigureAwait(false);
                    if (body != null && IsExactCirclMatch(body, hash)) verdict = HashVerdict.Known;
                    Volatile.Write(ref _state, verdict == HashVerdict.Known
                        ? "Exact known-file match; not a clean verdict"
                        : "No exact known-file match; malware status unknown");
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex)
            {
                Volatile.Write(ref _state, "Unavailable; result unknown");
                _logger.LogDebug(ex, "CIRCL hashlookup unavailable; no malware verdict inferred");
            }
            finally { _queries.Release(); }

            if (_cache.Count >= 4096) _cache.Clear();
            _cache[hash] = (verdict, DateTimeOffset.UtcNow.AddMinutes(verdict == HashVerdict.Unknown ? 1 : 15));
            return verdict;
        }

        // ---------------------------------------------------------------------------------
        // Team Cymru Malware Hash Registry (https://hash.cymru.com/docs_dns). Keyless DNS API:
        // TXT <sha256 first 32>.<sha256 last 32>.hash.cymru.com -> "<unix epoch> <AV hit %>",
        // NXDOMAIN when the hash is not known malware. Queried through the Windows DNS client
        // (DnsQuery_W), so it follows the configured resolvers / NRPT / DoH and needs no new
        // firewall exception. Only the hash leaves the machine. Free for non-commercial use.
        // ---------------------------------------------------------------------------------
        internal const string MhrZone = "hash.cymru.com";
        /// <summary>Lowest AV detection percentage treated as malware. MHR lists a hash only when its own
        /// analysis classified it as malware; the floor keeps single-engine outliers out of file containment.</summary>
        internal const int MinAvHitPercent = 10;
        private static readonly TimeSpan MhrTimeout = TimeSpan.FromSeconds(5);

        /// <summary>Test seam: TXT resolver. Null result = not listed (NXDOMAIN).</summary>
        internal Func<string, string?> TxtResolver { get; set; } = ResolveTxt;

        internal static bool IsMalwareVerdict(int avHitPercent) => avHitPercent >= MinAvHitPercent && avHitPercent <= 100;

        internal static string MhrQueryName(string sha256) =>
            sha256.Substring(0, 32) + "." + sha256.Substring(32, 32) + "." + MhrZone;

        /// <summary>Parses "&lt;epoch&gt; &lt;percent&gt;". Returns null when the record is malformed.</summary>
        internal static int? ParseMhrTxt(string? txt)
        {
            if (string.IsNullOrWhiteSpace(txt)) return null;
            var parts = txt!.Trim().Trim('"').Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) return null;
            if (!long.TryParse(parts[0], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out _))
                return null;
            if (!int.TryParse(parts[1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int pct))
                return null;
            return pct is >= 0 and <= 100 ? pct : null;
        }

        /// <summary>AV hit percentage when MHR lists the hash as malware; null when not listed or unavailable.</summary>
        private async Task<int?> QueryMalwareHashRegistryAsync(string sha256, CancellationToken ct)
        {
            string name = MhrQueryName(sha256);
            var resolver = TxtResolver;
            var lookup = Task.Run(() => resolver(name), ct);
            var finished = await Task.WhenAny(lookup, Task.Delay(MhrTimeout, ct)).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            if (finished != lookup) return null;
            return ParseMhrTxt(await lookup.ConfigureAwait(false));
        }

        private const ushort DnsTypeText = 0x0010;
        private const uint DnsQueryStandard = 0x0;
        private const int DnsFreeRecordList = 1;
        private const int DnsErrorNameError = 9003; // DNS_ERROR_RCODE_NAME_ERROR (NXDOMAIN)

        [System.Runtime.InteropServices.DllImport("dnsapi.dll", EntryPoint = "DnsQuery_W", CharSet = System.Runtime.InteropServices.CharSet.Unicode, ExactSpelling = true)]
        private static extern int DnsQuery(string name, ushort type, uint options, IntPtr extra, out IntPtr results, IntPtr reserved);

        [System.Runtime.InteropServices.DllImport("dnsapi.dll", ExactSpelling = true)]
        private static extern void DnsRecordListFree(IntPtr recordList, int freeType);

        /// <summary>First TXT string for <paramref name="name"/>, or null (NXDOMAIN / no TXT record / error).</summary>
        private static string? ResolveTxt(string name)
        {
            int status = DnsQuery(name, DnsTypeText, DnsQueryStandard, IntPtr.Zero, out IntPtr list, IntPtr.Zero);
            if (status != 0 || list == IntPtr.Zero)
            {
                // NXDOMAIN (DNS_ERROR_RCODE_NAME_ERROR) means "not known malware"; other errors are "unavailable".
                // Both are null here: absence is never a clean verdict.
                if (list != IntPtr.Zero) DnsRecordListFree(list, DnsFreeRecordList);
                return null;
            }
            try
            {
                // DNS_RECORD: pNext, pName, wType, wDataLength, Flags, dwTtl, dwReserved, then Data.
                int dataOffset = 2 * IntPtr.Size + 16;
                for (IntPtr rec = list; rec != IntPtr.Zero; rec = System.Runtime.InteropServices.Marshal.ReadIntPtr(rec, 0))
                {
                    ushort type = unchecked((ushort)System.Runtime.InteropServices.Marshal.ReadInt16(rec, 2 * IntPtr.Size));
                    if (type != DnsTypeText) continue;
                    // DNS_TXT_DATA: DWORD dwStringCount, then PWSTR pStringArray[] (pointer-aligned).
                    int count = System.Runtime.InteropServices.Marshal.ReadInt32(rec, dataOffset);
                    if (count < 1) continue;
                    IntPtr str = System.Runtime.InteropServices.Marshal.ReadIntPtr(rec, dataOffset + IntPtr.Size);
                    if (str == IntPtr.Zero) continue;
                    string? value = System.Runtime.InteropServices.Marshal.PtrToStringUni(str);
                    if (!string.IsNullOrEmpty(value) && value!.Length <= 256) return value;
                }
                return null;
            }
            finally
            {
                DnsRecordListFree(list, DnsFreeRecordList);
            }
        }

        internal static bool IsExactCirclMatch(string body, string hash)
        {
            using var json = JsonDocument.Parse(body);
            return json.RootElement.ValueKind == JsonValueKind.Object &&
                json.RootElement.TryGetProperty("SHA-256", out var match) && match.ValueKind == JsonValueKind.String &&
                string.Equals(match.GetString(), hash, StringComparison.OrdinalIgnoreCase);
        }

        private async Task<string?> GetBoundedAsync(string url, CancellationToken ct)
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(TimeSpan.FromSeconds(8));
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.UserAgent.ParseAdd("Gnyida/" + ProductInfo.Version);
            using var response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode || response.Content.Headers.ContentLength > MaxResponseBytes) return null;
            using var stream = await response.Content.ReadAsStreamAsync().ConfigureAwait(false);
            using var data = new MemoryStream();
            var bytes = new byte[8192];
            int count;
            while ((count = await stream.ReadAsync(bytes, 0, bytes.Length, deadline.Token).ConfigureAwait(false)) > 0)
            {
                if (data.Length + count > MaxResponseBytes) return null;
                data.Write(bytes, 0, count);
            }
            return new UTF8Encoding(false, true).GetString(data.ToArray());
        }

        public void Dispose()
        {
            if (_ownsClient) _client.Dispose();
            _queries.Dispose();
        }
    }
}
