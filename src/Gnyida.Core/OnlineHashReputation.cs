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
    /// Optional fixed-endpoint CIRCL known-file context. This is not a malware verdict
    /// service. Callers invoke it only for execution-time or explicit on-demand analysis;
    /// file-arrival events and local YARA matches must never trigger this lookup.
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
            Source = "CIRCL hashlookup",
            Scope = "Exact known-file context only; not a malware verdict",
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
                string? body = await GetBoundedAsync(CirclLookup + hash, ct).ConfigureAwait(false);
                if (body != null && IsExactCirclMatch(body, hash)) verdict = HashVerdict.Known;
                Volatile.Write(ref _state, verdict == HashVerdict.Known
                    ? "Exact known-file match; not a clean verdict"
                    : "No exact known-file match; malware status unknown");
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex)
            {
                Volatile.Write(ref _state, "Unavailable; result unknown");
                _logger.LogDebug(ex, "CIRCL hashlookup unavailable; no malware verdict inferred");
            }
            finally { _queries.Release(); }

            if (_cache.Count >= 4096) _cache.Clear();
            _cache[hash] = (verdict, DateTimeOffset.UtcNow.AddMinutes(verdict == HashVerdict.Known ? 15 : 1));
            return verdict;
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
