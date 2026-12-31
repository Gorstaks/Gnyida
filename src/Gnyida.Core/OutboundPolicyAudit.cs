using System;
using System.Diagnostics;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core
{
    public sealed class OutboundAuditSnapshot
    {
        public string Mode => "Audit";
        public bool Enforcement => false;
        public string Status { get; internal set; } = "Pending";
        public DateTimeOffset? CheckedUtc { get; internal set; }
        public JsonElement? Report { get; internal set; }
    }

    /// <summary>One read-only audit for the whole machine, supervised by the network group.</summary>
    public sealed class OutboundPolicyAudit
    {
        internal InternetFilterAudit? Filters { get; }
        private readonly IWindowsFirewallPolicyBridge _host;
        private readonly ILogger<OutboundPolicyAudit> _logger;
        private readonly JsonlEventLogger _journal;
        private readonly Stopwatch _clock = Stopwatch.StartNew();
        private OutboundAuditSnapshot _snapshot = new();
        private long _lastCheck;
        private string? _lastKey;

        public OutboundPolicyAudit(IWindowsFirewallPolicyBridge host, ILogger<OutboundPolicyAudit> logger,
            JsonlEventLogger journal, InternetFilterAudit? filters = null)
        {
            Filters = filters;
            _host = host;
            _logger = logger;
            _journal = journal;
        }

        public OutboundAuditSnapshot Snapshot
        {
            get
            {
                var current = Volatile.Read(ref _snapshot);
                if (current.CheckedUtc.HasValue &&
                    _clock.ElapsedMilliseconds - Interlocked.Read(ref _lastCheck) > TimeSpan.FromMinutes(8).TotalMilliseconds)
                    return new OutboundAuditSnapshot { Status = "Stale", CheckedUtc = current.CheckedUtc };
                return current;
            }
        }

        internal async Task RunAsync(CancellationToken ct)
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(45), ct).ConfigureAwait(false);
                while (!ct.IsCancellationRequested)
                {
                    await RefreshAsync(ct).ConfigureAwait(false);
                    await Task.Delay(TimeSpan.FromMinutes(5), ct).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
        }

        internal static OutboundAuditSnapshot Parse(string json)
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.GetProperty("Mode").GetString() != "Audit" ||
                root.GetProperty("Enforcement").ValueKind != JsonValueKind.False ||
                root.GetProperty("ReviewId").GetString()?.Length != 64 ||
                root.GetProperty("Profiles").GetArrayLength() != 3 ||
                root.GetProperty("Proposed").ValueKind != JsonValueKind.Array)
                throw new JsonException("Invalid outbound audit summary");
            return new OutboundAuditSnapshot
            {
                Status = root.GetProperty("Blockers").GetArrayLength() == 0 ? "Preview" : "NeedsReview",
                CheckedUtc = DateTimeOffset.UtcNow, Report = root.Clone()
            };
        }

        internal async Task RefreshAsync(CancellationToken ct)
        {
            OutboundAuditSnapshot current;
            try
            {
                ct.ThrowIfCancellationRequested();
                current = Parse(await _host.RunAsync("OutboundAudit", ct).ConfigureAwait(false));
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Outbound audit unavailable. No firewall changes requested.");
                current = new OutboundAuditSnapshot { Status = "Unavailable", CheckedUtc = DateTimeOffset.UtcNow };
            }

            Interlocked.Exchange(ref _lastCheck, _clock.ElapsedMilliseconds);
            Volatile.Write(ref _snapshot, current);
            try
            {
                var key = current.Status + current.Report?.GetProperty("ReviewId").GetString();
                if (current.Report is JsonElement report && report.TryGetProperty("InternetPolicy", out var policy))
                    key += policy.GetProperty("State").GetString() + policy.GetProperty("Selected").GetString();
                if (key == _lastKey) return;
                await _journal.LogEventAsync("outbound_policy_audit", current).ConfigureAwait(false);
                _lastKey = key;
            }
            catch (Exception ex) { _logger.LogWarning(ex, "Could not journal outbound policy audit"); }
        }
    }
}
