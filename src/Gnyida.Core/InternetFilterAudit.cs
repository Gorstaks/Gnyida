using System.Text.Json;

namespace Gnyida.Core;

// Compare public TCP samples to the actual verified permit inventory. A TCP sample
// is not a WFP verdict. Explicit denies, other permits and initiation direction are unknown.
public sealed class InternetFilterAudit
{
    private readonly object _gate = new();
    private long _matched, _unmatched, _unknown;

    private static bool Includes(JsonElement items, string value) =>
        items.ValueKind == JsonValueKind.Array && items.EnumerateArray().Any(item =>
            string.Equals(item.ToString(), value, StringComparison.OrdinalIgnoreCase));

    internal string Observe(OutboundAuditSnapshot audit, int pid, string? path, bool serviceHost,
        string? matchedService, string remote, int port)
    {
        string result = "Unknown";
        if ((audit.Status == "Preview" || audit.Status == "NeedsReview") && audit.Report is JsonElement report &&
            report.TryGetProperty("InternetPolicy", out var policy) &&
            policy.TryGetProperty("Active", out var active) && active.ValueKind == JsonValueKind.True &&
            pid > 4 && !string.IsNullOrEmpty(path) && (!serviceHost || !string.IsNullOrEmpty(matchedService)) &&
            policy.TryGetProperty("Rules", out var rules) && rules.ValueKind == JsonValueKind.Array)
        {
            result = "NoOwnedMatch";
            foreach (var rule in rules.EnumerateArray())
            {
                if (!string.Equals(rule.GetProperty("Program").GetString(), path, StringComparison.OrdinalIgnoreCase)) continue;
                string? service = rule.GetProperty("Service").GetString();
                if (!string.IsNullOrEmpty(service) && service != "Any" &&
                    (!serviceHost || !string.Equals(service, matchedService, StringComparison.OrdinalIgnoreCase))) continue;
                if (!Includes(rule.GetProperty("Ports"), port.ToString(System.Globalization.CultureInfo.InvariantCulture))) continue;
                var peers = rule.GetProperty("Peers");
                if (!Includes(peers, "Any") && !Includes(peers, remote.Trim('[', ']'))) continue;
                result = "OwnedMatch";
                break;
            }
        }
        lock (_gate)
        {
            if (result == "OwnedMatch") _matched++;
            else if (result == "NoOwnedMatch") _unmatched++;
            else _unknown++;
        }
        return result;
    }

    public InternetFilterSnapshot Snapshot()
    {
        lock (_gate) return new InternetFilterSnapshot { Matched = _matched, Unmatched = _unmatched, Unknown = _unknown };
    }
}

public sealed class InternetFilterSnapshot
{
    public long Matched { get; internal set; }
    public long Unmatched { get; internal set; }
    public long Unknown { get; internal set; }
}
