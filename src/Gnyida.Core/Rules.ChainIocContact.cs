using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
namespace Gnyida.Core
{
    /// <summary>
    /// Published infrastructure and labels for recent Windows infection chains, read from the compressed
    /// indicator catalog (<c>chainIoc.*</c>, <c>chainPersistence.*</c>). Immutable after type init.
    /// </summary>
    internal static class ChainIntel
    {
        private static readonly Dictionary<string, string> Campaigns =
            IndicatorCatalog.Pairs("chainIoc.campaigns").ToDictionary(p => p.Key, p => p.Value, StringComparer.Ordinal);
        private static readonly (string Host, string Campaign)[] Domains =
            IndicatorCatalog.Pairs("chainIoc.domains").Select(p => (p.Key.ToLowerInvariant(), p.Value)).ToArray();
        private static readonly Dictionary<string, string> Ips =
            IndicatorCatalog.Pairs("chainIoc.ips").ToDictionary(p => p.Key, p => p.Value, StringComparer.OrdinalIgnoreCase);
        private static readonly Regex CommandLineHost = new Regex(
            @"(?<![a-z0-9-])(?:[a-z0-9-]+\.)*(?:" + string.Join("|", Domains.Select(d => Regex.Escape(d.Host))) + @")(?![a-z0-9-])",
            RegexOptions.CultureInvariant | RegexOptions.IgnoreCase | RegexOptions.Compiled);
        /// <summary>Display label for a campaign key; the key itself when unknown.</summary>
        public static string Label(string key) => Campaigns.TryGetValue(key, out var label) ? label : key;
        /// <summary>Campaign key when <paramref name="host"/> is a listed host or a subdomain of one.</summary>
        public static string? CampaignForHost(string? host)
        {
            if (string.IsNullOrWhiteSpace(host)) return null;
            var h = host!.Trim().TrimEnd('.').ToLowerInvariant();
            foreach (var (d, campaign) in Domains)
                if (h == d || h.EndsWith("." + d, StringComparison.Ordinal)) return campaign;
            return null;
        }
        /// <summary>Campaign key for a listed IPv4 address (IPv4-mapped IPv6 accepted).</summary>
        public static string? CampaignForIp(string? address)
        {
            if (string.IsNullOrWhiteSpace(address)) return null;
            var a = address!.Trim();
            if (a.StartsWith("::ffff:", StringComparison.OrdinalIgnoreCase)) a = a.Substring(7);
            return Ips.TryGetValue(a, out var c) ? c : null;
        }
        /// <summary>First listed host or IP named in a command line, with its campaign key.</summary>
        public static (string Match, string Campaign)? FindInCommandLine(string? commandLine)
        {
            if (string.IsNullOrEmpty(commandLine)) return null;
            var m = CommandLineHost.Match(commandLine!);
            if (m.Success) return (m.Value, CampaignForHost(m.Value) ?? "");
            foreach (var ip in Ips)
            {
                int i = commandLine!.IndexOf(ip.Key, StringComparison.Ordinal);
                if (i < 0) continue;
                bool before = i == 0 || !(char.IsDigit(commandLine[i - 1]) || commandLine[i - 1] == '.');
                int end = i + ip.Key.Length;
                bool after = end >= commandLine.Length || !(char.IsDigit(commandLine[end]) || commandLine[end] == '.');
                if (before && after) return (ip.Key, ip.Value);
            }
            return null;
        }
        /// <summary>Lower-case file stem from an image path, else from a process name.</summary>
        public static string Stem(string? imagePath, string? processName)
        {
            string candidate = "";
            try
            {
                if (!string.IsNullOrEmpty(imagePath) && imagePath!.IndexOfAny(Path.GetInvalidPathChars()) < 0)
                    candidate = Path.GetFileNameWithoutExtension(imagePath);
            }
            catch (ArgumentException) { candidate = ""; }
            if (string.IsNullOrEmpty(candidate)) candidate = processName ?? "";
            if (candidate.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) candidate = candidate.Substring(0, candidate.Length - 4);
            return candidate.ToLowerInvariant();
        }
        public static readonly HashSet<string> Browsers = new(StringComparer.OrdinalIgnoreCase)
        {
            "chrome", "msedge", "msedgewebview2", "brave", "vivaldi", "opera", "chromium", "firefox", "iexplore",
        };
    }
    /// <summary>
    /// A process resolves, connects to or names published infrastructure of a recent infection chain
    /// (Amatera/ClearFake, fake Claude Code MSHTA lure, TerminalFix, StormStealer; see
    /// <c>chainIoc.*</c> in the indicator catalog). A non-browser process doing this is running the
    /// chain: Tier1 KillProcessTree, so the chain tracer also stops and quarantines its user-writable
    /// ancestry. A browser, the DNS client service or System doing it is Tier2: a page visit, a lure
    /// or a prefetch is not an infection.
    /// </summary>
    [RuleCategory(DetectionCategory.CampaignIoC)]
    public sealed class ChainIocContactRule : IDetectionRule
    {
        internal const string Title = "Campaign Infrastructure: C2 Contact";
        public string Name => "ChainIocContactRule";
        public DetectionEvent? Evaluate(FusedTelemetryContext context)
        {
            switch (context?.TriggeringEvent)
            {
                case DnsTelemetry d when d.ProcessId > 0:
                {
                    var c = ChainIntel.CampaignForHost(d.QueryName);
                    return c == null ? null : Build(d.ProcessId, d.ProcessName, null, $"DNS query for '{d.QueryName}'", "DNS", c);
                }
                case NetworkTelemetry n when n.ProcessId > 0:
                {
                    var c = ChainIntel.CampaignForIp(n.RemoteAddress);
                    return c == null ? null : Build(n.ProcessId, n.ProcessName, null, $"connection to {n.RemoteAddress}:{n.RemotePort}", "Network", c);
                }
                case ProcessTelemetry p when p.ProcessId > 4 && !p.IsScriptBlockText:
                {
                    var hit = ChainIntel.FindInCommandLine(p.CommandLine);
                    return hit == null ? null : Build(p.ProcessId, p.ProcessName, p.ImagePath, $"command line names '{hit.Value.Match}'", "CommandLine", hit.Value.Campaign);
                }
            }
            return null;
        }
        private static DetectionEvent Build(int pid, string processName, string? imagePath, string what, string source, string campaign)
        {
            var stem = ChainIntel.Stem(imagePath, processName);
            bool bystander = pid <= 4 || ChainIntel.Browsers.Contains(stem) || stem == "svchost" || stem == "system";
            var label = ChainIntel.Label(campaign);
            return new DetectionEvent
            {
                RuleName = Title,
                ProcessId = pid,
                ProcessName = processName,
                SignalType = bystander ? SignalType.SuspiciousProcess : SignalType.NetworkC2,
                Family = bystander ? (TerminalFamily?)null : TerminalFamily.C2Beacon,
                Confidence = bystander ? 0.60 : 0.90,
                Tier = bystander ? DetectionTier.Tier2Indicator : DetectionTier.Tier1Behavioral,
                AuthorizedResponse = bystander ? ResponseAction.LogOnly : ResponseAction.KillProcessTree,
                Evidence = $"'{processName}' (PID {pid}) {what}: published infrastructure of {label}.",
                Reasoning = bystander
                    ? "A browser or the system resolver reached this infrastructure. That does not prove infection, so it is reported for review."
                    : "A non-browser process contacted a payload host or command server of a published infection chain.",
                Metadata = new Dictionary<string, string>
                {
                    ["Campaign"] = label,
                    ["Source"] = source,
                    ["Technique"] = "T1071",
                    ["WeakObserveSeed"] = bystander ? "true" : "false",
                },
            };
        }
    }
}
