using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
namespace Gnyida.Core
{
    public enum BruteForceKind
    {
        None,
        /// <summary>Many failures from one source, few accounts: classic password guessing.</summary>
        Guessing,
        /// <summary>Failures across many accounts from one source: password spraying or default-credential lists.</summary>
        Spray,
        /// <summary>A success from a source that just failed against the same account: possible compromise.</summary>
        Compromise,
        Sustained
    }
    /// <summary>One remote logon result, already decoded from the Security log.</summary>
    public readonly struct LogonObservation
    {
        public LogonObservation(DateTime timeUtc, string source, string account, bool success, bool unknownAccount = false, bool passwordEvidence = true)
        {
            TimeUtc = timeUtc; Source = source ?? ""; Account = account ?? ""; Success = success; UnknownAccount = unknownAccount;
            PasswordEvidence = !success && !unknownAccount && passwordEvidence;
        }
        /// <summary>The failure named an account that does not exist (status 0xC0000064, or Kerberos client-not-found).</summary>
        public bool UnknownAccount { get; }
        public bool PasswordEvidence { get; }
        public DateTime TimeUtc { get; }
        public string Source { get; }
        public string Account { get; }
        public bool Success { get; }
    }
    public sealed class BruteForceVerdict
    {
        public BruteForceKind Kind { get; init; }
        public string Source { get; init; } = "";
        public string Account { get; init; } = "";
        public int Failures { get; init; }
        public int DistinctAccounts { get; init; }
        public int WindowSeconds { get; init; }
    }
    /// <summary>
    /// Counts remote logon failures per source address over a sliding window and decides when a source is guessing
    /// credentials. Pure logic with an explicit clock so it is testable without the Event Log.
    ///
    /// Why per source and not per account: an online guesser (Hydra and similar) makes many attempts from one address,
    /// often against one account (-l user -P list) or one password across many accounts (-L users -p pw). Per-account
    /// counting is what Windows lockout already does, and it misses the spray form and is itself a denial-of-service
    /// lever for the attacker. Per-source counting catches both.
    ///
    /// Memory is bounded: at most <see cref="MaxSources"/> sources are tracked and at most <see cref="MaxEventsPerSource"/>
    /// failures are kept per source. A flood of spoofed or rotating addresses evicts the least recently seen source
    /// instead of growing without limit.
    /// </summary>
    public sealed class BruteForceTracker
    {
        public const int MaxSources = 2048;
        public const int MaxEventsPerSource = 512;
        /// <summary>Distinct nonexistent account names from one source, inside the window, that count as a spray.</summary>
        public const int UnknownAccountThreshold = 4;
        private sealed class SourceState
        {
            public readonly Queue<(DateTime Time, string Account, bool Unknown, bool PasswordEvidence)> Failures = new();
            // At most one sample per minute, retained separately from response evidence.
            public readonly Queue<(DateTime Time, string Account)> Samples = new();
            public DateTime LastSample;
            public DateTime LastSustained;
            public DateTime LastSeen;
            public DateTime LastGuessing = DateTime.MinValue;
            public DateTime LastSpray = DateTime.MinValue;
            public readonly Dictionary<string, DateTime> LastCompromise = new(StringComparer.OrdinalIgnoreCase);
        }
        private readonly object _gate = new();
        private readonly Dictionary<string, SourceState> _sources = new(StringComparer.Ordinal);
        private readonly int _failureThreshold;
        private readonly int _sprayAccounts;
        private readonly int _compromiseFailures;
        private readonly TimeSpan _window;
        private readonly TimeSpan _cooldown;
        public BruteForceTracker(int failureThreshold = 10, int sprayAccounts = 5, int compromiseFailures = 5,
            TimeSpan? window = null, TimeSpan? cooldown = null)
        {
            _failureThreshold = Math.Max(2, failureThreshold);
            _sprayAccounts = Math.Max(2, sprayAccounts);
            _compromiseFailures = Math.Max(2, compromiseFailures);
            _window = window ?? TimeSpan.FromMinutes(5);
            _cooldown = cooldown ?? TimeSpan.FromMinutes(5);
        }
        public int TrackedSources { get { lock (_gate) return _sources.Count; } }
        /// <summary>
        /// Canonical text for a source address, or "" when the value is not a usable remote address
        /// (empty, "-", loopback, unspecified, or not an IP). IPv4-mapped IPv6 is unwrapped.
        /// </summary>
        public static string NormalizeSource(string? raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            var text = raw!.Trim();
            if (text == "-") return "";

            int pct = text.IndexOf('%');
            if (pct > 0) text = text.Substring(0, pct);
            if (!IPAddress.TryParse(text, out var ip)) return "";
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            if (IPAddress.IsLoopback(ip) || IPAddress.Any.Equals(ip) || IPAddress.IPv6Any.Equals(ip)) return "";
            return ip.ToString();
        }
        public BruteForceVerdict Observe(LogonObservation obs)
        {
            var source = NormalizeSource(obs.Source);
            if (source.Length == 0) return new BruteForceVerdict { Kind = BruteForceKind.None };
            var account = (obs.Account ?? "").Trim();
            lock (_gate)
            {
                if (!_sources.TryGetValue(source, out var state))
                {
                    if (obs.Success) return new BruteForceVerdict { Kind = BruteForceKind.None, Source = source }; // no history, nothing to correlate
                    if (_sources.Count >= MaxSources) EvictOldest();
                    state = new SourceState();
                    _sources[source] = state;
                }
                if (obs.TimeUtc < state.LastSeen) return new BruteForceVerdict { Source = source };
                state.LastSeen = obs.TimeUtc;
                Prune(state, obs.TimeUtc);
                if (obs.Success)
                {
                    // A shared gateway can represent unrelated users. Consume this account's
                    // evidence on every success so separate typo sequences never accumulate.
                    int matches = 0;
                    for (int i = state.Failures.Count; i > 0; i--)
                    {
                        var f = state.Failures.Dequeue();
                        if (!string.Equals(f.Account, account, StringComparison.OrdinalIgnoreCase))
                            state.Failures.Enqueue(f);
                        else if (f.PasswordEvidence) matches++;
                    }
                    if (account.Length > 0 && matches >= _compromiseFailures &&
                        (!state.LastCompromise.TryGetValue(account, out var last) || obs.TimeUtc - last >= _cooldown))
                    {
                        state.LastCompromise[account] = obs.TimeUtc;
                        return new BruteForceVerdict { Kind = BruteForceKind.Compromise, Source = source,
                            Account = account, Failures = matches, DistinctAccounts = 1, WindowSeconds = (int)_window.TotalSeconds };
                    }
                    return new BruteForceVerdict { Kind = BruteForceKind.None, Source = source };
                }
                if (state.Failures.Count >= MaxEventsPerSource) state.Failures.Dequeue();
                state.Failures.Enqueue((obs.TimeUtc, account, obs.UnknownAccount, obs.PasswordEvidence));
                // Several different accounts that do not exist is a far stronger sign than the same count of typos:
                // default-credential lists try names such as root, oracle or admin on hosts that have none of them.
                bool unknownSpray = state.Failures.Where(f => f.Unknown).Select(f => f.Account)
                    .Distinct(StringComparer.OrdinalIgnoreCase).Count() >= UnknownAccountThreshold;
                while (state.Samples.Count > 0 && obs.TimeUtc - state.Samples.Peek().Time > TimeSpan.FromHours(1))
                    state.Samples.Dequeue();
                if (obs.TimeUtc - state.LastSample >= TimeSpan.FromMinutes(1))
                {
                    state.Samples.Enqueue((obs.TimeUtc, account));
                    state.LastSample = obs.TimeUtc;
                }
                if (state.Failures.Count < _failureThreshold && !unknownSpray)
                {
                    if (state.Samples.Count >= 12 && obs.TimeUtc - state.LastSustained >= TimeSpan.FromHours(1))
                    {
                        state.LastSustained = obs.TimeUtc;
                        return new BruteForceVerdict { Kind = BruteForceKind.Sustained, Source = source,
                            Failures = state.Samples.Count, WindowSeconds = 3600,
                            DistinctAccounts = state.Samples.Select(x => x.Account).Distinct(StringComparer.OrdinalIgnoreCase).Count() };
                    }
                    return new BruteForceVerdict { Source = source };
                }
                int distinct = state.Failures.Select(f => f.Account).Distinct(StringComparer.OrdinalIgnoreCase).Count();
                if (distinct >= _sprayAccounts || unknownSpray)
                {
                    if (obs.TimeUtc - state.LastSpray < _cooldown) return new BruteForceVerdict { Kind = BruteForceKind.None, Source = source };
                    state.LastSpray = obs.TimeUtc;
                    return Verdict(BruteForceKind.Spray, source, "", state);
                }
                if (obs.TimeUtc - state.LastGuessing < _cooldown) return new BruteForceVerdict { Kind = BruteForceKind.None, Source = source };
                state.LastGuessing = obs.TimeUtc;
                return Verdict(BruteForceKind.Guessing, source, account, state);
            }
        }
        private BruteForceVerdict Verdict(BruteForceKind kind, string source, string account, SourceState state) => new()
        {
            Kind = kind,
            Source = source,
            Account = account,
            Failures = state.Failures.Count,
            DistinctAccounts = state.Failures.Select(f => f.Account).Distinct(StringComparer.OrdinalIgnoreCase).Count(),
            WindowSeconds = (int)_window.TotalSeconds
        };
        private void Prune(SourceState state, DateTime now)
        {
            while (state.Failures.Count > 0 && now - state.Failures.Peek().Time > _window) state.Failures.Dequeue();
            if (state.LastCompromise.Count > 16)
                foreach (var key in state.LastCompromise.Where(kv => now - kv.Value > _cooldown).Select(kv => kv.Key).ToList())
                    state.LastCompromise.Remove(key);
        }
        private void EvictOldest()
        {
            string? oldest = null;
            DateTime oldestSeen = DateTime.MaxValue;
            foreach (var kv in _sources)
                if (kv.Value.LastSeen < oldestSeen) { oldestSeen = kv.Value.LastSeen; oldest = kv.Key; }
            if (oldest != null) _sources.Remove(oldest);
        }
    }
}
