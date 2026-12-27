using System;
using System.Collections.Generic;
using System.Globalization;

namespace Gnyida.Core
{
    // One instance per event stream. No addresses from this tracker enter the response pipeline.
    internal sealed class DistributedLogonTracker
    {
        internal const int Limit = 4096;
        private static readonly TimeSpan Window = TimeSpan.FromMinutes(15);
        private readonly Queue<(DateTime At, string User, string Address)> _events = new();
        private readonly Dictionary<string, int> _sources = new(StringComparer.Ordinal);
        private readonly Dictionary<string, Bucket> _users = new(StringComparer.OrdinalIgnoreCase);
        private DateTime _lastSeen, _lastSpread;
        internal int Count => _events.Count;

        private sealed class Bucket
        {
            internal readonly Dictionary<string, int> Sources = new(StringComparer.Ordinal);
            internal int Failures;
            internal DateTime LastAlert;
        }

        private static void Adjust(Dictionary<string, int> counts, string address, int delta)
        {
            counts.TryGetValue(address, out int value);
            if (value + delta == 0) counts.Remove(address);
            else counts[address] = value + delta;
        }

        internal DetectionEvent? Observe(LogonObservation item, string stream)
        {
            if (item.Success || (!item.PasswordEvidence && !item.UnknownAccount)) return null;
            var address = BruteForceTracker.NormalizeSource(item.Source);
            var user = (item.Account ?? "").Trim();
            if (address.Length == 0 || user.Length == 0 || user.Length > 256 || item.TimeUtc < _lastSeen) return null;
            _lastSeen = item.TimeUtc;
            while (_events.Count >= Limit || (_events.Count > 0 && _lastSeen - _events.Peek().At > Window))
            {
                var old = _events.Dequeue();
                var bucket = _users[old.User];
                Adjust(_sources, old.Address, -1);
                Adjust(bucket.Sources, old.Address, -1);
                if (--bucket.Failures == 0) _users.Remove(old.User);
            }
            if (!_users.TryGetValue(user, out var current)) _users[user] = current = new Bucket();
            _events.Enqueue((_lastSeen, user, address));
            Adjust(_sources, address, 1);
            Adjust(current.Sources, address, 1);
            current.Failures++;

            if (current.Failures >= 12 && current.Sources.Count >= 5 && _lastSeen - current.LastAlert >= Window)
            {
                current.LastAlert = _lastSeen;
                return Finding(stream, current.Failures, current.Sources.Count, 1);
            }
            if (_events.Count >= 24 && _sources.Count >= 8 && _users.Count >= 6 && _lastSeen - _lastSpread >= Window)
            {
                _lastSpread = _lastSeen;
                return Finding(stream, _events.Count, _sources.Count, _users.Count);
            }
            return null;
        }

        private static DetectionEvent Finding(string stream, int failures, int sources, int accounts)
        {
            var result = LoginNotice.Create("Distributed sign-in failures", stream,
                $"{failures} failures from {sources} addresses across {accounts} account(s) in 15 minutes. " +
                "Review the original log for affected users. Shared services and changing addresses can look similar.");
            result.Metadata["DistinctSources"] = sources.ToString(CultureInfo.InvariantCulture);
            result.Metadata["DistinctAccounts"] = accounts.ToString(CultureInfo.InvariantCulture);
            result.Metadata["Failures"] = failures.ToString(CultureInfo.InvariantCulture);
            return result;
        }
    }

    internal static class LoginNotice
    {
        internal static DetectionEvent Create(string rule, string stream, string evidence) => new()
        {
            RuleName = rule + " (" + stream + ")",
            ProcessName = "SYSTEM",
            ProcessId = 0,
            SignalType = SignalType.Generic,
            Tier = DetectionTier.Tier2Indicator,
            AuthorizedResponse = ResponseAction.LogOnly,
            Confidence = 0.5,
            Evidence = evidence,
            Reasoning = "Review the authentication logs. This observation alone cannot establish compromise.",
            Metadata = new Dictionary<string, string> { ["LogSource"] = stream, ["AuthenticationObservation"] = "true" }
        };
    }

    internal sealed class LoginLogHealth
    {
        private bool _readable = true;
        internal DetectionEvent? Update(string stream, bool readable)
        {
            if (readable == _readable) return null;
            _readable = readable;
            return readable
                ? LoginNotice.Create("Sign-in log readable again", stream, "Reading resumed. Events during the gap may be missing.")
                : LoginNotice.Create("Sign-in log unavailable", stream, "Check the event channel, permissions and logging configuration. This source cannot currently be read.");
        }
    }
}
