using System;

namespace Gnyida.Core
{
    // Sampled under the registry watchdog gate. A wall clock step has no response authority.
    internal sealed class ClockStepMonitor
    {
        private DateTimeOffset _utc;
        private TimeSpan _elapsed;

        internal ClockStepMonitor(DateTimeOffset utc, TimeSpan elapsed)
        {
            _utc = utc;
            _elapsed = elapsed;
        }

        internal DetectionEvent? Observe(DateTimeOffset utc, TimeSpan elapsed)
        {
            var previous = _utc;
            var interval = elapsed - _elapsed;
            _utc = utc;
            _elapsed = elapsed;
            var change = utc - previous - interval;
            if (interval < TimeSpan.Zero || change.Duration() < TimeSpan.FromSeconds(30)) return null;
            return new DetectionEvent
            {
                RuleName = "System clock discontinuity",
                Evidence = FormattableString.Invariant($"PreviousUtc={previous:O} CurrentUtc={utc:O} ElapsedSeconds={interval.TotalSeconds:F3} ClockStepSeconds={change.TotalSeconds:F3}"),
                Reasoning = "UTC diverged from elapsed time. Check Windows Time and Kernel-General logs for synchronization or manual changes. The source is unknown.",
                Tier = DetectionTier.Tier2Indicator,
                AuthorizedResponse = ResponseAction.LogOnly,
                SignalType = SignalType.Generic,
                ProcessName = "Unknown",
                ProcessId = 0,
                Confidence = 0.6
            };
        }
    }

    internal sealed class WatchdogGracePolicy
    {
        private TimeSpan _lastTick;
        private bool _deferred;
        public WatchdogGracePolicy(TimeSpan now) => _lastTick = now;
        public bool ShouldDefer(TimeSpan now, TimeSpan criticalTimeout, int running, int stale)
        {
            bool delayed = now - _lastTick > criticalTimeout;
            _lastTick = now;
            if (stale == 0) { _deferred = false; return false; }
            if (_deferred) return false;
            if (!delayed && !(running >= 4 && stale > running / 2.0)) return false;
            _deferred = true;
            return true;
        }
    }
}
