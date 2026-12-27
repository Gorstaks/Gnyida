using System;
using System.Collections.Generic;
using System.Linq;
namespace Gnyida.Core
{
    /// <summary>One TCP connection row reduced to what the fan-out decision needs.</summary>
    internal readonly struct FanOutSample
    {
        public FanOutSample(int pid, string remote, int remotePort, int localPort, bool active)
        {
            Pid = pid; Remote = remote ?? ""; RemotePort = remotePort; LocalPort = localPort; Active = active;
        }
        public int Pid { get; }
        public string Remote { get; }
        public int RemotePort { get; }
        public int LocalPort { get; }
        /// <summary>Connected or connecting (not a closing or waiting state).</summary>
        public bool Active { get; }
    }
    internal sealed class FanOutVerdict
    {
        public int Pid { get; init; }
        public string Remote { get; init; } = "";
        public int RemotePort { get; init; }
        public int DistinctLocalPorts { get; init; }
        public int PeakConcurrent { get; init; }
        public int WindowSeconds { get; init; }
    }
    /// <summary>
    /// Finds a process that keeps opening new connections to one remote service port: the traffic shape of an online
    /// login cracker, which makes one connection per guess and runs many in parallel (Hydra defaults to 16 per target).
    ///
    /// Two numbers decide: how many connections to the same remote address and port are open at once (peak), and how
    /// many different local source ports were used inside the window (churn). One long-lived connection, a few pooled
    /// connections, or a browser fetching a page do not reach both. The name of the process is never an input.
    ///
    /// Memory is bounded by <see cref="MaxKeys"/> tracked (process, remote, port) triples and
    /// <see cref="MaxPortsPerKey"/> local ports per triple.
    /// </summary>
    internal sealed class ConnectionFanOutTracker
    {
        public const int MaxKeys = 1024;
        public const int MaxPortsPerKey = 2048;
        private sealed class Entry
        {
            public readonly Dictionary<int, DateTime> Ports = new();
            public int Peak;
            public DateTime LastSeen;
            public DateTime LastAlert = DateTime.MinValue;
        }
        private readonly Dictionary<(int Pid, string Remote, int Port), Entry> _entries = new();
        private readonly int _minDistinctPorts;
        private readonly int _minConcurrent;
        private readonly TimeSpan _window;
        private readonly TimeSpan _cooldown;
        public ConnectionFanOutTracker(int minDistinctPorts = 48, int minConcurrent = 8, TimeSpan? window = null, TimeSpan? cooldown = null)
        {
            _minDistinctPorts = Math.Max(2, minDistinctPorts);
            _minConcurrent = Math.Max(2, minConcurrent);
            _window = window ?? TimeSpan.FromSeconds(30);
            _cooldown = cooldown ?? TimeSpan.FromMinutes(5);
        }
        public int TrackedKeys => _entries.Count;
        /// <summary>Feeds one full snapshot of the connection table and returns the processes that crossed both thresholds.</summary>
        public List<FanOutVerdict> Observe(IEnumerable<FanOutSample> snapshot, DateTime now)
        {
            var verdicts = new List<FanOutVerdict>();
            foreach (var group in snapshot.Where(s => s.Pid > 4 && s.RemotePort > 0 && s.Remote.Length > 0)
                         .GroupBy(s => (s.Pid, s.Remote, Port: s.RemotePort)))
            {
                if (!_entries.TryGetValue(group.Key, out var entry))
                {
                    if (_entries.Count >= MaxKeys) EvictOldest();
                    entry = new Entry();
                    _entries[group.Key] = entry;
                }
                entry.LastSeen = now;
                int concurrent = 0;
                foreach (var sample in group)
                {
                    if (sample.Active) concurrent++;
                    if (entry.Ports.Count < MaxPortsPerKey || entry.Ports.ContainsKey(sample.LocalPort))
                        entry.Ports[sample.LocalPort] = now;
                }
                if (concurrent > entry.Peak) entry.Peak = concurrent;
            }
            foreach (var kv in _entries.ToList())
            {
                var entry = kv.Value;
                foreach (var stale in entry.Ports.Where(p => now - p.Value > _window).Select(p => p.Key).ToList())
                    entry.Ports.Remove(stale);
                if (entry.Ports.Count == 0 && now - entry.LastSeen > _window) { _entries.Remove(kv.Key); continue; }
                if (entry.Ports.Count >= _minDistinctPorts && entry.Peak >= _minConcurrent && now - entry.LastAlert >= _cooldown)
                {
                    entry.LastAlert = now;
                    verdicts.Add(new FanOutVerdict
                    {
                        Pid = kv.Key.Pid,
                        Remote = kv.Key.Remote,
                        RemotePort = kv.Key.Port,
                        DistinctLocalPorts = entry.Ports.Count,
                        PeakConcurrent = entry.Peak,
                        WindowSeconds = (int)_window.TotalSeconds
                    });
                }
                else if (entry.Ports.Count < _minDistinctPorts / 2) entry.Peak = 0; // churn stopped: forget the old peak
            }
            return verdicts;
        }
        private void EvictOldest()
        {
            var oldest = _entries.OrderBy(kv => kv.Value.LastSeen).First().Key;
            _entries.Remove(oldest);
        }
    }
}
