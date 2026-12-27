using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
namespace Gnyida.Core
{
    public sealed class PortScanVerdict
    {
        public string Source { get; init; } = "";
        public int DistinctPorts { get; init; }
        public int Packets { get; init; }
        public int WindowSeconds { get; init; }
        /// <summary>Low and high port seen, for the evidence line.</summary>
        public int LowPort { get; init; }
        public int HighPort { get; init; }
    }
    /// <summary>
    /// Finds a remote address that probes many different local ports in a short time, the signature of a port scan
    /// (nmap, masscan, unicornscan, hping3 and similar). Input is the firewall's drop events for unsolicited inbound
    /// traffic. Pure logic with an explicit clock so it is testable without the Windows Filtering Platform.
    ///
    /// Why distinct ports and not packet count: a chatty device that retries one blocked port (a printer, a router's
    /// discovery broadcast) sends many packets to one port. A scanner touches many ports. Counting distinct ports
    /// separates them.
    ///
    /// Memory is bounded: <see cref="MaxSources"/> sources, <see cref="MaxPortsPerSource"/> ports per source.
    /// </summary>
    public sealed class PortScanTracker
    {
        public const int MaxSources = 2048;
        public const int MaxPortsPerSource = 1024;
        private sealed class State
        {
            public readonly Dictionary<int, DateTime> Ports = new();
            public int Packets;
            public DateTime LastSeen;
            public DateTime LastAlert = DateTime.MinValue;
        }
        private readonly object _gate = new();
        private readonly Dictionary<string, State> _sources = new(StringComparer.Ordinal);
        private readonly int _minDistinctPorts;
        private readonly TimeSpan _window;
        private readonly TimeSpan _cooldown;
        public PortScanTracker(int minDistinctPorts = 15, TimeSpan? window = null, TimeSpan? cooldown = null)
        {
            _minDistinctPorts = Math.Max(3, minDistinctPorts);
            _window = window ?? TimeSpan.FromSeconds(60);
            _cooldown = cooldown ?? TimeSpan.FromMinutes(5);
        }
        public int TrackedSources { get { lock (_gate) return _sources.Count; } }
        /// <summary>Canonical text for a routable or LAN unicast source, or "" for anything that cannot be a scanner.</summary>
        public static string NormalizeSource(string? raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            var text = raw!.Trim();

            int pct = text.IndexOf('%');
            if (pct > 0) text = text.Substring(0, pct);
            if (!IPAddress.TryParse(text, out var ip)) return "";
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            if (IPAddress.IsLoopback(ip) || IPAddress.Any.Equals(ip) || IPAddress.IPv6Any.Equals(ip) || IPAddress.Broadcast.Equals(ip)) return "";
            if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (ip.IsIPv6Multicast) return "";
            }
            else
            {
                var b = ip.GetAddressBytes();
                if (b[0] >= 224) return ""; // multicast and reserved
                if (b[0] == 169 && b[1] == 254) return ""; // link-local autoconfiguration noise
            }
            return ip.ToString();
        }
        /// <summary>Records one dropped unsolicited packet to a local port. Returns a verdict once per cooldown when the source crosses the threshold.</summary>
        public PortScanVerdict? Observe(string? sourceAddress, int localPort, DateTime nowUtc)
        {
            if (localPort <= 0 || localPort > 65535) return null;
            var source = NormalizeSource(sourceAddress);
            if (source.Length == 0) return null;
            lock (_gate)
            {
                if (!_sources.TryGetValue(source, out var state))
                {
                    if (_sources.Count >= MaxSources) EvictOldest();
                    state = new State();
                    _sources[source] = state;
                }
                state.LastSeen = nowUtc;
                foreach (var stale in state.Ports.Where(p => nowUtc - p.Value > _window).Select(p => p.Key).ToList())
                    state.Ports.Remove(stale);
                if (state.Ports.Count == 0) state.Packets = 0;
                state.Packets++;
                if (state.Ports.Count < MaxPortsPerSource || state.Ports.ContainsKey(localPort))
                    state.Ports[localPort] = nowUtc;
                if (state.Ports.Count < _minDistinctPorts || nowUtc - state.LastAlert < _cooldown) return null;
                state.LastAlert = nowUtc;
                return new PortScanVerdict
                {
                    Source = source,
                    DistinctPorts = state.Ports.Count,
                    Packets = state.Packets,
                    WindowSeconds = (int)_window.TotalSeconds,
                    LowPort = state.Ports.Keys.Min(),
                    HighPort = state.Ports.Keys.Max()
                };
            }
        }
        internal bool RecentlyAlerted(string source, DateTime now)
        {
            lock (_gate) return _sources.TryGetValue(source, out var state) && now - state.LastAlert < _cooldown;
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
    // WFP callbacks can arrive concurrently. Keep a bounded rolling set of address/port
    // pairs and require breadth per source so many clients retrying one service stay quiet.
    internal sealed class DistributedPortTracker
    {
        internal const int Limit = 4096;
        private readonly object _gate = new();
        private readonly Queue<(DateTime At, string Source, int Port)> _events = new();
        private readonly Dictionary<(string, int), int> _pairs = new();
        private readonly Dictionary<string, int> _sources = new();
        private readonly Dictionary<int, int> _ports = new();
        private int _broadSources;
        private DateTime _lastAlert, _lastSeen;
        internal int Count { get { lock (_gate) return _events.Count; } }

        private void Update(string source, int port, int delta)
        {
            _pairs.TryGetValue((source, port), out int pair);
            if (pair + delta == 0) _pairs.Remove((source, port));
            else _pairs[(source, port)] = pair + delta;
            if (pair > 0 && pair + delta > 0) return;

            _ports.TryGetValue(port, out int breadth);
            if (breadth + delta == 0) _ports.Remove(port);
            else _ports[port] = breadth + delta;

            _sources.TryGetValue(source, out int count);
            if (count + delta == 0) _sources.Remove(source);
            else _sources[source] = count + delta;
            if (count == 3 && delta == 1) _broadSources++;
            if (count == 4 && delta == -1) _broadSources--;
        }

        internal DetectionEvent? Observe(string source, int port, DateTime now)
        {
            source = PortScanTracker.NormalizeSource(source);
            if (source.Length == 0 || port < 1 || port > 65535) return null;
            lock (_gate)
            {
                if (now < _lastSeen) return null;
                _lastSeen = now;
                while (_events.Count >= Limit || (_events.Count != 0 && now - _events.Peek().At > TimeSpan.FromMinutes(5)))
                {
                    var old = _events.Dequeue();
                    Update(old.Source, old.Port, -1);
                }
                _events.Enqueue((now, source, port));
                Update(source, port, 1);
                if (_broadSources < 8 || _ports.Count < 32 || now - _lastAlert < TimeSpan.FromMinutes(15)) return null;
                _lastAlert = now;
                return new DetectionEvent
                {
                    RuleName = "Recon: Multi-source inbound port activity",
                    ProcessName = "SYSTEM",
                    SignalType = SignalType.Generic,
                    Confidence = 0.5,
                    Tier = DetectionTier.Tier2Indicator,
                    AuthorizedResponse = ResponseAction.LogOnly,
                    Evidence = $"Firewall drops covered {_ports.Count} local ports in five minutes. {_broadSources} addresses each reached at least four ports.",
                    Reasoning = "Distributed probes and legitimate inventory jobs can look alike. Check the original firewall events.",
                    Metadata = new Dictionary<string, string> { ["Technique"] = "T1046", ["PortObservation"] = "true" }
                };
            }
        }
    }
}
