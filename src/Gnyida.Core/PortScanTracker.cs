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
            if (text.StartsWith("::ffff:", StringComparison.OrdinalIgnoreCase)) text = text.Substring(7);
            int pct = text.IndexOf('%');
            if (pct > 0) text = text.Substring(0, pct);
            if (!IPAddress.TryParse(text, out var ip)) return "";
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
