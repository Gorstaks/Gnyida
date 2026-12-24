// NetworkIntegrity - userland coverage for UDP, ICMP, WFP net-event subscription,
// non-TCP/UDP IP protocols, and VoIP signaling/RTP-like binds.
// No kernel driver, no WinDivert, no raw sniffer, no audit-policy mutation.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core
{

    /// <summary>
    /// Recent DNS hits on DERP / tailcat bootstrap hosts. Written by
    /// <see cref="DnsQueryMonitor"/>, read by <see cref="CovertMeshMonitor"/>.
    /// ConcurrentDictionary is the allowed shared-state form.
    /// </summary>
    internal static class CovertMeshSightings
    {
        private static readonly ConcurrentDictionary<string, long> Domains =
            new(StringComparer.OrdinalIgnoreCase);

        public static void NoteDomain(string domain)
        {
            if (string.IsNullOrWhiteSpace(domain)) return;
            if (!UserlandProtocolHeuristics.IsCovertMeshDomain(domain)) return;
            Domains[domain] = DateTime.UtcNow.Ticks;
            if (Domains.Count > 256)
            {
                var cutoff = DateTime.UtcNow.AddMinutes(-15).Ticks;
                foreach (var kv in Domains)
                {
                    if (kv.Value < cutoff)
                        Domains.TryRemove(kv.Key, out _);
                }
            }
        }

        public static bool SeenRecently(TimeSpan window)
        {
            long cutoff = DateTime.UtcNow.Subtract(window).Ticks;
            foreach (var kv in Domains)
            {
                if (kv.Value >= cutoff) return true;
            }
            return false;
        }
    }
}
