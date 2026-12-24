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
    /// Recent DNS hits on webhook / bot-API hosts. Written by
    /// <see cref="DnsQueryMonitor"/>, read by <see cref="CovertWebhookMonitor"/>.
    /// </summary>
    internal static class CovertWebhookSightings
    {
        private static readonly ConcurrentDictionary<string, long> Dedicated =
            new(StringComparer.OrdinalIgnoreCase);
        private static readonly ConcurrentDictionary<int, long> CommsPids = new();

        public static void NoteDomain(string domain, int pid)
        {
            if (string.IsNullOrWhiteSpace(domain)) return;
            long now = DateTime.UtcNow.Ticks;
            if (UserlandProtocolHeuristics.IsDedicatedWebhookSink(domain))
                Dedicated[domain] = now;
            else if (UserlandProtocolHeuristics.IsCommsExfilHost(domain) && pid > 4)
                CommsPids[pid] = now;
            else
                return;

            if (Dedicated.Count > 256)
            {
                long cutoff = DateTime.UtcNow.AddMinutes(-15).Ticks;
                foreach (var kv in Dedicated)
                {
                    if (kv.Value < cutoff)
                        Dedicated.TryRemove(kv.Key, out _);
                }
            }
            if (CommsPids.Count > 512)
            {
                long cutoff = DateTime.UtcNow.AddMinutes(-15).Ticks;
                foreach (var kv in CommsPids)
                {
                    if (kv.Value < cutoff)
                        CommsPids.TryRemove(kv.Key, out _);
                }
            }
        }

        public static bool SeenDedicatedRecently(TimeSpan window)
        {
            long cutoff = DateTime.UtcNow.Subtract(window).Ticks;
            foreach (var kv in Dedicated)
            {
                if (kv.Value >= cutoff) return true;
            }
            return false;
        }

        public static bool SeenCommsFor(int pid, TimeSpan window)
        {
            if (pid <= 4) return false;
            if (!CommsPids.TryGetValue(pid, out var ticks)) return false;
            return ticks >= DateTime.UtcNow.Subtract(window).Ticks;
        }
    }
}
