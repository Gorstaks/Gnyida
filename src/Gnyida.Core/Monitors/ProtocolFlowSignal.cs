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
    /// Cross-monitor enrichment for userland protocol events (WFP / UDP binds).
    /// Consumed by VoipSessionMonitor. Not a detection.
    /// </summary>
    public sealed class ProtocolFlowSignal : EnrichmentSignal
    {
        public string Protocol { get; set; } = string.Empty;
        public byte IpProtocol { get; set; }
        public string LocalAddress { get; set; } = string.Empty;
        public int LocalPort { get; set; }
        public string RemoteAddress { get; set; } = string.Empty;
        public int RemotePort { get; set; }
        public string ImagePath { get; set; } = string.Empty;
        public string WfpEventType { get; set; } = string.Empty;
    }
}
