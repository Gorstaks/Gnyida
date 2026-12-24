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

    internal static class ProtocolEmitMeta
    {
        public static Dictionary<string, string> Create(string? path, string endpoint, int port, bool weak, string protocol)
        {
            var d = new Dictionary<string, string>
            {
                ["Protocol"] = protocol,
                ["Port"] = port.ToString(),
                ["Endpoint"] = endpoint ?? "",
            };
            if (!string.IsNullOrEmpty(path)) d["ImagePath"] = path!;
            if (weak) d["WeakObserveSeed"] = "true";
            return d;
        }
    }
}
