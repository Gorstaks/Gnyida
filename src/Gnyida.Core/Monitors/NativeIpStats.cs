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

    internal static class NativeIpStats
    {
        public static uint InUnknownProtos()
        {
            const int size = 128;
            IntPtr buf = Marshal.AllocHGlobal(size);
            try
            {
                for (int i = 0; i < size; i++) Marshal.WriteByte(buf, i, 0);
                uint err = GetIpStatisticsEx(buf, 2);
                if (err != 0) return 0;
                return (uint)Marshal.ReadInt32(buf, 24);
            }
            finally { Marshal.FreeHGlobal(buf); }
        }

        [DllImport("iphlpapi.dll")]
        private static extern uint GetIpStatisticsEx(IntPtr statistics, uint family);
    }
}
