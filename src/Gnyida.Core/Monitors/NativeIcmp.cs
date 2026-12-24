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

    internal static class NativeIcmp
    {
        public sealed class Snapshot
        {
            public uint InEcho;
            public uint OutEcho;
            public uint InUnreach;
            public uint InRedirect;
        }

        // ICMPv4 types
        private const int V4EchoReply = 0;
        private const int V4Unreach = 3;
        private const int V4Redirect = 5;
        private const int V4Echo = 8;
        // ICMPv6 types
        private const int V6Unreach = 1;
        private const int V6Echo = 128;
        private const int V6EchoReply = 129;
        private const int V6Redirect = 137;

        public static Snapshot Read()
        {
            var s = new Snapshot();
            Accumulate(s, 2, v4: true);
            Accumulate(s, 23, v4: false);
            return s;
        }

        private static void Accumulate(Snapshot s, uint family, bool v4)
        {
            const int typeCount = 256;
            const int statsSize = 8 + typeCount * 4; // dwMsgs + dwErrors + types
            const int total = statsSize * 2;
            IntPtr buf = Marshal.AllocHGlobal(total);
            try
            {
                for (int i = 0; i < total; i++) Marshal.WriteByte(buf, i, 0);
                uint err = GetIcmpStatisticsEx(buf, family);
                if (err != 0) return;

                int inBase = 8;
                int outBase = statsSize + 8;
                if (v4)
                {
                    s.InEcho += ReadType(buf, inBase, V4Echo) + ReadType(buf, inBase, V4EchoReply);
                    s.OutEcho += ReadType(buf, outBase, V4Echo) + ReadType(buf, outBase, V4EchoReply);
                    s.InUnreach += ReadType(buf, inBase, V4Unreach);
                    s.InRedirect += ReadType(buf, inBase, V4Redirect);
                }
                else
                {
                    s.InEcho += ReadType(buf, inBase, V6Echo) + ReadType(buf, inBase, V6EchoReply);
                    s.OutEcho += ReadType(buf, outBase, V6Echo) + ReadType(buf, outBase, V6EchoReply);
                    s.InUnreach += ReadType(buf, inBase, V6Unreach);
                    s.InRedirect += ReadType(buf, inBase, V6Redirect);
                }
            }
            finally { Marshal.FreeHGlobal(buf); }
        }

        private static uint ReadType(IntPtr buf, int typeArrayOffset, int icmpType) =>
            (uint)Marshal.ReadInt32(buf, typeArrayOffset + icmpType * 4);

        [DllImport("iphlpapi.dll")]
        private static extern uint GetIcmpStatisticsEx(IntPtr statistics, uint family);
    }
}
