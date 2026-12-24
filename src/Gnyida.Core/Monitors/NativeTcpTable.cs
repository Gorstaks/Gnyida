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

    /// <summary>Established TCP owners with remote 443/80 (DERP / HTTPS bootstrap).</summary>
    internal static class NativeTcpTable
    {
        private const int TcpTableOwnerPidAll = 5;
        private const uint AfInet = 2;
        private const uint AfInet6 = 23;
        private const int MibTcpStateEstablished = 5;

        public static HashSet<int> HttpsOwnerPids()
        {
            var pids = new HashSet<int>();
            CollectV4(pids);
            CollectV6(pids);
            return pids;
        }

        private static void CollectV4(HashSet<int> pids)
        {
            int size = 0;
            uint ret = GetExtendedTcpTable(IntPtr.Zero, ref size, true, AfInet, TcpTableOwnerPidAll, 0);
            if (ret != 122 || size <= 4) return;
            IntPtr buf = Marshal.AllocHGlobal(size);
            try
            {
                ret = GetExtendedTcpTable(buf, ref size, true, AfInet, TcpTableOwnerPidAll, 0);
                if (ret != 0) return;
                int count = Marshal.ReadInt32(buf);
                if (count <= 0 || count > 100_000) return;
                // MIB_TCPROW_OWNER_PID: state(4) localAddr(4) localPort(4) remoteAddr(4) remotePort(4) pid(4)
                int row = 24;
                for (int i = 0; i < count; i++)
                {
                    IntPtr p = IntPtr.Add(buf, 4 + i * row);
                    int state = Marshal.ReadInt32(p, 0);
                    if (state != MibTcpStateEstablished) continue;
                    int rport = Ntohs((uint)Marshal.ReadInt32(p, 16));
                    if (rport != 443 && rport != 80) continue;
                    int pid = Marshal.ReadInt32(p, 20);
                    if (pid > 4) pids.Add(pid);
                }
            }
            finally { Marshal.FreeHGlobal(buf); }
        }

        private static void CollectV6(HashSet<int> pids)
        {
            int size = 0;
            uint ret = GetExtendedTcpTable(IntPtr.Zero, ref size, true, AfInet6, TcpTableOwnerPidAll, 0);
            if (ret != 122 || size <= 4) return;
            IntPtr buf = Marshal.AllocHGlobal(size);
            try
            {
                ret = GetExtendedTcpTable(buf, ref size, true, AfInet6, TcpTableOwnerPidAll, 0);
                if (ret != 0) return;
                int count = Marshal.ReadInt32(buf);
                if (count <= 0 || count > 100_000) return;
                // MIB_TCP6ROW_OWNER_PID: localAddr(16) localScope(4) localPort(4)
                //   remoteAddr(16) remoteScope(4) remotePort(4) state(4) pid(4) = 56
                int row = 56;
                for (int i = 0; i < count; i++)
                {
                    IntPtr p = IntPtr.Add(buf, 4 + i * row);
                    int state = Marshal.ReadInt32(p, 48);
                    if (state != MibTcpStateEstablished) continue;
                    int rport = Ntohs((uint)Marshal.ReadInt32(p, 44));
                    if (rport != 443 && rport != 80) continue;
                    int pid = Marshal.ReadInt32(p, 52);
                    if (pid > 4) pids.Add(pid);
                }
            }
            finally { Marshal.FreeHGlobal(buf); }
        }

        private static int Ntohs(uint portDword) => (int)((portDword & 0xFF) << 8 | (portDword & 0xFF00) >> 8);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(
            IntPtr pTcpTable, ref int pdwSize, bool bOrder, uint ulAf, int tableClass, uint reserved);
    }
}
