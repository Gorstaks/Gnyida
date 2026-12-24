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

    internal static class NativeUdpTable
    {
        private const int UdpTableOwnerPid = 1;
        private const uint AfInet = 2;
        private const uint AfInet6 = 23;

        public readonly struct Bind
        {
            public Bind(int pid, string localAddress, int localPort)
            {
                Pid = pid;
                LocalAddress = localAddress;
                LocalPort = localPort;
            }
            public int Pid { get; }
            public string LocalAddress { get; }
            public int LocalPort { get; }
        }

        public static List<Bind> Snapshot()
        {
            var list = new List<Bind>(64);
            Collect(list, AfInet);
            Collect(list, AfInet6);
            return list;
        }

        private static void Collect(List<Bind> list, uint family)
        {
            int size = 0;
            uint ret = GetExtendedUdpTable(IntPtr.Zero, ref size, true, family, UdpTableOwnerPid, 0);
            if (ret != 122 || size <= 4) return;

            IntPtr buf = Marshal.AllocHGlobal(size);
            try
            {
                ret = GetExtendedUdpTable(buf, ref size, true, family, UdpTableOwnerPid, 0);
                if (ret != 0) return;
                int count = Marshal.ReadInt32(buf);
                if (count <= 0 || count > 100_000) return;

                if (family == AfInet)
                {
                    // MIB_UDPROW_OWNER_PID: localAddr(4) localPort(4) owningPid(4)
                    int row = 12;
                    for (int i = 0; i < count; i++)
                    {
                        IntPtr p = IntPtr.Add(buf, 4 + i * row);
                        uint addr = (uint)Marshal.ReadInt32(p, 0);
                        int port = Ntohs((uint)Marshal.ReadInt32(p, 4));
                        int pid = Marshal.ReadInt32(p, 8);
                        var ip = new IPAddress(BitConverter.GetBytes(addr)).ToString();
                        list.Add(new Bind(pid, ip, port));
                    }
                }
                else
                {
                    // MIB_UDP6ROW_OWNER_PID: addr(16) scope(4) port(4) pid(4) = 28
                    int row = 28;
                    var addrBytes = new byte[16];
                    for (int i = 0; i < count; i++)
                    {
                        IntPtr p = IntPtr.Add(buf, 4 + i * row);
                        Marshal.Copy(p, addrBytes, 0, 16);
                        int port = Ntohs((uint)Marshal.ReadInt32(p, 20));
                        int pid = Marshal.ReadInt32(p, 24);
                        var ip = new IPAddress(addrBytes).ToString();
                        list.Add(new Bind(pid, ip, port));
                    }
                }
            }
            finally { Marshal.FreeHGlobal(buf); }
        }

        private static int Ntohs(uint portDword) => (int)((portDword & 0xFF) << 8 | (portDword & 0xFF00) >> 8);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedUdpTable(
            IntPtr pUdpTable, ref int pdwSize, bool bOrder, uint ulAf, int tableClass, uint reserved);
    }
}
