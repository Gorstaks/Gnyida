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

    internal static class FwpmNative
    {
        public const uint RpcCAuthnWinnt = 10;

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate void NetEventCallback(IntPtr context, IntPtr netEvent);

        [StructLayout(LayoutKind.Sequential)]
        public struct FWPM_NET_EVENT_SUBSCRIPTION0
        {
            public IntPtr enumTemplate;
            public uint flags;
            public Guid sessionKey;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FWP_VALUE0
        {
            public uint type;
            public uint pad;
            public uint uint32;
            public uint pad2;
        }

        public struct ParsedNetEvent
        {
            public byte IpProtocol;
            public int EventType;
            public int Pid;
            public int LocalPort;
            public int RemotePort;
            public string LocalAddress;
            public string RemoteAddress;
            public string AppPath;
        }

        [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
        public static extern uint FwpmEngineOpen0(
            string? serverName, uint authnService, IntPtr authIdentity, IntPtr session, out IntPtr engineHandle);

        [DllImport("fwpuclnt.dll")]
        public static extern uint FwpmEngineClose0(IntPtr engineHandle);

        [DllImport("fwpuclnt.dll")]
        public static extern uint FwpmNetEventSubscribe0(
            IntPtr engineHandle,
            ref FWPM_NET_EVENT_SUBSCRIPTION0 subscription,
            IntPtr callback,
            IntPtr context,
            out IntPtr eventsHandle);

        [DllImport("fwpuclnt.dll")]
        public static extern uint FwpmNetEventUnsubscribe0(IntPtr engineHandle, IntPtr eventsHandle);

        [DllImport("fwpuclnt.dll")]
        private static extern uint FwpmEngineSetOption0(IntPtr engineHandle, uint option, ref FWP_VALUE0 newValue);

        public static void TryEnableNetEventCollection(IntPtr engine)
        {
            try
            {
                var value = new FWP_VALUE0 { type = 3, uint32 = 1 }; // FWP_UINT32 = 1
                FwpmEngineSetOption0(engine, 0, ref value); // FWPM_ENGINE_COLLECT_NET_EVENTS
            }
            catch (Exception ex) { /* optional; subscribe may still receive drops */ BestEffort.Debug(ex, "FwpmNative.TryEnableNetEventCollection"); }
        }

        /// <summary>
        /// Best-effort parse of FWPM_NET_EVENT0/1 header. Layout is documented in fwpmu.h;
        /// offsets are x64. Fail closed (return false) if the pointer is too small to trust.
        /// </summary>
        public static bool TryParseHeader(IntPtr netEvent, out ParsedNetEvent parsed)
        {
            parsed = default;
            try
            {
                // HEADER0 (x64, fwpmu.h):
                // 0 FILETIME(8)  8 flags(4)  12 ipVersion(4)  16 ipProtocol(1)
                // 20 localAddr(16)  36 remoteAddr(16)  52 localPort(2)  54 remotePort(2)
                // 56 scopeId(4)  64 appId.size(4)  72 appId.data(8)  80 userId(8)
                // 88 type(4)
                parsed.IpProtocol = Marshal.ReadByte(netEvent, 16);
                parsed.EventType = Marshal.ReadInt32(netEvent, 88);
                parsed.LocalPort = (ushort)Marshal.ReadInt16(netEvent, 52);
                parsed.RemotePort = (ushort)Marshal.ReadInt16(netEvent, 54);

                int ipVersion = Marshal.ReadInt32(netEvent, 12); // 0=V4, 1=V6
                parsed.LocalAddress = ReadAddr(netEvent, 20, ipVersion);
                parsed.RemoteAddress = ReadAddr(netEvent, 36, ipVersion);

                int blobSize = Marshal.ReadInt32(netEvent, 64);
                IntPtr blobData = Marshal.ReadIntPtr(netEvent, 72);
                parsed.AppPath = ReadAppId(blobData, blobSize);
                parsed.Pid = 0;
                if (!string.IsNullOrEmpty(parsed.AppPath))
                {
                    // appId is a path; PID is not in HEADER0. Leave 0 unless we can match later.
                    parsed.Pid = 0;
                }

                return parsed.EventType >= 0 && parsed.EventType <= 16;
            }
            catch
            {
                parsed = default;
                return false;
            }
        }

        private static string ReadAddr(IntPtr p, int offset, int ipVersion)
        {
            try
            {
                if (ipVersion == 0)
                {
                    uint v = (uint)Marshal.ReadInt32(p, offset);
                    return new IPAddress(BitConverter.GetBytes(v)).ToString();
                }
                var b = new byte[16];
                Marshal.Copy(IntPtr.Add(p, offset), b, 0, 16);
                return new IPAddress(b).ToString();
            }
            catch { return ""; }
        }

        private static string ReadAppId(IntPtr data, int size)
        {
            if (data == IntPtr.Zero || size <= 2 || size > 4096) return "";
            try
            {
                var bytes = new byte[size];
                Marshal.Copy(data, bytes, 0, size);
                var s = Encoding.Unicode.GetString(bytes).TrimEnd('\0');
                if (s.StartsWith(@"\device\", StringComparison.OrdinalIgnoreCase) ||
                    s.StartsWith(@"\??\", StringComparison.OrdinalIgnoreCase))
                {
                    int slash = s.LastIndexOf('\\');
                    if (slash >= 0 && slash < s.Length - 1)
                        return s;
                }
                return s;
            }
            catch { return ""; }
        }
    }
}
