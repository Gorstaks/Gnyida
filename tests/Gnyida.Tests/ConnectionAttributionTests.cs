using System;
using Gnyida.Core;
using Xunit;
namespace Gnyida.Tests
{
    /// <summary>
    /// Connections must be attributed to the process that owns them. The ETW TCP path read the port from
    /// the source address and ignored the payload PID; the outbound whitelist reported every hit as PID 0.
    /// </summary>
    public class ConnectionAttributionTests
    {
        // TcpIp_TypeGroup IPv4: PID(4) size(4) daddr(4) saddr(4) dport(2) sport(2)
        private static byte[] TcpPayload(int pid, byte[] daddr, byte[] saddr, ushort dport, ushort sport)
        {
            var p = new byte[20];
            BitConverter.GetBytes(pid).CopyTo(p, 0);
            BitConverter.GetBytes(0).CopyTo(p, 4);
            daddr.CopyTo(p, 8);
            saddr.CopyTo(p, 12);
            p[16] = (byte)(dport >> 8); p[17] = (byte)dport;
            p[18] = (byte)(sport >> 8); p[19] = (byte)sport;
            return p;
        }

        private static readonly byte[] Remote = { 172, 175, 111, 170 };
        private static readonly byte[] Local = { 192, 168, 1, 101 };

        [Fact]
        public void Tcp_ReadsDestinationPortNotSourceAddress()
        {
            var payload = TcpPayload(1944, Remote, Local, 443, 51344);
            Assert.True(EtwEventDispatcher.TryParseTcpIpv4(payload, 1944, out _, out var addr, out var port));
            Assert.Equal("172.175.111.170", addr);
            Assert.Equal((ushort)443, port);
        }

        [Fact]
        public void Tcp_HeaderPidZero_UsesPayloadPid()
        {
            var payload = TcpPayload(1832, Remote, Local, 443, 51344);
            Assert.True(EtwEventDispatcher.TryParseTcpIpv4(payload, 0, out var pid, out _, out _));
            Assert.Equal(1832, pid);
        }

        [Fact]
        public void Tcp_RealHeaderPid_IsNeverReplaced()
        {
            var payload = TcpPayload(9999, Remote, Local, 443, 51344);
            Assert.True(EtwEventDispatcher.TryParseTcpIpv4(payload, 3520, out var pid, out _, out _));
            Assert.Equal(3520, pid);
        }

        [Fact]
        public void Tcp_BothPidsUnknown_StaysAtHeaderPid()
        {
            var payload = TcpPayload(0, Remote, Local, 443, 51344);
            Assert.True(EtwEventDispatcher.TryParseTcpIpv4(payload, 0, out var pid, out _, out _));
            Assert.Equal(0, pid);
        }

        [Theory]
        [InlineData((byte)0, (byte)0, (byte)0, (byte)0)]
        [InlineData((byte)127, (byte)0, (byte)0, (byte)1)]
        [InlineData((byte)127, (byte)5, (byte)6, (byte)7)]
        public void Tcp_UnspecifiedOrLoopbackPeer_IsDropped(byte a, byte b, byte c, byte d)
        {
            var payload = TcpPayload(1000, new[] { a, b, c, d }, Local, 443, 50000);
            Assert.False(EtwEventDispatcher.TryParseTcpIpv4(payload, 1000, out _, out _, out _));
        }

        [Fact]
        public void Tcp_ShortPayload_IsRejected()
        {
            Assert.False(EtwEventDispatcher.TryParseTcpIpv4(new byte[EtwEventDispatcher.TcpIpv4MinPayload - 1], 1000, out _, out _, out _));
            Assert.False(EtwEventDispatcher.TryParseTcpIpv4(null!, 1000, out _, out _, out _));
        }

        [Theory]
        [InlineData("20.165.94.54", true)]
        [InlineData("104.18.21.213", true)]
        [InlineData("[2606:4700:4700::1111]", true)]
        [InlineData("[::ffff:192.168.1.1]", false)]
        [InlineData("[::1]", false)]
        [InlineData("127.0.0.1", false)]
        public void PublicPeerAuditCoversBothFamiliesWithoutCloudExemptions(string peer, bool expected)
        {
            var row = new ConnectionRow("TCP", 1824, "0.0.0.0", 40555, peer, 443, "ESTABLISHED");
            Assert.Equal(expected, OutboundConnectionWhitelist.IsAuditPeer(row));
            Assert.False(OutboundConnectionWhitelist.IsAuditPeer(
                new ConnectionRow("TCP", 1824, "0.0.0.0", 40555, peer, 443, "LISTENING")));
        }

        [Fact]
        public void Whitelist_AttributesOwnerAndServices_StaysTier2LogOnly()
        {
            var d = OutboundConnectionWhitelist.BuildDetection("72.154.7.114:443", "72.154.7.114", 1832, "svchost", new[] { "DoSvc" });
            Assert.Equal(1832, d.ProcessId);
            Assert.Equal("svchost", d.ProcessName);
            Assert.Contains("PID 1832", d.Evidence);
            Assert.Contains("DoSvc", d.Evidence);
            Assert.Equal("DoSvc", d.Metadata["Services"]);
            Assert.Equal("1832", d.Metadata["OwningPid"]);
            Assert.Equal(DetectionTier.Tier2Indicator, d.Tier);
            Assert.Equal(ResponseAction.LogOnly, d.AuthorizedResponse);
        }

        [Fact]
        public void Whitelist_ExitedProcess_IsUnknownNotSystem()
        {
            var d = OutboundConnectionWhitelist.BuildDetection("1.2.3.4:443", "1.2.3.4", 5555, null, Array.Empty<string>());
            Assert.Equal(5555, d.ProcessId);
            Assert.Equal("unknown", d.ProcessName);
            Assert.False(d.Metadata.ContainsKey("Services"));
            Assert.Equal(ResponseAction.LogOnly, d.AuthorizedResponse);
        }
    }
}
