using System;
using System.Runtime.InteropServices;
using Gnyida.Core;
using Xunit;

namespace Gnyida.Tests
{
    public sealed class FirewallObservationTests
    {
        private static readonly DateTime Start = new(2026, 12, 27, 0, 0, 0, DateTimeKind.Utc);

        [Theory]
        [InlineData(0x3900, 0, 3, true)]
        [InlineData(0x3901, 0, 3, false)]
        [InlineData(0x3902, 0, 3, false)]
        [InlineData(0x3900, 1, 3, false)]
        [InlineData(0x3900, 0, 4, false)]
        public void CallbackReadsEvent1AndChecksDirection(int direction, int loopback, int eventType, bool inbound)
        {
            if (IntPtr.Size != 8) return;
            var buffer = Marshal.AllocHGlobal(192);
            try
            {
                Marshal.Copy(new byte[192], 0, buffer, 192);
                var drop = IntPtr.Add(buffer, 160);
                Marshal.WriteInt32(buffer, 8, 0x10D);
                Marshal.WriteByte(buffer, 16, 6);
                Marshal.WriteInt32(buffer, 36, unchecked((int)0xcb007109));
                Marshal.WriteInt16(buffer, 52, unchecked((short)60000));
                Marshal.WriteInt32(buffer, 88, 0);
                Marshal.WriteInt32(buffer, 144, eventType);
                Marshal.WriteIntPtr(buffer, 152, drop);
                Marshal.WriteInt32(drop, 24, direction);
                Marshal.WriteInt32(drop, 28, loopback);
                Assert.True(FwpmNative.TryParseHeader(buffer, out var item));
                Assert.Equal(inbound, item.InboundDrop);
                Assert.Equal("203.0.113.9", item.RemoteAddress);
                Assert.Equal(60000, item.LocalPort);
                Assert.Equal(eventType, item.EventType);
                Marshal.WriteIntPtr(buffer, 152, IntPtr.Zero);
                Assert.True(FwpmNative.TryParseHeader(buffer, out item));
                Assert.False(item.InboundDrop);
                Marshal.WriteInt32(buffer, 8, 0);
                Assert.False(FwpmNative.TryParseHeader(buffer, out _));
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void SubscriptionHealthIsOnlyAnObservation(bool available)
        {
            var notice = WfpNetEventMonitor.SubscriptionNotice(available);
            Assert.Equal(DetectionTier.Tier2Indicator, notice.Tier);
            Assert.Equal(ResponseAction.LogOnly, notice.AuthorizedResponse);
            Assert.Equal("true", notice.Metadata["PortObservation"]);
        }

        [Fact]
        public void DistributedDropsRequireBreadthAndStayLogOnly()
        {
            var tracker = new DistributedPortTracker();
            for (int i = 0; i < 31; i++)
                Assert.Null(tracker.Observe("192.0.2." + (1 + i / 4), 50000 + i, Start));
            var hit = tracker.Observe("192.0.2.8", 50031, Start);
            Assert.NotNull(hit);
            Assert.Equal(DetectionTier.Tier2Indicator, hit!.Tier);
            Assert.Equal(ResponseAction.LogOnly, hit.AuthorizedResponse);
            Assert.Equal(SignalType.Generic, hit.SignalType);
            Assert.DoesNotContain("TargetIP", hit.Metadata.Keys);
            Assert.Null(tracker.Observe("192.0.2.8", 50032, Start));
        }

        [Fact]
        public void SharedServiceRetriesAndStaleDropsAreQuiet()
        {
            var tracker = new DistributedPortTracker();
            for (int i = 0; i < 5000; i++)
                Assert.Null(tracker.Observe("192.0.2." + (1 + i % 99), 443, Start));
            Assert.Equal(DistributedPortTracker.Limit, tracker.Count);
            for (int i = 0; i < 32; i++)
                Assert.Null(tracker.Observe("192.0.2." + (1 + i / 4), 50000 + i, Start.AddMinutes(i)));
            Assert.InRange(tracker.Count, 1, 6);
        }

        [Fact]
        public void SlowerWindowCoversSpacedDropsWithoutBurst()
        {
            var burst = new PortScanTracker();
            var slow = new PortScanTracker(30, TimeSpan.FromMinutes(15), TimeSpan.FromMinutes(15));
            for (int i = 0; i < 30; i++)
            {
                var at = Start.AddSeconds(i * 20);
                Assert.Null(burst.Observe("192.0.2.1", 50000 + i, at));
                var hit = slow.Observe("192.0.2.1", 50000 + i, at);
                Assert.Equal(i == 29, hit != null);
            }
            Assert.False(burst.RecentlyAlerted("192.0.2.1", Start.AddMinutes(10)));
            Assert.Equal("203.0.113.9", PortScanTracker.NormalizeSource("::ffff:cb00:7109"));
            Assert.Empty(PortScanTracker.NormalizeSource("::ffff:7f00:1"));
        }
    }
}
