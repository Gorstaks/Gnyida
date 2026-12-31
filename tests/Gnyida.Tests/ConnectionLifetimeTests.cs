using System;
using System.Collections.Generic;
using Microsoft.Extensions.Logging.Abstractions;
using Gnyida.Core;
using Xunit;

namespace Gnyida.Tests
{
    public class ConnectionLifetimeTests
    {
        private const int Pid = 987654;
        private static PersistentConnectionMonitor.ActiveConnection Connection(long created) => new()
        { Pid = Pid, Created = created, ProcessName = "fixture", RemoteIp = "192.0.2.1", RemotePort = 443 };

        [Theory]
        [InlineData(270)]
        [InlineData(-270)]
        public void ClockStepCannotCreateOrExpirePersistentDrop(int minutes)
        {
            var utc = DateTime.UtcNow;
            long live = utc.AddSeconds(-1).ToFileTimeUtc();
            var elapsed = TimeSpan.Zero;
            using var monitor = new PersistentConnectionMonitor(null!, NullLogger<PersistentConnectionMonitor>.Instance,
                _ => live, elapsed: () => elapsed);
            var active = new List<PersistentConnectionMonitor.ActiveConnection> { Connection(live) };
            monitor.TrackConnections(active, utc);
            utc = utc.AddMinutes(minutes);
            elapsed += TimeSpan.FromSeconds(10);
            monitor.TrackConnections(active, utc);
            monitor.TrackConnections(new(), utc);
            Assert.False(monitor.HasRecentDrop(Pid));
            monitor.TrackConnections(active, utc);
            elapsed += TimeSpan.FromMinutes(6);
            monitor.TrackConnections(active, utc);
            monitor.TrackConnections(new(), utc);
            Assert.True(monitor.HasRecentDrop(Pid));
            elapsed += TimeSpan.FromSeconds(31);
            Assert.False(monitor.HasRecentDrop(Pid));
        }

        [Fact]
        public void ReusedPidCannotInheritPersistentConnectionAgeOrRecentDrop()
        {
            var now = DateTime.UtcNow; long live = now.AddHours(-1).ToFileTimeUtc();
            using var monitor = new PersistentConnectionMonitor(null!, NullLogger<PersistentConnectionMonitor>.Instance,
                _ => live, elapsed: () => TimeSpan.FromTicks(now.Ticks));
            monitor.TrackConnections(new List<PersistentConnectionMonitor.ActiveConnection> { Connection(live) }, now);
            now = now.AddMinutes(6);
            monitor.TrackConnections(new List<PersistentConnectionMonitor.ActiveConnection> { Connection(live) }, now);
            live = now.ToFileTimeUtc();
            monitor.TrackConnections(new List<PersistentConnectionMonitor.ActiveConnection> { Connection(live) }, now);
            monitor.TrackConnections(new List<PersistentConnectionMonitor.ActiveConnection>(), now);
            Assert.False(monitor.HasRecentDrop(Pid));
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void RecentDropRequiresQueryableMatchingLifetime(bool unavailable)
        {
            var now = DateTime.UtcNow; long live = now.AddHours(-1).ToFileTimeUtc();
            using var monitor = new PersistentConnectionMonitor(null!, NullLogger<PersistentConnectionMonitor>.Instance,
                _ => live, elapsed: () => TimeSpan.FromTicks(now.Ticks));
            monitor.TrackConnections(new List<PersistentConnectionMonitor.ActiveConnection> { Connection(live) }, now);
            now = now.AddMinutes(6);
            monitor.TrackConnections(new List<PersistentConnectionMonitor.ActiveConnection> { Connection(live) }, now);
            monitor.TrackConnections(new List<PersistentConnectionMonitor.ActiveConnection>(), now);
            Assert.True(monitor.HasRecentDrop(Pid));
            live = unavailable ? 0 : live + 1;
            Assert.False(monitor.HasRecentDrop(Pid));
            monitor.RecordDnsQuery(Pid, "fixture.invalid");
        }

        [Fact]
        public void DnsBurstCountersCannotCarryAcrossProcessLifetimes()
        {
            var now = DateTime.UtcNow; long live = now.AddHours(-1).ToFileTimeUtc();
            using var monitor = new PersistentConnectionMonitor(null!, NullLogger<PersistentConnectionMonitor>.Instance,
                _ => live, elapsed: () => TimeSpan.FromTicks(now.Ticks));
            for (int generation = 0; generation < 2; generation++)
            {
                monitor.TrackConnections(new List<PersistentConnectionMonitor.ActiveConnection> { Connection(live) }, now);
                now = now.AddMinutes(6);
                monitor.TrackConnections(new List<PersistentConnectionMonitor.ActiveConnection> { Connection(live) }, now);
                monitor.TrackConnections(new List<PersistentConnectionMonitor.ActiveConnection>(), now);
                for (int i = 0; i < 9; i++) monitor.RecordDnsQuery(Pid, "fixture.invalid");
                live = now.AddSeconds(1).ToFileTimeUtc(); now = now.AddSeconds(2);
            }
            // With a PID-only counter the second generation reaches ten and attempts
            // emission through the intentionally absent engine. Nine per lifetime cannot.
        }
    }
}
