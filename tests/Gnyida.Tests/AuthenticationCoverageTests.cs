using System;
using System.Linq;
using Gnyida.Core;
using Xunit;

namespace Gnyida.Tests
{
    public sealed class AuthenticationCoverageTests
    {
        private static readonly DateTime Start = new(2026, 12, 27, 0, 0, 0, DateTimeKind.Utc);

        private static LogonObservation Failure(int n, int sources, string account = "sensitive-name")
            => new(Start.AddSeconds(n), "192.0.2." + (1 + n % sources), account, false);

        private static void AssertObservation(DetectionEvent? finding)
        {
            Assert.NotNull(finding);
            Assert.Equal(DetectionTier.Tier2Indicator, finding!.Tier);
            Assert.Equal(ResponseAction.LogOnly, finding.AuthorizedResponse);
            Assert.Equal(SignalType.Generic, finding.SignalType);
            Assert.DoesNotContain("TargetIP", finding.Metadata.Keys);
            Assert.DoesNotContain("sensitive-name", finding.Evidence + string.Join("", finding.Metadata.Values));
        }

        [Fact]
        public void SameUserAcrossAddresses_AlertsOnceWithoutResponse()
        {
            var tracker = new DistributedLogonTracker();
            for (int i = 0; i < 11; i++) Assert.Null(tracker.Observe(Failure(i, 5), "Security"));
            var hit = tracker.Observe(Failure(11, 5, "SENSITIVE-NAME"), "Security");
            AssertObservation(hit);
            Assert.Equal("5", hit!.Metadata["DistinctSources"]);
            Assert.Equal("1", hit.Metadata["DistinctAccounts"]);
            Assert.Null(tracker.Observe(Failure(12, 5), "Security"));
        }

        [Fact]
        public void MultipleUsersAndSources_AlertsOnlyWhenBothThresholdsAreMet()
        {
            var tracker = new DistributedLogonTracker();
            for (int i = 0; i < 23; i++)
                Assert.Null(tracker.Observe(Failure(i, 8, "user" + i % 6), "Security"));
            var hit = tracker.Observe(Failure(23, 8, "user5"), "Security");
            AssertObservation(hit);
            Assert.Equal("6", hit!.Metadata["DistinctAccounts"]);
            Assert.Equal("8", hit.Metadata["DistinctSources"]);
        }

        [Fact]
        public void MappedAddressesAndSharedGateways_AreNotExtraSources()
        {
            var tracker = new DistributedLogonTracker();
            for (int i = 0; i < 80; i++)
            {
                var ip = (i % 8 < 4 ? "::ffff:" : "") + "192.0.2." + (1 + i % 4);
                Assert.Null(tracker.Observe(new LogonObservation(Start, ip, "user", false), "Security"));
            }
        }

        [Fact]
        public void ExpiredFailuresAndUnrelatedEvents_DoNotAccumulate()
        {
            var tracker = new DistributedLogonTracker();
            for (int i = 0; i < 11; i++) tracker.Observe(Failure(i, 5), "Security");
            Assert.Null(tracker.Observe(Failure(920, 5), "Security"));
            Assert.Null(tracker.Observe(Failure(900, 5), "Security"));
            Assert.Null(tracker.Observe(new LogonObservation(Start.AddSeconds(921), "192.0.2.1", "u", true), "Security"));
            Assert.Null(tracker.Observe(new LogonObservation(Start.AddSeconds(922), "192.0.2.1", "u", false, false, false), "Security"));
            Assert.Equal(1, tracker.Count);
        }

        [Fact]
        public void HistoryIsBoundedUnderLoad()
        {
            var tracker = new DistributedLogonTracker();
            for (int i = 0; i < DistributedLogonTracker.Limit + 500; i++)
                tracker.Observe(new LogonObservation(Start, "192.0.2.1", "u" + i, false), "Security");
            Assert.Equal(DistributedLogonTracker.Limit, tracker.Count);
        }

        [Theory]
        [InlineData("sshd", "Failed password for invalid user user from 192.0.2.7 port 5012 ssh2")]
        [InlineData("sshd-session", "Failed password for user from ::ffff:192.0.2.7 port 5012 ssh2 [preauth]")]
        public void SshFailures_AreParsed(string process, string payload)
        {
            var obs = ApplicationLogonMonitor.Parse("OpenSSH", 4, Start, process, payload);
            Assert.Equal("192.0.2.7", obs!.Value.Source);
            Assert.Equal("user", obs.Value.Account);
            Assert.False(obs.Value.Success);
        }

        [Theory]
        [InlineData("other", 4, "sshd", "Failed password for user from 192.0.2.7 port 5012 ssh2")]
        [InlineData("OpenSSH", 5, "sshd", "Failed password for user from 192.0.2.7 port 5012 ssh2")]
        [InlineData("OpenSSH", 4, "ssh", "Failed password for user from 192.0.2.7 port 5012 ssh2")]
        [InlineData("OpenSSH", 4, "sshd", "Accepted password for user from 192.0.2.7 port 5012 ssh2")]
        [InlineData("OpenSSH", 4, "sshd", "Failed password for user from 127.0.0.1 port 5012 ssh2")]
        [InlineData("OpenSSH", 4, "sshd", "Connection closed by remote host")]
        public void UnrelatedEventsAreIgnored(string provider, int id, string process, string payload)
            => Assert.Null(ApplicationLogonMonitor.Parse(provider, id, Start, process, payload));

        [Theory]
        [InlineData("MSSQLSERVER", "[CLIENT: 192.0.2.1]", true)]
        [InlineData("MSSQL$APP", " [CLIENT: 2001:db8::1]", true)]
        [InlineData("MSSQLSERVER", "[CLIENT: <local machine>]", false)]
        [InlineData("MSSQLSERVER", "[CLIENT: ::1]", false)]
        [InlineData("Other", "[CLIENT: 192.0.2.1]", false)]
        public void SqlRequiresDatabaseProviderAndRemoteClient(string provider, string client, bool expected)
            => Assert.Equal(expected, ApplicationLogonMonitor.Parse(provider, 18456, Start, "user", "reason", client).HasValue);

        [Fact]
        public void OldAndFutureRecordsStayOutOfResponseEvidence()
        {
            Assert.True(BruteForceLogonMonitor.EligibleForResponseTracking(Start.AddSeconds(-30), Start));
            Assert.False(BruteForceLogonMonitor.EligibleForResponseTracking(Start.AddSeconds(-31), Start));
            Assert.False(BruteForceLogonMonitor.EligibleForResponseTracking(Start.AddSeconds(1), Start));
        }

        [Fact]
        public void HealthOnlyReportsTransitions()
        {
            var state = new LoginLogHealth();
            Assert.Null(state.Update("Security", true));
            AssertObservation(state.Update("Security", false));
            Assert.Null(state.Update("Security", false));
            AssertObservation(state.Update("Security", true));
            Assert.Null(state.Update("Security", true));
        }

        [Theory]
        [InlineData(null, 1, "unknown")]
        [InlineData(0, 2, "4625")]
        [InlineData(1, 1, "4625")]
        [InlineData(2, 1, "4624")]
        [InlineData(3, 0, "")]
        public void AuditPolicy_DistinguishesUnknownFromDisabled(int? flags, int count, string message)
        {
            var findings = LogonGuessingExposureMonitor.AuditFindings((uint?)flags).ToList();
            Assert.Equal(count, findings.Count);
            Assert.Contains(message, string.Join(" ", findings));
        }
    }
}
