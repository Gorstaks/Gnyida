using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using Gnyida.Core;
using Xunit;

namespace Gnyida.Tests
{
    public sealed class CoverageReaderTests
    {
        private static readonly DateTime Now = new(2026, 12, 27, 12, 0, 0, DateTimeKind.Utc);

        private static void Observation(DetectionEvent? e)
        {
            Assert.NotNull(e);
            Assert.Equal(DetectionTier.Tier2Indicator, e!.Tier);
            Assert.Equal(ResponseAction.LogOnly, e.AuthorizedResponse);
            Assert.Equal(SignalType.Generic, e.SignalType);
            Assert.DoesNotContain("TargetIP", e.Metadata.Keys);
            Assert.DoesNotContain("secret-user", e.Evidence);
            Assert.Equal("true", e.Metadata["CoverageObservation"]);
        }

        [Theory]
        [InlineData(0, false)]
        [InlineData(11, false)]
        [InlineData(32, true)]
        [InlineData(43, true)]
        public void DriverCaptureFlagIsIndependentOfBroadcastAndMulticast(int value, bool expected)
            => Assert.Equal(expected, AdapterCaptureMonitor.Promiscuous((uint)value));

        [Theory]
        [InlineData(true, 1)]
        [InlineData(false, 0)]
        [InlineData(null, 1)]
        public void AdapterStatus_IsNotAnAttribution(bool? enabled, int expected)
        {
            var results = AdapterCaptureMonitor.Evaluate(new[] { (7u, enabled), (7u, enabled) });
            Assert.Equal(expected, results.Count);
            Assert.All(results, Observation);
            if (!enabled.HasValue) Assert.Contains("unknown", results[0].RuleName);
        }

        private static (string Host, long Id, LogonObservation Item) Remote(int i, int hosts, int clients)
            => ("host" + i % hosts, 1 + i / hosts,
                new LogonObservation(Now, "192.0.2." + (1 + i % clients), "secret-user", false));

        [Theory]
        [InlineData(9, 1, 1, 0)]
        [InlineData(10, 1, 1, 1)]
        [InlineData(11, 3, 1, 0)]
        [InlineData(12, 3, 1, 1)]
        [InlineData(24, 3, 8, 1)]
        [InlineData(24, 2, 8, 0)]
        public void ForwardedRecords_KeepHostAndSourceDistinct(int count, int hosts, int clients, int expected)
        {
            var batch = Enumerable.Range(0, count).Select(i => Remote(i, hosts, clients)).ToArray();
            var results = ForwardedSignInMonitor.Evaluate(batch.Concat(batch), Now, out int eligible, out int computers);
            Assert.Equal(count, eligible);
            Assert.Equal(hosts, computers);
            Assert.Equal(expected, results.Count);
            Assert.All(results, Observation);
        }

        [Fact]
        public void UnusableEvidenceDoesNotAccumulate()
        {
            var batch = Enumerable.Range(0, 30).Select(i => Remote(i, 3, 1));
            Assert.Empty(ForwardedSignInMonitor.Evaluate(batch, Now.AddMinutes(16), out int eligible, out int computers));
            Assert.Equal(0, eligible);
            Assert.Equal(0, computers);
            Assert.Empty(ForwardedSignInMonitor.Evaluate(batch, Now.AddSeconds(-1)));
            Assert.Empty(ForwardedSignInMonitor.Evaluate(batch.Select(x => ("<fake>", x.Id, x.Item)), Now));
            Assert.Empty(ForwardedSignInMonitor.Evaluate(batch.Select(x => (x.Host, x.Id,
                new LogonObservation(Now, x.Item.Source, "user", true))), Now));
            Assert.Empty(ForwardedSignInMonitor.Evaluate(batch.Select(x => (x.Host, x.Id,
                new LogonObservation(Now, x.Item.Source, "user", false, false, false))), Now));
        }

        private static List<string> Parse(string log, bool ftp = false, bool partial = false)
        {
            using var stream = new MemoryStream(Encoding.UTF8.GetBytes(log));
            var sources = new List<string>();
            Assert.Equal(partial, IisSignInMonitor.ReadTail(stream, ftp, Now, sources, CancellationToken.None));
            return sources;
        }

        [Fact]
        public void WebLog_RespectsFieldChangesAndIgnoresIncompleteLines()
        {
            const string log = "#Fields: date time c-ip sc-status sc-substatus cs-uri-stem\r\n" +
                "2026-12-27 11:58:01 192.0.2.1 401 1 /private\r\n" +
                "#Fields: time date sc-status sc-substatus c-ip\n" +
                "11:59:01 2026-12-27 401 1 ::ffff:192.0.2.2\n" +
                "11:59:02 2026-12-27 401 1 192.0.2.3";
            Assert.Equal(new[] { "192.0.2.1", "192.0.2.2" }, Parse(log));
        }

        [Theory]
        [InlineData("11:59:00 401 0 192.0.2.1")]
        [InlineData("11:59:00 401 2 192.0.2.1")]
        [InlineData("11:59:00 200 1 192.0.2.1")]
        [InlineData("11:42:00 401 1 192.0.2.1")]
        [InlineData("12:01:00 401 1 192.0.2.1")]
        [InlineData("11:59:00 401 1 ::1")]
        [InlineData("11:59:00 401 1 unknown")]
        public void OrdinaryChallengesStaleOrLocalRecordsAreExcluded(string row)
            => Assert.Empty(Parse("#Fields: date time sc-status sc-substatus c-ip\n2026-12-27 " + row + "\n"));

        [Theory]
        [InlineData("PASS", 530, 1326, 1)]
        [InlineData("USER", 530, 1326, 0)]
        [InlineData("PASS", 530, 5, 0)]
        [InlineData("PASS", 230, 0, 0)]
        public void FtpRequiresFailedPassword(string method, int status, int error, int expected)
        {
            string log = "#Fields: date time c-ip cs-method sc-status sc-win32-status\n" +
                $"2026-12-27 11:57:10 192.0.2.1 {method} {status} {error}\n";
            Assert.Equal(expected, Parse(log, ftp: true).Count);
        }

        [Fact]
        public void MissingFieldsArePartialAndNoOldRecordsAreReplayed()
        {
            Assert.Empty(Parse("#Fields: date time c-ip sc-status\n2026-12-27 11:57:10 192.0.2.1 401\n", partial: true));
            var sources = Enumerable.Repeat("192.0.2.1", 9).ToList();
            Assert.Null(IisSignInMonitor.Evaluate(sources, "W3SVC1"));
            Assert.Null(IisSignInMonitor.Evaluate(sources, "W3SVC1"));
            sources.Add("192.0.2.1");
            Observation(IisSignInMonitor.Evaluate(sources, "W3SVC1"));
            Observation(IisSignInMonitor.Evaluate(Enumerable.Range(0, 24).Select(i => "192.0.2." + (1 + i % 8)).ToList(), "FTPSVC2"));
        }

        [Theory]
        [InlineData(1, 0, 0)]
        [InlineData(2, 1, 0)]
        [InlineData(3, 1, 1)]
        [InlineData(4, 1, 1)]
        public void SubscriptionHealthRequiresEnabledActiveSources(int state, int expected, int failures)
        {
            var health = new CollectorHealth.Summary { Enabled = 1 };
            health.AddSource(state);
            Assert.Equal(expected, health.Checked);
            Assert.Equal(failures, health.Unavailable);
            Assert.Equal(state == 2, health.Warning() == null);
        }

        [Fact]
        public void ChannelReadErrorPreservesOutageAndShowsSpecificAdvice()
        {
            var health = new CollectorHealth.Summary { Enabled = 1, ChannelErrors = 1 };
            health.AddSource(2);
            health.AddSource(4);
            health.AddSource(4);
            Assert.Contains("2 of 3", health.Warning());
            Assert.Contains("1 reported WEF error 5004", health.Warning());
            Assert.Contains("read permissions", health.Warning());
        }

        [Fact]
        public void OneActiveSourceCannotMaskARetryingPeerOrIncompleteRead()
        {
            var health = new CollectorHealth.Summary();
            Assert.NotNull(health.Warning());
            health.Enabled = 1;
            health.AddSource(2);
            Assert.Null(health.Warning());
            health.Partial = true;
            Assert.NotNull(health.Warning());
            health.Partial = false;
            health.AddSource(4);
            Assert.Contains("1 of 2", health.Warning());
        }
        [Theory]
        [InlineData(1101)]
        [InlineData(1102)]
        [InlineData(1104)]
        [InlineData(1108)]
        public void AuditInterruptionsRequireTrustedEventSource(int id)
        {
            Assert.NotNull(BruteForceLogonMonitor.AuditGap("Microsoft-Windows-Eventlog", id));
            Assert.Null(BruteForceLogonMonitor.AuditGap("Other", id));
            Assert.Null(BruteForceLogonMonitor.AuditGap("Microsoft-Windows-Eventlog", 4625));
        }
    }
}
