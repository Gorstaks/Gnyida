using System;
using System.Collections.Generic;
using System.Net;
using Gnyida.Core;
using Xunit;
namespace Gnyida.Tests
{
    /// <summary>
    /// Tests for the GGuard port (ConnectionReputationMonitor) and the posture alarm-fatigue fixes.
    /// Covers the Tier2 / LogOnly contract of every rule the change touches:
    ///   - Threat Intel: Connection to Bogon Address Space (new, Tier2)
    ///   - Threat Intel: Connecting Executable Is Known Malware (new, Tier2)
    ///   - Secure Boot: Disabled (changed, Tier2, now transition-deduped)
    ///   - Posture: Smart App Control Not Enforcing (changed, Tier2, now transition-deduped)
    ///   - Posture: Common Log File System Authentication Mitigation Disabled (changed, Tier2, transition-deduped)
    /// </summary>
    public class ConnectionReputationTests
    {
        private static ConnectionRow Row(string ip, int pid = 1234) =>
            new ConnectionRow("TCP", pid, "192.168.1.50", 51000, ip, 443, "ESTABLISHED");
        //  Bogon feed parsing 
        [Fact]
        public void ParseBogons_ParsesCidrsAndSkipsComments()
        {
            var body = "# fullbogons\n0.0.0.0/8\n10.0.0.0/8\n192.168.0.0/16\n\n100.64.0.0/10\n";
            var ranges = ConnectionReputationMonitor.ParseBogons(body);
            Assert.NotNull(ranges);
            Assert.Equal(4, ranges!.Count);
        }
        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("# only comments\n")]
        [InlineData("not-a-cidr\nalso-not\n1.2.3.4\n")]           // no prefix, unparseable
        [InlineData("10.0.0.0/33\n")]                              // prefix out of range
        [InlineData("::1/128\n")]                                  // IPv6 entry: feed is IPv4-only
        public void ParseBogons_RejectsMalformedBodies(string? body) =>
            Assert.Null(ConnectionReputationMonitor.ParseBogons(body));
        [Fact]
        public void IsBogon_MatchesInsideAndOutsideRange()
        {
            var ranges = ConnectionReputationMonitor.ParseBogons("198.51.100.0/24\n");
            Assert.NotNull(ranges);
            Assert.True(ConnectionReputationMonitor.IsBogon(ranges!, IPAddress.Parse("198.51.100.77")));
            Assert.False(ConnectionReputationMonitor.IsBogon(ranges!, IPAddress.Parse("198.51.101.1")));
        }
        [Fact]
        public void CidrRange_BoundsAndMatching()
        {
            Assert.True(ConnectionReputationMonitor.CidrRange.TryParse("0.0.0.0/0", out var all));
            Assert.True(all.Contains(ConnectionReputationMonitor.CidrRange.ToUInt(IPAddress.Parse("203.0.113.9"))));
            Assert.True(ConnectionReputationMonitor.CidrRange.TryParse("203.0.113.9/32", out var one));
            Assert.True(one.Contains(ConnectionReputationMonitor.CidrRange.ToUInt(IPAddress.Parse("203.0.113.9"))));
            Assert.False(one.Contains(ConnectionReputationMonitor.CidrRange.ToUInt(IPAddress.Parse("203.0.113.10"))));
            Assert.False(ConnectionReputationMonitor.CidrRange.TryParse("203.0.113.9/-1", out _));
            Assert.False(ConnectionReputationMonitor.CidrRange.TryParse("203.0.113.9/33", out _));
            Assert.False(ConnectionReputationMonitor.CidrRange.TryParse("203.0.113.9", out _));
        }
        //  Self-image exclusion (shared with OutboundConnectionWhitelist) 
        [Fact]
        public void IsGnyidaImage_OnlyMatchesInstallDirectory()
        {
            string own = System.IO.Path.Combine(AppContext.BaseDirectory, "Gnyida.Service.exe");
            Assert.True(ConnectionReputationMonitor.IsGnyidaImage(own));
            Assert.True(ConnectionReputationMonitor.IsGnyidaImage(own.ToLowerInvariant()));
            Assert.False(ConnectionReputationMonitor.IsGnyidaImage(@"C:\Windows\System32\svchost.exe"));
            Assert.False(ConnectionReputationMonitor.IsGnyidaImage(null));
            Assert.False(ConnectionReputationMonitor.IsGnyidaImage(""));
        }
        //  New Tier2 rules: tier and log-only contract 
        [Fact]
        public void BogonEvent_IsTier2LogOnly()
        {
            var e = ConnectionReputationMonitor.BuildBogonEvent("implant", Row("198.51.100.77"), DateTime.UtcNow);
            Assert.Equal(DetectionTier.Tier2Indicator, e.Tier);
            Assert.Equal(ResponseAction.LogOnly, e.AuthorizedResponse);
            Assert.False(e.KillAuthorized);
            Assert.Equal("true", e.Metadata["ObserveOnly"]);
        }
        [Fact]
        public void MhrEvent_IsTier2LogOnly()
        {
            var e = ConnectionReputationMonitor.BuildMhrEvent("evil.exe", Row("203.0.113.9"), @"C:\Users\Public\evil.exe",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
            Assert.Equal(DetectionTier.Tier2Indicator, e.Tier);
            Assert.Equal(ResponseAction.LogOnly, e.AuthorizedResponse);
            Assert.False(e.KillAuthorized);
            Assert.Equal("true", e.Metadata["ObserveOnly"]);
        }
        //  Secure Boot posture: transition dedup + tier 
        [Fact]
        public void SecureBootPosture_AlertsOnTransitionNotOnEveryPoll()
        {
            Assert.True(SecureBootIntegrityMonitor.ShouldAlert(null, true));       // first observation, disabled
            Assert.False(SecureBootIntegrityMonitor.ShouldAlert(true, true));      // still disabled: suppressed
            Assert.False(SecureBootIntegrityMonitor.ShouldAlert(false, false));    // healthy
            Assert.False(SecureBootIntegrityMonitor.ShouldAlert(null, false));     // first observation, healthy
            Assert.True(SecureBootIntegrityMonitor.ShouldAlert(false, true));      // enabled -> disabled: alert again
        }
        [Fact]
        public void SecureBootEvent_IsTier2LogOnly()
        {
            var e = SecureBootIntegrityMonitor.BuildDisabledEvent();
            Assert.Equal(DetectionTier.Tier2Indicator, e.Tier);
            Assert.Equal(ResponseAction.LogOnly, e.AuthorizedResponse);
            Assert.False(e.KillAuthorized);
        }
        //  Smart App Control posture: transition dedup + tier 
        [Fact]
        public void SmartAppControlPosture_AlertsOnTransitionNotOnEveryPoll()
        {
            Assert.True(DreamJobCampaignMonitor.ShouldAlertPosture(null, true));
            Assert.False(DreamJobCampaignMonitor.ShouldAlertPosture(true, true));
            Assert.False(DreamJobCampaignMonitor.ShouldAlertPosture(false, false));
            Assert.True(DreamJobCampaignMonitor.ShouldAlertPosture(false, true));
        }
        [Fact]
        public void SmartAppControlEvent_IsTier2LogOnlyWithPostureAttribution()
        {
            var e = DreamJobCampaignMonitor.BuildSmartAppControlPostureEvent();
            Assert.Equal(DetectionTier.Tier2Indicator, e.Tier);
            Assert.Equal(ResponseAction.LogOnly, e.AuthorizedResponse);
            Assert.False(e.KillAuthorized);
            Assert.StartsWith("Posture:", e.RuleName, StringComparison.Ordinal);
            Assert.True(e.Metadata.ContainsKey("Attribution"));
            Assert.Equal("true", e.Metadata["WeakObserveSeed"]);
            Assert.False(e.Metadata.ContainsKey("Campaign"));
            Assert.False(e.Metadata.ContainsKey("CVE"));
        }
        //  CLFS posture: transition dedup on the disabled mode value 
        [Fact]
        public void ClfsAuthModePosture_AlertsOnModeChangeNotOnEveryScan()
        {
            Assert.True(ClfsExploitationMonitor.ShouldAlertAuthMode(null, 3));     // first observation
            Assert.False(ClfsExploitationMonitor.ShouldAlertAuthMode(3, 3));       // unchanged: suppressed
            Assert.True(ClfsExploitationMonitor.ShouldAlertAuthMode(3, 2));        // mode changed: alert again
            Assert.False(ClfsExploitationMonitor.ShouldAlertAuthMode(null, 0));    // enforced: no alert
            Assert.False(ClfsExploitationMonitor.ShouldAlertAuthMode(null, 1));    // learning: no alert
            Assert.False(ClfsExploitationMonitor.ShouldAlertAuthMode(null, null)); // unreadable: no alert
        }
        [Fact]
        public void ClfsAuthModeDisabledClassification()
        {
            Assert.True(ClfsExploitationMonitor.IsAuthenticationMitigationDisabled(2));
            Assert.True(ClfsExploitationMonitor.IsAuthenticationMitigationDisabled(3));
            Assert.False(ClfsExploitationMonitor.IsAuthenticationMitigationDisabled(0));
            Assert.False(ClfsExploitationMonitor.IsAuthenticationMitigationDisabled(1));
            Assert.False(ClfsExploitationMonitor.IsAuthenticationMitigationDisabled(null));
        }
    }
}
