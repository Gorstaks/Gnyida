using System;
using System.Collections.Generic;
using System.Linq;
using Gnyida.Core;
using Xunit;

namespace Gnyida.Tests
{
    /// <summary>
    /// Periodic host checkup: drift between two hardening audits, first-run gaps, the observe-only contract,
    /// and scheduling.
    /// </summary>
    public class PeriodicHostCheckupServiceTests
    {
        private static HardeningAuditCheck Check(string name, string state, string observed = "0") =>
            new() { Name = name, State = state, Observed = observed, Detail = "detail" };

        private static Dictionary<string, string> Previous(params (string Name, string State)[] checks) =>
            checks.ToDictionary(c => c.Name, c => c.State, StringComparer.Ordinal);

        [Fact]
        public void ConfiguredProtectionThatNowNeedsReviewIsReportedAsWeakened()
        {
            var findings = PeriodicHostCheckupService.Compare(
                Previous(("LSASS protected-process configuration", "Configured")),
                new[] { Check("LSASS protected-process configuration", "NeedsReview") });
            var d = Assert.Single(findings);
            Assert.Equal(PeriodicHostCheckupService.WeakenedRuleName, d.RuleName);
            Assert.Equal("Configured", d.Metadata["PreviousState"]);
            Assert.Equal("NeedsReview", d.Metadata["CurrentState"]);
            Assert.Equal("LSASS protected-process configuration", d.Metadata["Check"]);
            Assert.Contains("Configured -> NeedsReview", d.Evidence);
        }

        [Fact]
        public void ConfiguredToContextDependentIsAlsoWeakened()
        {
            var findings = PeriodicHostCheckupService.Compare(
                Previous(("Credential Guard configuration", "Configured")),
                new[] { Check("Credential Guard configuration", "ContextDependent") });
            Assert.Equal(PeriodicHostCheckupService.WeakenedRuleName, Assert.Single(findings).RuleName);
        }

        [Fact]
        public void FirstRunReportsEachGapOnce_AndARepeatIsSilent()
        {
            var current = new[]
            {
                Check("SMB client signing required", "NeedsReview"),
                Check("PowerShell script-block logging", "Configured", "1"),
                Check("LLMNR name resolution disabled", "Unknown", ""),
            };
            var first = PeriodicHostCheckupService.Compare(null, current);
            var gap = Assert.Single(first);
            Assert.Equal(PeriodicHostCheckupService.GapRuleName, gap.RuleName);
            Assert.Equal("NotRecorded", gap.Metadata["PreviousState"]);

            var second = PeriodicHostCheckupService.Compare(PeriodicHostCheckupService.Snapshot(current), current);
            Assert.Empty(second);
        }

        [Fact]
        public void CheckAddedLaterIsAGap()
        {
            var findings = PeriodicHostCheckupService.Compare(
                Previous(("Existing check", "Configured")),
                new[] { Check("Existing check", "Configured"), Check("New check", "NeedsReview") });
            Assert.Equal("New check", Assert.Single(findings).Metadata["Check"]);
        }

        [Theory]
        [InlineData("NeedsReview", "Configured")]   // fixed
        [InlineData("Configured", "Configured")]    // unchanged
        [InlineData("Configured", "Unknown")]       // unreadable is not drift
        [InlineData("Configured", "Unsupported")]
        [InlineData("Unknown", "NeedsReview")]      // no earlier verdict to compare with
        [InlineData("NeedsReview", "NeedsReview")]  // known gap
        public void NonWeakeningTransitionsProduceNothing(string before, string after)
            => Assert.Empty(PeriodicHostCheckupService.Compare(Previous(("c", before)), new[] { Check("c", after) }));

        [Fact]
        public void DuplicateAndUnnamedChecksAreIgnored()
        {
            var findings = PeriodicHostCheckupService.Compare(null, new[]
            {
                Check("dup", "NeedsReview"), Check("dup", "NeedsReview"), Check("", "NeedsReview"), Check("  ", "NeedsReview"),
            });
            Assert.Single(findings);
            Assert.Single(PeriodicHostCheckupService.Snapshot(new[] { Check("dup", "Configured"), Check("dup", "NeedsReview") }));
        }

        [Fact]
        public void EveryFindingIsObserveOnlyContext()
        {
            var findings = PeriodicHostCheckupService.Compare(
                Previous(("LSASS protected-process configuration", "Configured")),
                new[] { Check("LSASS protected-process configuration", "NeedsReview"), Check("Credential Dump guard", "NeedsReview") });
            Assert.Equal(2, findings.Count);
            foreach (var d in findings)
            {
                ResponsePolicy.ApplyTierLaw(d);
                Assert.Equal(DetectionTier.Tier2Indicator, d.Tier);
                Assert.Equal(ResponseAction.LogOnly, d.AuthorizedResponse);
                Assert.False(d.KillAuthorized);
                Assert.Null(d.Family);
                Assert.Equal(0, d.ProcessId);
                Assert.Equal("true", d.Metadata["WeakObserveSeed"]);
                Assert.True(ResponsePolicy.IsWeakObserveSeed(d));
                // A check name that sounds kill-grade lives in metadata/evidence, never in the rule name.
                Assert.Null(ResponsePolicy.ClassifyTerminalOutcome(d));
            }
        }

        [Fact]
        public void IsDueOnFirstRunAfterThePeriodAndWhenTheClockMovedBack()
        {
            var now = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
            var period = PeriodicHostCheckupService.Period;
            Assert.True(PeriodicHostCheckupService.IsDue(null, now, period));
            Assert.True(PeriodicHostCheckupService.IsDue(now - period, now, period));
            Assert.False(PeriodicHostCheckupService.IsDue(now.AddHours(-1), now, period));
            Assert.True(PeriodicHostCheckupService.IsDue(now.AddDays(1), now, period));
        }
    }
}
