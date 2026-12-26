using System;
using Gnyida.Core;
using Xunit;

namespace Gnyida.Tests
{
    /// <summary>
    /// SanityCheckupService.TryMapFinding: field mapping, family parsing, the LogOnly contract, tier demotion and
    /// malformed-line skipping. The checkup script is read-only, so nothing it reports may become kill authority.
    /// </summary>
    public class SanityCheckupServiceTests
    {
        private static string Line(string severity, string family = "", string section = "Persistence", string extra = "") =>
            "{\"section\":\"" + section + "\",\"id\":\"PER-002\",\"title\":\"WMI permanent event consumer present\"," +
            "\"severity\":\"" + severity + "\",\"evidence\":\"CommandLineEventConsumer evil\",\"family\":\"" + family + "\"," +
            "\"pid\":0,\"process\":\"\",\"technique\":\"T1546.003\"" + extra + "}";

        private static DetectionEvent Map(string line)
        {
            Assert.True(SanityCheckupService.TryMapFinding(line, out var d));
            Assert.NotNull(d);
            return d!;
        }

        [Fact]
        public void FieldsAreMapped()
        {
            var d = Map(Line("high", "WmiPersistence"));
            Assert.Equal("Sanity Checkup: Persistence", d.RuleName);
            Assert.Contains("WMI permanent event consumer present", d.Evidence);
            Assert.Contains("CommandLineEventConsumer evil", d.Evidence);
            Assert.Equal(0.75, d.Confidence);
            Assert.Equal("SecurityCheckup", d.Metadata["Source"]);
            Assert.Equal("PER-002", d.Metadata["FindingId"]);
            Assert.Equal("Persistence", d.Metadata["Section"]);
            Assert.Equal("T1546.003", d.Metadata["Technique"]);
        }

        [Theory]
        [InlineData("critical", 0.85)]
        [InlineData("high", 0.75)]
        [InlineData("medium", 0.55)]
        [InlineData("low", 0.40)]
        [InlineData("HIGH", 0.75)]
        public void SeverityMapsToConfidence(string severity, double expected)
        {
            Assert.Equal(expected, Map(Line(severity)).Confidence);
        }

        [Theory]
        [InlineData("WmiPersistence", TerminalFamily.WmiPersistence)]
        [InlineData("c2beacon", TerminalFamily.C2Beacon)]
        [InlineData("Injection", TerminalFamily.Injection)]
        [InlineData("CredentialDump", TerminalFamily.CredentialDump)]
        [InlineData("BYOVD", TerminalFamily.Byovd)]
        public void TypedFamilyWithHighSeverityIsTier1(string family, TerminalFamily expected)
        {
            var d = Map(Line("critical", family));
            Assert.Equal(DetectionTier.Tier1Behavioral, d.Tier);
            Assert.Equal(expected, d.Family);
        }

        [Fact]
        public void EveryMappedFindingIsLogOnly()
        {
            foreach (var severity in new[] { "low", "medium", "high", "critical" })
            foreach (var family in new[] { "", "TokenTheft", "Ransomware", "Injection", "nonsense" })
            {
                var d = Map(Line(severity, family));
                Assert.Equal(ResponseAction.LogOnly, d.AuthorizedResponse);
                Assert.False(d.KillAuthorized);
            }
        }

        [Theory]
        [InlineData("high", "")]
        [InlineData("critical", "")]
        [InlineData("high", "NotAFamily")]
        [InlineData("medium", "Injection")]
        [InlineData("low", "WmiPersistence")]
        public void FindingWithoutATypedFamilyOrWithLowSeverityIsDemotedToTier2(string severity, string family)
        {
            var d = Map(Line(severity, family));
            Assert.Equal(DetectionTier.Tier2Indicator, d.Tier);
            Assert.Null(d.Family);
            Assert.Equal("true", d.Metadata["WeakObserveSeed"]);
            Assert.Null(ResponsePolicy.ClassifyTerminalOutcome(d));
        }

        [Fact]
        public void InformationalFindingsAreSkipped()
        {
            Assert.False(SanityCheckupService.TryMapFinding(Line("info"), out var d));
            Assert.Null(d);
            Assert.False(SanityCheckupService.TryMapFinding(Line("bogus"), out _));
            Assert.False(SanityCheckupService.TryMapFinding(Line(""), out _));
        }

        [Theory]
        [InlineData("")]
        [InlineData("   ")]
        [InlineData("not json")]
        [InlineData("[1,2,3]")]
        [InlineData("\"text\"")]
        [InlineData("{")]
        [InlineData("{\"severity\":\"high\",\"evidence\":\"x\"}")]
        [InlineData("{\"severity\":\"high\",\"title\":\"x\"}")]
        [InlineData("{\"title\":1,\"evidence\":2,\"severity\":\"high\"}")]
        public void MalformedLinesAreSkipped(string line)
        {
            Assert.False(SanityCheckupService.TryMapFinding(line, out var d));
            Assert.Null(d);
        }

        [Fact]
        public void NullLineIsSkipped() => Assert.False(SanityCheckupService.TryMapFinding(null, out _));

        [Fact]
        public void PidAndProcessAreCarriedWhenPresent()
        {
            var d = Map("{\"section\":\"Process masquerade\",\"id\":\"MSQ-002\",\"title\":\"t\",\"severity\":\"high\"," +
                        "\"evidence\":\"e\",\"family\":\"\",\"pid\":4321,\"process\":\"svchost.exe\"}");
            Assert.Equal(4321, d.ProcessId);
            Assert.Equal("svchost.exe", d.ProcessName);
        }

        [Fact]
        public void NegativeOrNonNumericPidIsIgnored()
        {
            Assert.Equal(0, Map("{\"section\":\"s\",\"title\":\"t\",\"severity\":\"low\",\"evidence\":\"e\",\"pid\":-5}").ProcessId);
            Assert.Equal(0, Map("{\"section\":\"s\",\"title\":\"t\",\"severity\":\"low\",\"evidence\":\"e\",\"pid\":\"7\"}").ProcessId);
        }

        [Fact]
        public void RuleNameIsBuiltFromASanitizedSectionOnly()
        {
            // Free text in the title must not reach the rule name, and the section cannot inject rule-name text.
            var d = Map("{\"section\":\"Persistence: Token Theft <script>\",\"title\":\"Credential Dump Mimikatz\"," +
                        "\"severity\":\"high\",\"evidence\":\"e\"}");
            Assert.Equal("Sanity Checkup: Persistence Token Theft script", d.RuleName);
            Assert.DoesNotContain("Mimikatz", d.RuleName);
            Assert.Equal("Sanity Checkup: General", Map("{\"title\":\"t\",\"severity\":\"low\",\"evidence\":\"e\"}").RuleName);
        }

        [Fact]
        public void SanitizeSectionCapsLengthAndStripsSymbols()
        {
            Assert.Equal("General", SanityCheckupService.SanitizeSection("!!!"));
            Assert.True(SanityCheckupService.SanitizeSection(new string('a', 500)).Length <= 48);
        }

        [Fact]
        public void TypedFamilyDetectionClassifiesAsItsFamily_AndUntypedNeverDoes()
        {
            Assert.Equal("WmiPersistence", ResponsePolicy.ClassifyTerminalOutcome(Map(Line("high", "WmiPersistence"))));
            Assert.Null(ResponsePolicy.ClassifyTerminalOutcome(Map(Line("critical", ""))));
        }

        [Fact]
        public void IsDueRunsOnFirstUseAfterThePeriodAndWhenTheClockMovedBack()
        {
            var now = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
            var period = TimeSpan.FromHours(4);
            Assert.True(SanityCheckupService.IsDue(null, now, period));
            Assert.True(SanityCheckupService.IsDue(now.AddHours(-5), now, period));
            Assert.False(SanityCheckupService.IsDue(now.AddHours(-1), now, period));
            Assert.True(SanityCheckupService.IsDue(now.AddDays(2), now, period));
        }
    }
}
