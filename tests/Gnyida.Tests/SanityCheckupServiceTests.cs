using Xunit;
using Gnyida.Core;

namespace Gnyida.Tests
{
    /// <summary>
    /// Tests for SanityCheckupService.TryMapFinding - the pure mapper that turns
    /// SecurityCheckup.ps1 feed lines (sanity-findings.jsonl) into DetectionEvents for the
    /// correlation engine. Enforces the product contract:
    ///  - malformed / wrong-type lines are skipped, never emitted;
    ///  - AuthorizedResponse is ALWAYS LogOnly (the script can never authorize action);
    ///  - a finding without a typed TerminalFamily is demoted to Tier2Indicator so it can
    ///    never be solo kill-grade - chain confirmation decides kills, per constraints.
    /// </summary>
    public class SanityCheckupServiceTests
    {
        private static string Line(
            string rule = "Sanity:Test", string signal = "NetworkC2", string? family = "C2Beacon",
            string tier = "Tier1Behavioral", double confidence = 0.9,
            string proc = "evil.exe", int pid = 4321, string evidence = "proof")
        {
            var fam = family == null ? "null" : "\"" + family + "\"";
            return "{\"type\":\"sanity_finding\",\"timestamp\":\"2026-12-24T00:00:00Z\",\"ruleName\":\"" + rule +
                   "\",\"signalType\":\"" + signal + "\",\"family\":" + fam + ",\"tier\":\"" + tier +
                   "\",\"confidence\":" + confidence.ToString(System.Globalization.CultureInfo.InvariantCulture) +
                   ",\"processName\":\"" + proc + "\",\"processId\":" + pid + ",\"evidence\":\"" + evidence + "\"}";
        }

        // ---- pass-through of well-formed findings --------------------------

        [Fact]
        public void Map_WellFormedTier1WithFamily_MapsAllFields()
        {
            var ev = SanityCheckupService.TryMapFinding(Line());
            Assert.NotNull(ev);
            Assert.Equal("Sanity:Test", ev!.RuleName);
            Assert.Equal(SignalType.NetworkC2, ev.SignalType);
            Assert.Equal(TerminalFamily.C2Beacon, ev.Family);
            Assert.Equal(DetectionTier.Tier1Behavioral, ev.Tier);
            Assert.Equal(0.9, ev.Confidence);
            Assert.Equal("evil.exe", ev.ProcessName);
            Assert.Equal(4321, ev.ProcessId);
            Assert.Equal("proof", ev.Evidence);
            Assert.Equal("SanityCheckup.ps1", ev.Metadata["Source"]);
        }

        [Theory]
        [InlineData("C2Beacon", TerminalFamily.C2Beacon)]
        [InlineData("c2beacon", TerminalFamily.C2Beacon)]          // case-insensitive
        [InlineData("ReverseShell", TerminalFamily.ReverseShell)]
        [InlineData("Injection", TerminalFamily.Injection)]
        [InlineData("CredentialDump", TerminalFamily.CredentialDump)]
        [InlineData("WmiPersistence", TerminalFamily.WmiPersistence)]
        [InlineData("Evasion", TerminalFamily.Evasion)]
        public void Map_Families_ParseCaseInsensitively(string name, TerminalFamily expected)
        {
            var ev = SanityCheckupService.TryMapFinding(Line(family: name));
            Assert.NotNull(ev);
            Assert.Equal(expected, ev!.Family);
            Assert.Equal(DetectionTier.Tier1Behavioral, ev.Tier);
        }

        // ---- hard safety rules ---------------------------------------------

        [Fact]
        public void Map_ResponseAction_IsAlwaysLogOnly()
        {
            // Even a max-confidence, kill-family, Tier1 finding arrives LogOnly:
            // the script observes; ResponsePolicy chain-confirms any action.
            var ev = SanityCheckupService.TryMapFinding(Line(confidence: 1.0, family: "ReverseShell"));
            Assert.NotNull(ev);
            Assert.Equal(ResponseAction.LogOnly, ev!.AuthorizedResponse);
            Assert.False(ev.KillAuthorized);
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("NotARealFamily")]
        [InlineData("CredentialTheft")] // a SignalType, not a TerminalFamily name
        public void Map_NoTypedFamily_DemotesToTier2(string? family)
        {
            // A Tier1 tier string without a typed family must never stay solo kill-grade.
            var ev = SanityCheckupService.TryMapFinding(Line(family: family, tier: "Tier1Behavioral"));
            Assert.NotNull(ev);
            Assert.Null(ev!.Family);
            Assert.Equal(DetectionTier.Tier2Indicator, ev.Tier);
            Assert.Equal(ResponseAction.LogOnly, ev.AuthorizedResponse);
        }

        [Fact]
        public void Map_UnknownSignal_FallsBackToGeneric()
        {
            var ev = SanityCheckupService.TryMapFinding(Line(signal: "NotASignal"));
            Assert.NotNull(ev);
            Assert.Equal(SignalType.Generic, ev!.SignalType);
        }

        [Fact]
        public void Map_UnknownTier_FallsBackToTier2()
        {
            var ev = SanityCheckupService.TryMapFinding(Line(tier: "Tier99"));
            Assert.NotNull(ev);
            Assert.Equal(DetectionTier.Tier2Indicator, ev!.Tier);
        }

        // ---- skip rules ------------------------------------------------------

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("   ")]
        [InlineData("not json at all")]
        [InlineData("{\"unclosed\":")]
        [InlineData("[1,2,3]")]
        public void Map_MalformedInput_ReturnsNull(string? input)
        {
            Assert.Null(SanityCheckupService.TryMapFinding(input));
        }

        [Fact]
        public void Map_WrongType_ReturnsNull()
        {
            var json = Line().Replace("sanity_finding", "something_else");
            Assert.Null(SanityCheckupService.TryMapFinding(json));
        }

        [Fact]
        public void Map_MissingOptionalFields_UsesDefaults()
        {
            var ev = SanityCheckupService.TryMapFinding("{\"type\":\"sanity_finding\"}");
            Assert.NotNull(ev);
            Assert.Equal("SanityCheckup", ev!.RuleName);
            Assert.Equal(SignalType.Generic, ev.SignalType);
            Assert.Null(ev.Family);
            Assert.Equal(DetectionTier.Tier2Indicator, ev.Tier);
            Assert.Equal(0.5, ev.Confidence);
            Assert.Equal("", ev.ProcessName);
            Assert.Equal(0, ev.ProcessId);
            Assert.Equal("", ev.Evidence);
        }

        [Fact]
        public void Map_NullFamilyLiteral_IsTreatedAsNoFamily()
        {
            var ev = SanityCheckupService.TryMapFinding(Line(family: null, tier: "Tier1Behavioral"));
            Assert.NotNull(ev);
            Assert.Null(ev!.Family);
            Assert.Equal(DetectionTier.Tier2Indicator, ev.Tier);
        }
    }
}
