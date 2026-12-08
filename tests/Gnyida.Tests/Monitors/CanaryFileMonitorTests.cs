using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Xunit;
using Gnyida.Core;

namespace Gnyida.Tests.Monitors
{
    /// <summary>
    /// Tests for CanaryFileMonitor's pure helpers: state classification, profile folder resolution,
    /// deterministic decoy naming/content, and the detections it emits. No files are planted.
    /// </summary>
    public class CanaryFileMonitorTests
    {
        private static readonly byte[] Expected = CanaryFileMonitor.Sha256(new byte[] { 1, 2, 3 });

        // 
        // Classification
        // 

        [Fact]
        public void Classify_MatchingHash_IsIntact() =>
            Assert.Equal(CanaryFileMonitor.CanaryState.Intact,
                CanaryFileMonitor.Classify(true, Expected.ToArray(), Expected, null));

        [Fact]
        public void Classify_DifferentHash_IsModified() =>
            Assert.Equal(CanaryFileMonitor.CanaryState.Modified,
                CanaryFileMonitor.Classify(true, CanaryFileMonitor.Sha256(new byte[] { 9 }), Expected, null));

        [Fact]
        public void Classify_Missing_IsDeleted() =>
            Assert.Equal(CanaryFileMonitor.CanaryState.Deleted,
                CanaryFileMonitor.Classify(false, null, Expected, null));

        [Fact]
        public void Classify_MissingAfterRename_IsRenamed() =>
            Assert.Equal(CanaryFileMonitor.CanaryState.Renamed,
                CanaryFileMonitor.Classify(false, null, Expected, @"C:\Users\a\Desktop\x.pdf.locked"));

        [Fact]
        public void Classify_UnreadableFile_IsIntactUntilNextCheck() =>
            Assert.Equal(CanaryFileMonitor.CanaryState.Intact,
                CanaryFileMonitor.Classify(true, null, Expected, null));

        // 
        // Profile resolution
        // 

        [Theory]
        [InlineData("S-1-5-21-111-222-333-1001", true)]
        [InlineData("S-1-5-18", false)]
        [InlineData("S-1-5-19", false)]
        [InlineData("S-1-5-20", false)]
        [InlineData(null, false)]
        public void IsUserProfileSid_OnlyRealAccounts(string? sid, bool expected) =>
            Assert.Equal(expected, CanaryFileMonitor.IsUserProfileSid(sid));

        [Fact]
        public void ResolveTargetDirectories_ExpandsProfiles_SkipsMissing_Dedupes()
        {
            var existing = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                @"C:\Users\alice\Desktop", @"C:\Users\alice\Documents", @"C:\Users\bob\Desktop",
            };

            var dirs = CanaryFileMonitor.ResolveTargetDirectories(
                new[] { @"C:\Users\alice", @"C:\Users\bob", "" },
                new[] { @"C:\Users\ALICE\Desktop\" },
                existing.Contains);

            Assert.Equal(new[] { @"C:\Users\alice\Desktop", @"C:\Users\alice\Documents", @"C:\Users\bob\Desktop" }, dirs);
        }

        // 
        // Deterministic names and content
        // 

        [Fact]
        public void OrderDecoyNames_IsStablePermutationOfPool()
        {
            var a = CanaryFileMonitor.OrderDecoyNames("secret", @"C:\Users\alice\Desktop");
            var b = CanaryFileMonitor.OrderDecoyNames("secret", @"C:\USERS\ALICE\DESKTOP\");

            Assert.Equal(a, b);
            Assert.Equal(CanaryFileMonitor.DecoyNamePool.OrderBy(x => x), a.OrderBy(x => x));
        }

        [Fact]
        public void OrderDecoyNames_DiffersBetweenMachines()
        {
            var a = CanaryFileMonitor.OrderDecoyNames("machine-a", @"C:\Users\alice\Desktop");
            var b = CanaryFileMonitor.OrderDecoyNames("machine-b", @"C:\Users\alice\Desktop");
            Assert.NotEqual(a, b);
        }

        [Fact]
        public void DecoyNames_SortBeforeLetters()
        {
            Assert.All(CanaryFileMonitor.DecoyNamePool, n => Assert.Contains(n[0], new[] { '!', '0', '_' }));
        }

        [Theory]
        [InlineData(@"C:\Users\a\Desktop\!Tax_Return_Scan.pdf", new byte[] { 0x25, 0x50, 0x44, 0x46 })]
        [InlineData(@"C:\Users\a\Desktop\!Invoices_Archive.xlsx", new byte[] { 0x50, 0x4B, 0x03, 0x04 })]
        [InlineData(@"C:\Users\a\Desktop\0_Contracts_Signed.docx", new byte[] { 0x50, 0x4B, 0x03, 0x04 })]
        public void BuildDecoyContent_HasFormatHeader_AndPlausibleSize(string path, byte[] magic)
        {
            var c = CanaryFileMonitor.BuildDecoyContent("secret", path);
            Assert.Equal(magic, c.Take(4).ToArray());
            Assert.InRange(c.Length, 6144, 6144 + 12288);
        }

        [Fact]
        public void BuildDecoyContent_IsDeterministic_AndUniquePerPath()
        {
            const string p1 = @"C:\Users\a\Desktop\!Tax_Return_Scan.pdf";
            const string p2 = @"C:\Users\a\Documents\!Tax_Return_Scan.pdf";

            Assert.Equal(CanaryFileMonitor.BuildDecoyContent("s", p1), CanaryFileMonitor.BuildDecoyContent("s", p1.ToUpperInvariant()));
            Assert.NotEqual(CanaryFileMonitor.BuildDecoyContent("s", p1), CanaryFileMonitor.BuildDecoyContent("s", p2));
            Assert.NotEqual(CanaryFileMonitor.BuildDecoyContent("s", p1), CanaryFileMonitor.BuildDecoyContent("t", p1));
        }

        // 
        // Emitted detections
        // 

        [Theory]
        [InlineData("Deleted", CanaryFileMonitor.RuleDeleted)]
        [InlineData("Renamed", CanaryFileMonitor.RuleRenamed)]
        [InlineData("Modified", CanaryFileMonitor.RuleModified)]
        public void BuildDetection_RuleName_IsKillGrade(string stateName, string rule)
        {
            var state = (CanaryFileMonitor.CanaryState)Enum.Parse(typeof(CanaryFileMonitor.CanaryState), stateName);
            var d = CanaryFileMonitor.BuildDetection(state, @"C:\Users\a\Desktop\!Tax_Return_Scan.pdf", @"C:\x.locked");

            Assert.Equal(rule, d.RuleName);
            Assert.Equal(ResponseAction.KillProcessTree, d.AuthorizedResponse);
            Assert.Equal(DetectionTier.Tier1Behavioral, d.Tier);
            Assert.True(ScoringEngine.IsPresidentsLawRule(d.RuleName), $"'{d.RuleName}' should be President's Law");
            Assert.Equal(@"C:\Users\a\Desktop\!Tax_Return_Scan.pdf", d.Metadata["CanaryPath"]);
        }

        [Fact]
        public void BuildDetection_Renamed_RecordsNewName()
        {
            var d = CanaryFileMonitor.BuildDetection(CanaryFileMonitor.CanaryState.Renamed,
                @"C:\Users\a\Desktop\!Tax_Return_Scan.pdf", @"C:\Users\a\Desktop\!Tax_Return_Scan.pdf.locked");
            Assert.Equal(@"C:\Users\a\Desktop\!Tax_Return_Scan.pdf.locked", d.Metadata["RenamedTo"]);
            Assert.True(d.Confidence > 0.9);
        }

        [Fact]
        public void BuildDetection_Modified_HasHighestConfidence()
        {
            var mod = CanaryFileMonitor.BuildDetection(CanaryFileMonitor.CanaryState.Modified, "p", null);
            var del = CanaryFileMonitor.BuildDetection(CanaryFileMonitor.CanaryState.Deleted, "p", null);
            Assert.True(mod.Confidence > del.Confidence);
            Assert.False(mod.Metadata.ContainsKey("RenamedTo"));
        }

        // 
        // End-to-end on a temp folder: plant-equivalent content round-trips through the hash check
        // 

        [Fact]
        public void TempFile_RoundTrip_DetectsInPlaceRewrite()
        {
            var dir = Path.Combine(Path.GetTempPath(), "gnyida-canary-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                var path = Path.Combine(dir, CanaryFileMonitor.OrderDecoyNames("s", dir)[0]);
                var content = CanaryFileMonitor.BuildDecoyContent("s", path);
                File.WriteAllBytes(path, content);
                var expected = CanaryFileMonitor.Sha256(content);

                Assert.Equal(CanaryFileMonitor.CanaryState.Intact,
                    CanaryFileMonitor.Classify(true, CanaryFileMonitor.Sha256(File.ReadAllBytes(path)), expected, null));

                // Simulate in-place encryption: same name, same size, different bytes.
                File.WriteAllBytes(path, content.Select(b => (byte)(b ^ 0x5A)).ToArray());
                Assert.Equal(CanaryFileMonitor.CanaryState.Modified,
                    CanaryFileMonitor.Classify(true, CanaryFileMonitor.Sha256(File.ReadAllBytes(path)), expected, null));
            }
            finally
            {
                try { Directory.Delete(dir, true); } catch { /* temp cleanup */ }
            }
        }
    }
}
