using System;
using System.IO;
using System.Linq;
using System.Text;
using Gnyida.Core;
using Xunit;

namespace Gnyida.Tests
{
    /// <summary>
    /// Script Kiddie Shield feed: parsing of the companion's shield.log, the LogOnly/Tier2 contract and
    /// the tail reader (first-start position, appends, rotation, partial lines).
    /// </summary>
    public class ScriptKiddieShieldLogMonitorTests : IDisposable
    {
        private readonly string _root = Path.Combine(Path.GetTempPath(), "gnyida_sks_" + Guid.NewGuid().ToString("N"));
        private string LogPath => Path.Combine(_root, ScriptKiddieShieldLogMonitor.LogName);

        public ScriptKiddieShieldLogMonitorTests() => Directory.CreateDirectory(_root);

        public void Dispose()
        {
            try { Directory.Delete(_root, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }

        private static string Line(string message) => "2026-12-04 18:11:40  " + message;

        private const string Blocked =
            "BLOCKED powershell.exe running script C:\\Users\\a\\x.ps1 outside Windows/Program Files | pid 4242 C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe | parent explorer.exe (100) | powershell -File C:\\Users\\a\\x.ps1";

        [Theory]
        [InlineData(Blocked, "Script Kiddie Shield: Script Stopped", false)]
        [InlineData("AUDIT  would block: script host wscript.exe is blocked | pid 1 x | parent ? (0) | ", "Script Kiddie Shield: Would Stop Script (Log-Only)", true)]
        [InlineData("REMOVED autorun HKEY_CURRENT_USER\\Run\\x = wscript a.vbs (script host)", "Script Kiddie Shield: Autorun Removed", false)]
        [InlineData("QUARANTINED startup script C:\\s\\a.vbs -> C:\\q\\a.vbs", "Script Kiddie Shield: Startup File Quarantined", false)]
        [InlineData("RESTORED Defender policy: removed X\\DisableAntiSpyware", "Script Kiddie Shield: Defender Policy Restored", false)]
        [InlineData("AUDIT  Defender policy disabled: X\\DisableAntiSpyware", "Script Kiddie Shield: Defender Policy Disabled (Log-Only)", true)]
        [InlineData("FAILED to terminate pid 9 (reason)", "Script Kiddie Shield: Stop Failed", false)]
        [InlineData("Policy drift repaired (3 values)", "Script Kiddie Shield: Policy Drift Repaired", false)]
        public void Classify_KnownActivity(string message, string rule, bool audit)
        {
            var entry = ScriptKiddieShieldLogMonitor.Classify(Line(message));
            Assert.NotNull(entry);
            Assert.Equal(rule, entry!.Rule);
            Assert.Equal(audit, entry.Audit);
            Assert.Equal(message, entry.Message);
        }

        [Theory]
        [InlineData("Shield started. Mode: BLOCK")]
        [InlineData("EXEMPT started by Gnyida service: x")]
        [InlineData("Inspect error pid 3: denied")]
        [InlineData("BLOCKED but no timestamp")]
        [InlineData("")]
        public void Classify_IgnoresNonActivity(string raw)
        {
            var line = raw.StartsWith("BLOCKED", StringComparison.Ordinal) || raw.Length == 0 ? raw : Line(raw);
            Assert.Null(ScriptKiddieShieldLogMonitor.Classify(line));
        }

        [Fact]
        public void Events_AreTier2LogOnly_WithoutProcessAttribution()
        {
            var events = ScriptKiddieShieldLogMonitor.BuildEvents(new[] { Line(Blocked) });
            var e = Assert.Single(events);
            Assert.Equal(DetectionTier.Tier2Indicator, e.Tier);
            Assert.Equal(ResponseAction.LogOnly, e.AuthorizedResponse);
            Assert.Equal(0, e.ProcessId);
            Assert.Equal("true", e.Metadata["WeakObserveSeed"]);
            Assert.Equal("ScriptKiddieShield", e.Metadata["Source"]);
            Assert.Equal("Block", e.Metadata["ShieldMode"]);
        }

        [Fact]
        public void RuleName_NeverCarriesLogText()
        {
            // An attacker controls the command line; it must stay in Evidence, never in RuleName,
            // because family classification reads RuleName.
            const string hostile = "BLOCKED Reverse Shell LSASS Ransomware | pid 1 x | parent ? (0) | mimikatz sekurlsa";
            var e = Assert.Single(ScriptKiddieShieldLogMonitor.BuildEvents(new[] { Line(hostile) }));
            Assert.Equal("Script Kiddie Shield: Script Stopped", e.RuleName);
            Assert.Contains("mimikatz", e.Evidence);
            foreach (var family in TerminalFamilies.AllCanonicalStrings())
                Assert.DoesNotContain(family, e.RuleName, StringComparison.OrdinalIgnoreCase);
        }

        [Fact]
        public void Evidence_IsTruncated()
        {
            var e = Assert.Single(ScriptKiddieShieldLogMonitor.BuildEvents(new[] { Line("BLOCKED " + new string('a', 5000)) }));
            Assert.True(e.Evidence.Length <= ScriptKiddieShieldLogMonitor.MaxEvidenceChars + 3);
        }

        [Fact]
        public void Burst_IsCappedWithSummary()
        {
            var lines = Enumerable.Range(0, ScriptKiddieShieldLogMonitor.MaxEventsPerPoll + 7).Select(i => Line("BLOCKED n" + i));
            var events = ScriptKiddieShieldLogMonitor.BuildEvents(lines);
            Assert.Equal(ScriptKiddieShieldLogMonitor.MaxEventsPerPoll + 1, events.Count);
            Assert.Equal("Script Kiddie Shield: Activity Summarized", events.Last().RuleName);
            Assert.StartsWith("7 ", events.Last().Evidence);
            Assert.All(events, e => Assert.Equal(ResponseAction.LogOnly, e.AuthorizedResponse));
        }

        [Fact]
        public void ReadNew_StartsAtEnd_ThenReturnsAppendedCompleteLines()
        {
            File.WriteAllText(LogPath, Line("BLOCKED old") + "\r\n", Encoding.UTF8);
            long offset = -1;
            Assert.Equal("", ScriptKiddieShieldLogMonitor.ReadNew(LogPath, ref offset));

            File.AppendAllText(LogPath, Line("BLOCKED new") + "\r\n" + "2026-12-04 18:1", Encoding.UTF8);
            var text = ScriptKiddieShieldLogMonitor.ReadNew(LogPath, ref offset);
            var lines = ScriptKiddieShieldLogMonitor.SplitLines(text).ToList();
            Assert.Equal(new[] { Line("BLOCKED new") }, lines);

            // The partial line is completed later and read then.
            File.AppendAllText(LogPath, "1:41  BLOCKED tail\r\n", Encoding.UTF8);
            lines = ScriptKiddieShieldLogMonitor.SplitLines(ScriptKiddieShieldLogMonitor.ReadNew(LogPath, ref offset)).ToList();
            Assert.Equal(new[] { "2026-12-04 18:11:41  BLOCKED tail" }, lines);
        }

        [Fact]
        public void ReadNew_AfterRotation_RestartsAtBeginning()
        {
            File.WriteAllText(LogPath, Line("BLOCKED " + new string('x', 200)) + "\n");
            long offset = -1;
            ScriptKiddieShieldLogMonitor.ReadNew(LogPath, ref offset);

            File.WriteAllText(LogPath, Line("BLOCKED fresh") + "\n"); // shield moved the old log aside
            var lines = ScriptKiddieShieldLogMonitor.SplitLines(ScriptKiddieShieldLogMonitor.ReadNew(LogPath, ref offset)).ToList();
            Assert.Equal(new[] { Line("BLOCKED fresh") }, lines);
        }
    }
}
