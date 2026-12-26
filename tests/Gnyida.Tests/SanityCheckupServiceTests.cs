using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Gnyida.Core;
using Xunit;
using static Gnyida.Core.SanityCheckupService;

namespace Gnyida.Tests
{
    /// <summary>
    /// Sanity checkup: built-in tool output parsing, the per-sweep findings, the "never solo authority" contract, and
    /// that its findings complete real composites only together with another monitor's leg.
    /// </summary>
    public class SanityCheckupServiceTests
    {
        private const string Windows = @"C:\Windows";
        private static readonly SweepContext Context = new(Windows,
            new[] { @"C:\Users", @"C:\Windows\Temp", @"C:\ProgramData" }, @"C:\Program Files\Gnyida\");
        private static bool Unsigned(string _) => false;
        private static bool Signed(string _) => true;

        private const string Payload = @"C:\Users\a\AppData\Local\Temp\updater.exe";

        private static RunningProcess Proc(int pid, string name, string? image) => new(pid, name, image);
        private static AutostartEntry Autostart(string image, string source = "RunKey") => new(source, "entry", image);

        // ---- parsers ----

        [Fact]
        public void TasklistCsvYieldsPidAndName()
        {
            var output = "\"System Idle Process\",\"0\",\"Services\",\"0\",\"8 K\"\r\n" +
                         "\"svchost.exe\",\"1234\",\"Services\",\"0\",\"12,345 K\"\r\n" +
                         "\"evil \"\"x\"\".exe\",\"77\",\"Console\",\"1\",\"1 K\"\r\n" +
                         "garbage line\r\n\r\n";
            var rows = ParseTasklistCsv(output);
            Assert.Equal(new[] { (1234, "svchost.exe"), (77, "evil \"x\".exe") }, rows);
            Assert.Empty(ParseTasklistCsv(null));
            Assert.Empty(ParseTasklistCsv(""));
        }

        [Fact]
        public void ScheduledTaskXmlYieldsEachCommandWithItsTask()
        {
            var output =
                "<!-- \\Microsoft\\Windows\\Defrag\\ScheduledDefrag -->\r\n<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n" +
                "<Task><Actions><Exec><Command>%windir%\\system32\\defrag.exe</Command><Arguments>-c</Arguments></Exec></Actions></Task>\r\n" +
                "<!-- \\Updater -->\r\n<?xml version=\"1.0\"?>\r\n" +
                "<Task><Actions><Exec><Command>\"C:\\Users\\a\\AppData\\Local\\Temp\\up &amp; go.exe\"</Command></Exec>" +
                "<Exec><Command>  </Command></Exec></Actions></Task>";
            var rows = ParseScheduledTaskCommands(output);
            Assert.Equal(2, rows.Count);
            Assert.Equal(@"\Microsoft\Windows\Defrag\ScheduledDefrag", rows[0].Task);
            Assert.Equal(@"%windir%\system32\defrag.exe", rows[0].Command);
            Assert.Equal(@"\Updater", rows[1].Task);
            Assert.Equal("\"C:\\Users\\a\\AppData\\Local\\Temp\\up & go.exe\"", rows[1].Command);
            Assert.Empty(ParseScheduledTaskCommands(null));
        }

        [Theory]
        [InlineData("\"C:\\Program Files\\App\\app.exe\" --start", @"C:\Program Files\App\app.exe")]
        [InlineData(@"C:\Program Files\App\app.exe --start", @"C:\Program Files\App\app.exe")]
        [InlineData(@"C:\Users\a\AppData\Local\Temp\updater.exe", Payload)]
        [InlineData(@"\??\C:\Users\a\x.exe", @"C:\Users\a\x.exe")]
        [InlineData(@"\SystemRoot\System32\drivers\x.sys", @"C:\Windows\System32\drivers\x.sys")]
        [InlineData(@"system32\svchost.exe -k netsvcs", @"C:\Windows\system32\svchost.exe")]
        [InlineData(@"C:\tools\run.bat arg", @"C:\tools\run.bat")]
        public void CommandLinesResolveToTheirExecutable(string command, string expected)
            => Assert.Equal(expected, ExtractImagePath(command, Windows), ignoreCase: true);

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("   ")]
        [InlineData("%UNSET_VARIABLE_FOR_TEST%\\x.exe")]
        [InlineData("relative.exe")]
        [InlineData(@"\\server\share\x.exe")]
        [InlineData("\"unterminated")]
        public void UnresolvableCommandsAreNull(string? command)
            => Assert.Null(ExtractImagePath(command, Windows));

        [Fact]
        public void ProfileVariablesExpandForThatUser()
        {
            var expanded = ExpandForProfile(@"%LOCALAPPDATA%\Temp\a.exe;%appdata%\b.exe;%USERPROFILE%\c.exe;%TEMP%\d.exe",
                @"C:\Users\bob");
            Assert.Equal(@"C:\Users\bob\AppData\Local\Temp\a.exe;C:\Users\bob\AppData\Roaming\b.exe;C:\Users\bob\c.exe;" +
                         @"C:\Users\bob\AppData\Local\Temp\d.exe", expanded);
        }

        // ---- findings ----

        [Theory]
        [InlineData(@"C:\Users\a\AppData\Roaming\svchost.exe")]
        [InlineData(@"C:\ProgramData\lsass.exe")]
        [InlineData(@"C:\Windows\Temp\csrss.exe")]
        [InlineData(@"C:\Windows\svchost.exe")] // the Windows root is right for explorer only
        [InlineData(@"C:\Users\a\explorer.exe")]
        public void SystemBinaryNameOutsideItsDirectoryIsMasquerade(string image)
        {
            var d = Assert.Single(Evaluate(new[] { Proc(900, System.IO.Path.GetFileName(image), image) },
                Array.Empty<AutostartEntry>(), Context, Signed));
            Assert.Equal(MasqueradeRuleName, d.RuleName);
            Assert.Equal(SignalType.SecurityEvasion, d.SignalType);
            Assert.Equal(image, d.Metadata["ImagePath"]);
        }

        [Theory]
        [InlineData(@"C:\Windows\System32\svchost.exe")]
        [InlineData(@"C:\WINDOWS\system32\LSASS.EXE")]
        [InlineData(@"C:\Windows\SysWOW64\dllhost.exe")]
        [InlineData(@"C:\Windows\explorer.exe")]
        [InlineData(@"\\?\C:\Windows\System32\csrss.exe")]
        public void CorrectlyPlacedSystemBinariesAreSilent(string image)
            => Assert.Empty(Evaluate(new[] { Proc(900, "x", image) },
                new[] { Autostart(image, "ServiceImage") }, Context, Unsigned));

        [Theory]
        [InlineData("ScheduledTask")]
        [InlineData("RunKey")]
        [InlineData("ServiceImage")]
        [InlineData("StartupFolder")]
        public void UnsignedAutostartFromUserFolderIsAPayloadSeed(string source)
        {
            var d = Assert.Single(Evaluate(new[] { Proc(4242, "updater.exe", Payload) },
                new[] { Autostart(Payload.ToUpperInvariant(), source) }, Context, Unsigned));
            Assert.Equal(PersistedPayloadRuleName, d.RuleName);
            Assert.Equal(SignalType.Generic, d.SignalType);
            Assert.Equal(PersistedUserPathProvenance, d.Metadata["Provenance"]);
            Assert.Equal(source, d.Metadata["AutostartSource"]);
        }

        [Fact]
        public void PayloadSeedNeedsAllThreeConditions()
        {
            var running = new[] { Proc(4242, "updater.exe", Payload) };
            Assert.Empty(Evaluate(running, new[] { Autostart(Payload) }, Context, Signed));            // signed
            Assert.Empty(Evaluate(running, Array.Empty<AutostartEntry>(), Context, Unsigned));          // not auto-started
            var programFiles = @"C:\Program Files\App\app.exe";
            Assert.Empty(Evaluate(new[] { Proc(4242, "app.exe", programFiles) },                       // not user-writable
                new[] { Autostart(programFiles) }, Context, Unsigned));
            Assert.Empty(Evaluate(new[] { Proc(4242, "x.exe", @"C:\UsersEvil\x.exe") },                // prefix, not a folder
                new[] { Autostart(@"C:\UsersEvil\x.exe") }, Context, Unsigned));
        }

        [Fact]
        public void UnresolvedSystemAndOwnProcessesAreSkipped()
        {
            var processes = new[]
            {
                Proc(0, "Idle", null), Proc(4, "System", null), Proc(500, "x.exe", null),
                Proc(600, "Gnyida.Service.exe", @"C:\Program Files\Gnyida\svchost.exe"),
            };
            Assert.Empty(Evaluate(processes, Array.Empty<AutostartEntry>(), Context, Unsigned));
        }

        [Fact]
        public void OneFindingPerProcessPerSweep()
        {
            var image = @"C:\Users\a\svchost.exe"; // masquerade AND unsigned autostart from a user folder
            var findings = Evaluate(new[] { Proc(77, "svchost.exe", image), Proc(77, "svchost.exe", image) },
                new[] { Autostart(image) }, Context, Unsigned);
            Assert.Equal(MasqueradeRuleName, Assert.Single(findings).RuleName);
        }

        [Fact]
        public void FindingsAreObserveOnlyFuelWithoutPathsInEvidence()
        {
            var findings = Evaluate(new[] { Proc(77, "svchost.exe", @"C:\Users\a\AppData\Local\Temp\svchost.exe"), Proc(78, "updater.exe", Payload) },
                new[] { Autostart(Payload) }, Context, Unsigned);
            Assert.Equal(2, findings.Count);
            foreach (var d in findings)
            {
                ResponsePolicy.ApplyTierLaw(d);
                Assert.Equal(DetectionTier.Tier2Indicator, d.Tier);
                Assert.Equal(ResponseAction.LogOnly, d.AuthorizedResponse);
                Assert.False(d.KillAuthorized);
                Assert.Null(d.Family);
                // Correlation must see them...
                Assert.False(ResponsePolicy.IsWeakObserveSeed(d));
                Assert.False(ResponsePolicy.IsNonCorrelatingObserveNoise(d));
                // ...but a path can never satisfy a path-substring composite leg by itself.
                Assert.DoesNotContain(@"\Temp\", d.Evidence);
                Assert.DoesNotContain(@"\AppData\", d.Evidence);
                Assert.Equal("SanityCheckup", d.Metadata["Source"]);
            }
        }

        // ---- correlation: composites need another monitor's leg ----

        private static async Task<DetectionEvent?> Correlate(params DetectionEvent[] signals)
        {
            var engine = new BehavioralCorrelationEngine(_ => null, _ => 0);
            DetectionEvent? composite = null;
            engine.Initialize(d => { composite ??= d; return Task.CompletedTask; });
            foreach (var s in signals) await engine.RegisterSignalAsync(s);
            return composite;
        }

        private static DetectionEvent Seed() => Evaluate(new[] { Proc(5150, "updater.exe", Payload) },
            new[] { Autostart(Payload) }, Context, Unsigned).Single();

        private static DetectionEvent Masquerade() => Evaluate(new[] { Proc(5150, "svchost.exe", @"C:\Users\a\svchost.exe") },
            Array.Empty<AutostartEntry>(), Context, Signed).Single();

        private static DetectionEvent Monitor(string rule, SignalType type, DetectionTier tier = DetectionTier.Tier2Indicator) => new()
        {
            RuleName = rule, ProcessId = 5150, ProcessName = "updater.exe", SignalType = type, Tier = tier,
            AuthorizedResponse = ResponseAction.LogOnly, Confidence = 0.7,
        };

        [Fact]
        public async Task PayloadSeedPlusCredentialAccessCompletesTheLocalPayloadChain()
        {
            var composite = await Correlate(Seed(), Monitor("LSASS Handle Access", SignalType.LsassAccess));
            Assert.NotNull(composite);
            Assert.Equal("Local Payload: Staged Module + Credential Access", composite!.RuleName);
            Assert.Equal(5150, composite.ProcessId);
        }

        [Fact]
        public async Task MasqueradePlusC2CompletesTheFilelessChain()
        {
            var composite = await Correlate(Masquerade(), Monitor("C2 Beaconing Behavior (Statistical)", SignalType.NetworkC2, DetectionTier.Tier1Behavioral));
            Assert.NotNull(composite);
            Assert.Equal(DetectionTier.Tier1Behavioral, composite!.Tier);
        }

        [Fact]
        public async Task SweepFindingWithOnlyOrdinaryContextNeverCompletesAChain()
        {
            Assert.Null(await Correlate(Seed(), Monitor("Ordinary observation", SignalType.Generic)));
            Assert.Null(await Correlate(Masquerade(), Monitor("Ordinary observation", SignalType.Generic)));
        }
    }
}
