using System;
using System.Collections.Generic;
using System.Linq;
using Gnyida.Core;
using Xunit;
namespace Gnyida.Tests
{
    /// <summary>
    /// Defense against online login crackers (THC Hydra class): the command-line rule, the inbound failed-logon
    /// tracker, the Security event decoder and the outbound connection-churn tracker. Each test pairs a positive
    /// finding with benign lookalikes and asserts the tier.
    /// </summary>
    public class LoginCrackerTests
    {
        private static DetectionEvent? Run(string image, string cmd, bool scriptText = false)
        {
            var pt = new ProcessTelemetry
            {
                ProcessName = System.IO.Path.GetFileNameWithoutExtension(image), ProcessId = 5150, ImagePath = image,
                CommandLine = cmd, ParentProcessName = "cmd", ParentProcessId = 1000, IsScriptBlockText = scriptText
            };
            return new LoginCrackerRule().Evaluate(new FusedTelemetryContext { TriggeringEvent = pt, ProcessId = pt.ProcessId });
        }
        // ---- command-line rule ----
        [Theory]
        [InlineData(@"C:\tools\hydra.exe", "hydra -l root -P pw.txt -t 6 ssh://192.168.1.123")]
        [InlineData(@"C:\tools\hydra.exe", "hydra -l admin -p admin 10.0.0.5 rdp")]
        [InlineData(@"C:\cygwin64\bin\hydra.exe", "hydra -L users.txt -P pw.txt -M targets.txt ssh")]
        [InlineData(@"C:\tools\hydra.exe", "hydra -C defaults.txt 10.0.0.1 http-get /index.asp")]
        [InlineData(@"C:\tools\hydra.exe", "hydra -lroot -Ppw.txt ftp://10.0.0.9")]
        [InlineData(@"C:\Windows\System32\wsl.exe", "wsl -e hydra -l root -P /usr/share/wordlists/rockyou.txt smb://10.1.1.1")]
        [InlineData(@"C:\Windows\System32\cmd.exe", "cmd /c \"hydra -L u.txt -p Summer2024 rdp://10.0.0.7\"")]
        public void NamedCracker_WithFullShape_IsTier1Kill(string image, string cmd)
        {
            var d = Run(image, cmd);
            Assert.NotNull(d);
            Assert.Equal(DetectionTier.Tier1Behavioral, d!.Tier);
            Assert.Equal(ResponseAction.KillProcessTree, d.AuthorizedResponse);
            Assert.Equal(TerminalFamily.CredentialDump, d.Family);
            Assert.Equal("T1110", d.Metadata["Technique"]);
        }
        [Fact]
        public void RenamedBinary_WithBothListFlagsAndServiceUrl_IsTier1()
        {
            var d = Run(@"C:\Users\x\AppData\Local\Temp\svchost32.exe", "svchost32.exe -L users.txt -P pw.txt -t 16 ssh://203.0.113.9:2222");
            Assert.NotNull(d);
            Assert.Equal(DetectionTier.Tier1Behavioral, d!.Tier);
            Assert.Equal(0.90, d.Confidence);
            Assert.Equal("203.0.113.9", d.Metadata["Target"]);
            Assert.Equal("false", d.Metadata["NamedTool"]);
        }
        [Fact]
        public void Evidence_NeverContainsThePasswordsOnTheCommandLine()
        {
            var d = Run(@"C:\tools\hydra.exe", "hydra -l root -p SuperSecretGuess99 ssh://admin:LeakedPw@10.0.0.2:22");
            Assert.NotNull(d);
            var all = d!.Evidence + d.Reasoning + string.Join("|", d.Metadata.Values);
            Assert.DoesNotContain("SuperSecretGuess99", all);
            Assert.DoesNotContain("LeakedPw", all);
            Assert.Equal("10.0.0.2", d.Metadata["Target"]);
        }
        [Theory]
        [InlineData(@"C:\Program Files\Hydra Launcher\hydra.exe", "hydra.exe --no-sandbox")]
        [InlineData(@"C:\Program Files\Hydra Launcher\hydra.exe", "\"C:\\Program Files\\Hydra Launcher\\hydra.exe\" --launch-game")]
        [InlineData(@"C:\Windows\System32\OpenSSH\ssh.exe", "ssh -l admin -p 2222 server.example.com")]
        [InlineData(@"C:\Windows\System32\curl.exe", "curl -L -C - -o f.bin ftp://files.example.com/f.bin")]
        [InlineData(@"C:\Windows\System32\curl.exe", "curl -l -p ftp://10.0.0.1/")]
        [InlineData(@"C:\tools\git.exe", "git clone ssh://git@github.com/org/repo.git")]
        [InlineData(@"C:\Windows\System32\cmd.exe", "cmd /c echo hydration complete")]
        [InlineData(@"C:\Windows\System32\robocopy.exe", "robocopy C:\\a \\\\srv\\b /MT:16")]
        public void BenignLookalikes_AreNotReported(string image, string cmd)
            => Assert.Null(Run(image, cmd));
        [Theory]
        [InlineData(@"C:\tools\xhydra.exe", "xhydra")]
        [InlineData(@"C:\tools\hydra-wizard.exe", "hydra-wizard")]
        [InlineData(@"C:\tools\dpl4hydra.exe", "dpl4hydra linksys")]
        public void DistinctiveNameAlone_IsTier2LogOnly(string image, string cmd)
        {
            var d = Run(image, cmd);
            Assert.NotNull(d);
            Assert.Equal(DetectionTier.Tier2Indicator, d!.Tier);
            Assert.Equal(ResponseAction.LogOnly, d.AuthorizedResponse);
            Assert.Null(d.Family);
        }
        [Fact]
        public void ScriptBlockText_IsIgnored()
            => Assert.Null(Run(@"C:\Windows\System32\powershell.exe", "hydra -l root -P pw.txt ssh://10.0.0.1", scriptText: true));
        [Fact]
        public void OversizedCommandLine_IsBoundedAndDoesNotThrow()
        {
            var cmd = "hydra -l root -P p.txt ssh://10.0.0.1 " + new string('a', 200_000);
            var d = Run(@"C:\tools\hydra.exe", cmd);
            Assert.NotNull(d);
        }
        // ---- inbound failed-logon tracker ----
        private static readonly DateTime T0 = new(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
        private static BruteForceVerdict Fail(BruteForceTracker t, string src, string acct, int seconds)
            => t.Observe(new LogonObservation(T0.AddSeconds(seconds), src, acct, success: false));
        [Fact]
        public void ManyFailuresOneAccount_IsGuessingBurst_Once()
        {
            var t = new BruteForceTracker();
            var kinds = Enumerable.Range(0, 30).Select(i => Fail(t, "203.0.113.5", "admin", i).Kind).ToList();
            Assert.Equal(1, kinds.Count(k => k == BruteForceKind.Guessing));
            Assert.DoesNotContain(BruteForceKind.Spray, kinds);
        }
        [Fact]
        public void OnePasswordManyAccounts_IsSpray()
        {
            var t = new BruteForceTracker();
            var kinds = Enumerable.Range(0, 12).Select(i => Fail(t, "203.0.113.6", "user" + i, i).Kind).ToList();
            Assert.Contains(BruteForceKind.Spray, kinds);
        }
        [Fact]
        public void SuccessAfterFailuresForSameAccount_IsCompromise_ThenDeduplicated()
        {
            var t = new BruteForceTracker();
            for (int i = 0; i < 8; i++) Fail(t, "198.51.100.7", "admin", i);
            var hit = t.Observe(new LogonObservation(T0.AddSeconds(9), "198.51.100.7", "ADMIN", success: true));
            Assert.Equal(BruteForceKind.Compromise, hit.Kind);
            Assert.Equal("198.51.100.7", hit.Source);
            var again = t.Observe(new LogonObservation(T0.AddSeconds(10), "198.51.100.7", "admin", success: true));
            Assert.Equal(BruteForceKind.None, again.Kind);
        }
        [Fact]
        public void TypoThenSuccess_IsNotCompromise()
        {
            var t = new BruteForceTracker();
            for (int i = 0; i < 2; i++) Fail(t, "192.168.1.20", "alice", i);
            var ok = t.Observe(new LogonObservation(T0.AddSeconds(5), "192.168.1.20", "alice", success: true));
            Assert.Equal(BruteForceKind.None, ok.Kind);
        }
        [Fact]
        public void SuccessAfterFailuresForDifferentAccount_IsNotCompromise()
        {
            var t = new BruteForceTracker();
            for (int i = 0; i < 8; i++) Fail(t, "198.51.100.8", "admin", i);
            var ok = t.Observe(new LogonObservation(T0.AddSeconds(9), "198.51.100.8", "bob", success: true));
            Assert.Equal(BruteForceKind.None, ok.Kind);
        }
        [Fact]
        public void FailuresOutsideBurstWindow_OnlyProduceOneSustainedObservation()
        {
            var t = new BruteForceTracker();
            var kinds = Enumerable.Range(0, 20).Select(i => Fail(t, "203.0.113.9", "admin", i * 60).Kind).ToList();
            Assert.Single(kinds, k => k == BruteForceKind.Sustained);
            Assert.All(kinds, k => Assert.True(k == BruteForceKind.None || k == BruteForceKind.Sustained));
        }
        [Fact]
        public void FewDifferentNonexistentAccounts_AreSprayEvenBelowFailureThreshold()
        {
            var t = new BruteForceTracker();
            var kinds = new[] { "root", "oracle", "postgres", "admin" }
                .Select((a, i) => t.Observe(new LogonObservation(T0.AddSeconds(i), "203.0.113.20", a, success: false, unknownAccount: true)).Kind)
                .ToList();
            Assert.Equal(BruteForceKind.Spray, kinds.Last());
            Assert.All(kinds.Take(3), k => Assert.Equal(BruteForceKind.None, k));
        }
        [Fact]
        public void RepeatedTypoOfOneNonexistentAccount_IsNotSpray()
        {
            var t = new BruteForceTracker();
            for (int i = 0; i < 6; i++)
                Assert.Equal(BruteForceKind.None, t.Observe(new LogonObservation(T0.AddSeconds(i), "203.0.113.21", "jonh", success: false, unknownAccount: true)).Kind);
        }
        [Fact]
        public void NonexistentAccountStatus_IsDecoded()
        {
            string Event(string idText, string extra) =>
                "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>" + idText +
                "</EventID><TimeCreated SystemTime='2026-01-01T12:00:00.000Z'/></System><EventData><Data Name='LogonType'>3</Data>" +
                "<Data Name='TargetUserName'>oracle</Data><Data Name='IpAddress'>203.0.113.5</Data>" + extra + "</EventData></Event>";
            Assert.True(BruteForceLogonMonitor.ParseLogon(Event("4625", "<Data Name='SubStatus'>0xc0000064</Data>"))!.Value.UnknownAccount);
            Assert.False(BruteForceLogonMonitor.ParseLogon(Event("4625", "<Data Name='SubStatus'>0xc000006a</Data>"))!.Value.UnknownAccount);
            Assert.True(BruteForceLogonMonitor.ParseLogon(Event("4771", "<Data Name='Status'>0x6</Data>"))!.Value.UnknownAccount);
        }
        [Theory]
        [InlineData("")]
        [InlineData("-")]
        [InlineData("::1")]
        [InlineData("127.0.0.1")]
        [InlineData("::ffff:127.0.0.1")]
        [InlineData("not-an-ip")]
        public void UnusableSources_AreIgnored(string source)
        {
            var t = new BruteForceTracker();
            for (int i = 0; i < 40; i++) Assert.Equal(BruteForceKind.None, Fail(t, source, "admin", i).Kind);
            Assert.Equal(0, t.TrackedSources);
        }
        [Fact]
        public void Ipv4MappedAddress_IsUnwrapped()
            => Assert.Equal("203.0.113.5", BruteForceTracker.NormalizeSource("::ffff:203.0.113.5"));
        [Fact]
        public void SourceTable_IsBounded()
        {
            var t = new BruteForceTracker();
            for (int i = 0; i < BruteForceTracker.MaxSources + 500; i++)
                Fail(t, $"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}", "admin", 0);
            Assert.True(t.TrackedSources <= BruteForceTracker.MaxSources);
        }
        [Fact]
        public void SharedGateway_DoesNotCombineUsersOrReuseTypos()
        {
            var t = new BruteForceTracker();
            const string ip = "198.51.100.10";
            for (int i = 0; i < 6; i++) Fail(t, ip, "other", i);
            for (int round = 0; round < 2; round++)
            {
                for (int i = 0; i < 4; i++) Fail(t, ip, "user", 10 + round * 10 + i);
                Assert.Equal(BruteForceKind.None, t.Observe(new LogonObservation(T0.AddSeconds(15 + round * 10), ip, "USER", true)).Kind);
            }
            var hit = t.Observe(new LogonObservation(T0.AddSeconds(30), ip, "other", true));
            Assert.Equal(BruteForceKind.Compromise, hit.Kind);
            Assert.Equal(6, hit.Failures);
            Assert.Equal(1, hit.DistinctAccounts);
        }

        [Fact]
        public void UnknownAccountsOrLateSuccess_CannotAuthorizeResponse()
        {
            var t = new BruteForceTracker();
            const string ip = "198.51.100.11";
            for (int i = 0; i < 6; i++)
                t.Observe(new LogonObservation(T0.AddSeconds(i), ip, "missing", false, true));
            Assert.Equal(BruteForceKind.None, t.Observe(new LogonObservation(T0.AddSeconds(8), ip, "missing", true)).Kind);
            for (int i = 10; i < 15; i++) Fail(t, ip, "user", i);
            Assert.Equal(BruteForceKind.None, t.Observe(new LogonObservation(T0.AddSeconds(9), ip, "user", true)).Kind);
        }

        [Fact]
        public void SustainedFailures_AreSampledOncePerMinuteAndStaySeparateFromResponse()
        {
            var t = new BruteForceTracker();
            const string ip = "198.51.100.12";
            for (int i = 0; i < 11; i++)
            {
                Assert.Equal(BruteForceKind.None, Fail(t, ip, "user", i * 180).Kind);
                Assert.Equal(BruteForceKind.None, Fail(t, ip, "user", i * 180 + 1).Kind);
            }
            var hit = Fail(t, ip, "user", 1980);
            Assert.Equal(BruteForceKind.Sustained, hit.Kind);
            Assert.Equal(12, hit.Failures);
            Assert.Equal(3600, hit.WindowSeconds);
            Assert.Equal(BruteForceKind.None, t.Observe(new LogonObservation(T0.AddSeconds(1981), ip, "user", true)).Kind);
            Assert.Equal(BruteForceKind.None, Fail(t, ip, "user", 2160).Kind);
            Assert.Equal(BruteForceKind.None, Fail(t, ip, "user", 6000).Kind);
        }

        [Theory]
        [InlineData(4625, "0xc000006d", "0xc0000071", false)]
        [InlineData(4625, "0xc0000234", "0x0", false)]
        [InlineData(4625, "0xc000006d", "0xc000006a", true)]
        [InlineData(4771, "0x25", "", false)]
        [InlineData(4771, "0x0018", "", true)]
        public void Decoder_SeparatesPasswordEvidenceFromPolicyFailures(int id, string status, string sub, bool expected)
        {
            var xml = Xml(id, "3", "user", "198.51.100.12").Replace("</EventData>",
                $"<Data Name='Status'>{status}</Data><Data Name='SubStatus'>{sub}</Data></EventData>");
            Assert.Equal(expected, BruteForceLogonMonitor.ParseLogon(xml).HasValue);
        }

        [Fact]
        public void IPv6MappedAddresses_AreCanonicalAndCannotHideLoopback()
        {
            Assert.Equal("203.0.113.5", BruteForceTracker.NormalizeSource("::ffff:cb00:7105"));
            Assert.Empty(BruteForceTracker.NormalizeSource("::ffff:7f00:1"));
        }
        [Fact]
        public void MissingStatus_CanWarnButCannotAuthorizeIsolation()
        {
            var t = new BruteForceTracker();
            var failure = BruteForceLogonMonitor.ParseLogon(Xml(4625, "3", "user", "198.51.100.10"))!.Value;
            var success = BruteForceLogonMonitor.ParseLogon(Xml(4624, "3", "user", "198.51.100.10"))!.Value;
            for (int i = 0; i < 9; i++) t.Observe(failure);
            Assert.Equal(BruteForceKind.Guessing, t.Observe(failure).Kind);
            Assert.Equal(BruteForceKind.None, t.Observe(success).Kind);
        }

        [Theory]
        [InlineData(0, 100, false)]
        [InlineData(50, 50, false)]
        [InlineData(50, 51, false)]
        [InlineData(50, 1, true)]
        public void SecurityLogRecordNumberRestart_ResetsHistory(long cursor, long newest, bool expected)
            => Assert.Equal(expected, BruteForceLogonMonitor.LogRestarted(cursor, newest));
        [Theory]
        [InlineData(4625, "0xc000006a", BruteForceKind.Compromise)]
        [InlineData(4771, "0x18", BruteForceKind.Compromise)]
        [InlineData(4625, "0xc000006d", BruteForceKind.None)]
        public void DecoderToTracker_RequiresSpecificEvidence(int id, string status, BruteForceKind expected)
        {
            var tracker = new BruteForceTracker();
            var xml = Xml(id, "3", "USER", "::ffff:cb00:7105").Replace("</EventData>",
                $"<Data Name='Status'>{status}</Data></EventData>");
            var failure = BruteForceLogonMonitor.ParseLogon(xml)!.Value;
            for (int i = 0; i < 5; i++) tracker.Observe(failure);
            var success = BruteForceLogonMonitor.ParseLogon(Xml(4624, "3", "user", "203.0.113.5"))!.Value;
            Assert.Equal(expected, tracker.Observe(success).Kind);
        }
        // ---- Security event decoder ----
        private static string Xml(int id, string logonType, string account, string ip, bool kerberos = false)
        {
            var type = kerberos ? "" : $"<Data Name='LogonType'>{logonType}</Data>";
            return "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>" + id +
                   "</EventID><TimeCreated SystemTime='2026-01-01T12:00:00.000Z'/></System><EventData>" + type +
                   $"<Data Name='TargetUserName'>{account}</Data><Data Name='IpAddress'>{ip}</Data></EventData></Event>";
        }
        [Theory]
        [InlineData(4625, "3")]
        [InlineData(4625, "10")]
        [InlineData(4625, "8")]
        [InlineData(4624, "3")]
        public void RemoteLogonEvents_AreDecoded(int id, string type)
        {
            var obs = BruteForceLogonMonitor.ParseLogon(Xml(id, type, "admin", "::ffff:203.0.113.5"));
            Assert.NotNull(obs);
            Assert.Equal("203.0.113.5", obs!.Value.Source);
            Assert.Equal(id == 4624, obs.Value.Success);
        }
        [Fact]
        public void KerberosPreAuthFailure_IsDecodedWithoutLogonType()
        {
            var obs = BruteForceLogonMonitor.ParseLogon(Xml(4771, "", "admin", "::ffff:203.0.113.5", kerberos: true));
            Assert.NotNull(obs);
            Assert.False(obs!.Value.Success);
        }
        [Theory]
        [InlineData(4625, "2", "admin", "203.0.113.5")]   // interactive at the keyboard
        [InlineData(4625, "5", "admin", "203.0.113.5")]   // service
        [InlineData(4625, "3", "WORKSTATION$", "203.0.113.5")] // machine account
        [InlineData(4625, "3", "admin", "-")]             // no source
        [InlineData(4625, "3", "admin", "127.0.0.1")]     // loopback
        [InlineData(4634, "3", "admin", "203.0.113.5")]   // logoff
        public void NonRemoteUserLogons_AreIgnored(int id, string type, string account, string ip)
            => Assert.Null(BruteForceLogonMonitor.ParseLogon(Xml(id, type, account, ip)));
        [Fact]
        public void MalformedOrDtdXml_IsRejectedWithoutResolvingEntities()
        {
            Assert.ThrowsAny<Exception>(() => BruteForceLogonMonitor.ParseLogon("<!DOCTYPE x [<!ENTITY a SYSTEM 'file:///c:/windows/win.ini'>]><Event>&a;</Event>"));
        }
        // ---- outbound connection churn ----
        private static IEnumerable<FanOutSample> Burst(int pid, string remote, int port, int firstLocal, int open)
            => Enumerable.Range(0, open).Select(i => new FanOutSample(pid, remote, port, firstLocal + i, active: true));
        [Fact]
        public void ParallelNewConnectionsToOnePort_IsReported()
        {
            var t = new ConnectionFanOutTracker();
            var found = new List<FanOutVerdict>();
            for (int poll = 0; poll < 10; poll++)
                found.AddRange(t.Observe(Burst(900, "203.0.113.50", 22, 40000 + poll * 16, 16), T0.AddSeconds(poll * 2)));
            Assert.Single(found);
            Assert.Equal(900, found[0].Pid);
            Assert.Equal(22, found[0].RemotePort);
            Assert.True(found[0].PeakConcurrent >= 8);
        }
        [Fact]
        public void FewLongLivedConnections_AreNotReported()
        {
            var t = new ConnectionFanOutTracker();
            for (int poll = 0; poll < 15; poll++)
                Assert.Empty(t.Observe(Burst(901, "203.0.113.51", 22, 50000, 3), T0.AddSeconds(poll * 2)));
        }
        [Fact]
        public void PooledClient_ManyOpenButStablePorts_IsNotReported()
        {
            var t = new ConnectionFanOutTracker();
            for (int poll = 0; poll < 15; poll++)
                Assert.Empty(t.Observe(Burst(902, "203.0.113.52", 445, 51000, 20), T0.AddSeconds(poll * 2)));
        }
        [Fact]
        public void SequentialChurnWithoutParallelism_IsNotReported()
        {
            var t = new ConnectionFanOutTracker();
            for (int poll = 0; poll < 60; poll++)
                Assert.Empty(t.Observe(Burst(903, "203.0.113.53", 22, 52000 + poll, 1), T0.AddSeconds(poll)));
        }
        [Fact]
        public void ChurnToDifferentRemotes_IsNotSummed()
        {
            var t = new ConnectionFanOutTracker();
            for (int poll = 0; poll < 12; poll++)
            {
                var snap = Enumerable.Range(0, 16).Select(i => new FanOutSample(904, "198.51.100." + (i + 1), 22, 53000 + poll * 16 + i, true));
                Assert.Empty(t.Observe(snap, T0.AddSeconds(poll * 2)));
            }
        }
        [Fact]
        public void Reported_OnlyOncePerCooldown()
        {
            var t = new ConnectionFanOutTracker();
            int reports = 0;
            for (int poll = 0; poll < 40; poll++)
                reports += t.Observe(Burst(905, "203.0.113.54", 3389, 41000 + poll * 16, 16), T0.AddSeconds(poll * 2)).Count;
            Assert.Equal(1, reports);
        }
        [Fact]
        public void TrackedKeys_AreBounded()
        {
            var t = new ConnectionFanOutTracker();
            for (int i = 0; i < ConnectionFanOutTracker.MaxKeys + 300; i++)
                t.Observe(new[] { new FanOutSample(100 + i, "203.0.113.1", 22, 40000, true) }, T0.AddMilliseconds(i));
            Assert.True(t.TrackedKeys <= ConnectionFanOutTracker.MaxKeys);
        }
    }
}
