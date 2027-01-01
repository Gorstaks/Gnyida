using System;
using System.IO;
using Gnyida.Core;
using Xunit;

namespace Gnyida.Tests
{
    /// <summary>
    /// 3.9.8: exact-hash exception for KVRT's bundled dbghelp.dll, script-block text no longer
    /// carries LSASS kill authority, and the report OS-version formatter.
    /// </summary>
    public class ApprovedModulesAndScriptTextTests
    {
        private const string KvrtDbghelpSha256 = "C06430B8CB025BE506BE50A756488E1BCC3827C4F45158D93E4E3EEB98CE1E4F";

        private static void DeleteFixture(string dir)
        {
            // A scanner can still have the fixture open after the assertions.
            for (int attempt = 0; ; attempt++)
            {
                try { Directory.Delete(dir, true); break; }
                catch (IOException ex) when (attempt < 5 && (ex.HResult & 0xffff) == 32)
                {
                    System.Threading.Thread.Sleep(50 * (attempt + 1));
                }
            }
        }

        [Fact]
        public void ApprovedHash_MatchesOnlyTheExactNameAndContent()
        {
            Assert.True(ApprovedBundledModules.IsApprovedHash("dbghelp.dll", KvrtDbghelpSha256));
            Assert.True(ApprovedBundledModules.IsApprovedHash("DBGHELP.DLL", KvrtDbghelpSha256.ToLowerInvariant()));
            Assert.False(ApprovedBundledModules.IsApprovedHash("version.dll", KvrtDbghelpSha256));
            Assert.False(ApprovedBundledModules.IsApprovedHash("dbghelp.dll", new string('0', 64)));
        }

        [Fact]
        public void UnknownContentUnderApprovedName_IsStillAPlant_EvenWhenTheSignerCheckSaysYes()
        {
            var dir = Path.Combine(Path.GetTempPath(), "{" + Guid.NewGuid() + "}");
            Directory.CreateDirectory(dir);
            var dll = Path.Combine(dir, "dbghelp.dll");
            try
            {
                File.WriteAllBytes(dll, new byte[] { 0x4D, 0x5A, 1, 2, 3, 4 });

                // A signer check that approves everything must not rescue a hash mismatch.
                Assert.False(ApprovedBundledModules.IsApproved(dll, _ => true));
                Assert.True(DllUnloadEngine.IsHijackPlantPath(dll));

                var verdict = ModuleIdentity.Evaluate(Path.Combine(dir, "tool.exe"), dll, _ => true);
                Assert.False(verdict.Allowed);
            }
            finally
            {
                DeleteFixture(dir);
            }
        }

        [Fact]
        public void ApprovedCheck_FailsClosed_WhileTheFileIsOpenForWriting()
        {
            var dll = Path.Combine(Path.GetTempPath(), "gny_" + Guid.NewGuid().ToString("N"), "dbghelp.dll");
            Directory.CreateDirectory(Path.GetDirectoryName(dll)!);
            try
            {
                using (var writer = new FileStream(dll, FileMode.Create, FileAccess.Write, FileShare.Read))
                {
                    writer.WriteByte(0x4D);
                    Assert.False(ApprovedBundledModules.IsApproved(dll, _ => true));
                }
            }
            finally { DeleteFixture(Path.GetDirectoryName(dll)!); }
        }

        [Fact]
        public void LsassKeywordsInScriptBlockText_AreObserveOnly_AfterTierLaw()
        {
            var pt = new ProcessTelemetry
            {
                ProcessId = 4242, ProcessName = "powershell",
                CommandLine = "function Test-CredentialAccess { return @{ evidence = 'minidump via comsvcs.dll'; target = 'lsass' } }",
                IsScriptBlockText = true
            };

            var ev = new LsassAccessRule().Evaluate(new FusedTelemetryContext { TriggeringEvent = pt, ProcessId = pt.ProcessId });
            Assert.NotNull(ev);
            ResponsePolicy.ApplyTierLaw(ev!);

            Assert.Equal(DetectionTier.Tier2Indicator, ev!.Tier);
            Assert.Equal(ResponseAction.LogOnly, ev.AuthorizedResponse);
            Assert.Null(ev.Family);
        }

        [Fact]
        public void LsassDumpInARealProcessCommandLine_KeepsKillAuthority()
        {
            var pt = new ProcessTelemetry
            {
                ProcessId = 4343, ProcessName = "rundll32",
                CommandLine = @"rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 688 C:\temp\lsass.dmp full"
            };

            var ev = new LsassAccessRule().Evaluate(new FusedTelemetryContext { TriggeringEvent = pt, ProcessId = pt.ProcessId });
            Assert.NotNull(ev);
            ResponsePolicy.ApplyTierLaw(ev!);

            Assert.Equal(DetectionTier.Tier1Behavioral, ev!.Tier);
            Assert.Equal(ResponseAction.KillProcessTree, ev.AuthorizedResponse);
        }

        [Theory]
        [InlineData("Windows 10 Pro", "25H2", "26100", 9549, "Windows 11 Pro 25H2 (build 26100.9549)")]
        [InlineData("Windows 10 Pro", "22H2", "19045", 6456, "Windows 10 Pro 22H2 (build 19045.6456)")]
        [InlineData("Windows 10 Enterprise", "", "26100", 0, "Windows 11 Enterprise (build 26100)")]
        public void OsVersion_UsesTheRealBuild(string product, string display, string build, int ubr, string expected)
            => Assert.Equal(expected, OsVersionInfo.Format(product, display, build, ubr));
    }
}
