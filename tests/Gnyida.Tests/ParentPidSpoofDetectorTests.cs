using Xunit;
using Gnyida.Core;

namespace Gnyida.Tests
{
    public class ParentPidSpoofDetectorTests
    {
        //  ShouldDemotePpidToLogOnly 

        [Theory]
        [InlineData("conhost", @"C:\Windows\System32\conhost.exe", false)]
        [InlineData("conhost.exe", @"C:\Windows\System32\conhost.exe", false)]
        public void ShouldDemotePpidToLogOnly_ReturnsTrue_ForConhost(string name, string path, bool selfSigned)
        {
            Assert.True(ParentPidSpoofDetector.ShouldDemotePpidToLogOnly(name, path, selfSigned));
        }

        [Theory]
        [InlineData("evil.exe", @"C:\Temp\evil.exe", false)]
        public void ShouldDemotePpidToLogOnly_ReturnsFalse_ForUnknownUnsignedPath(string name, string path, bool selfSigned)
        {
            // An unsigned binary at an untrusted path (C:\Temp\) is NOT demoted - the kill stands.
            // Only signed binaries, stock console hosts, OS-critical paths, or unresolved allowlisted-dev paths are demoted.
            Assert.False(ParentPidSpoofDetector.ShouldDemotePpidToLogOnly(name, path, selfSigned));
        }

        //  IsStockWindowsConsoleHost 

        [Theory]
        [InlineData("conhost", @"C:\Windows\System32\conhost.exe")]
        [InlineData("conhost.exe", @"C:\WINDOWS\system32\conhost.exe")]
        public void IsStockWindowsConsoleHost_ReturnsTrue_ForLegitConhost(string name, string path)
        {
            Assert.True(ParentPidSpoofDetector.IsStockWindowsConsoleHost(name, path));
        }

        [Theory]
        [InlineData("conhost", @"C:\Temp\conhost.exe")]
        [InlineData("conhost", @"C:\Temp\Windows\System32\conhost.exe")]
        [InlineData("cmd", @"C:\Windows\System32\cmd.exe")]
        [InlineData("conhost.exe", @"C:\Users\Desktop\conhost.exe")]
        public void IsStockWindowsConsoleHost_ReturnsFalse_ForFakeOrOther(string name, string? path)
        {
            Assert.False(ParentPidSpoofDetector.IsStockWindowsConsoleHost(name, path));
        }

        [Fact]
        public void ShouldDemotePpidToLogOnly_NullPath_NonAllowlistedUnsigned_ReturnsFalse()
        {
            Assert.False(ParentPidSpoofDetector.ShouldDemotePpidToLogOnly("evil.exe", null, false));
        }

        [Theory]
        [InlineData("gh", null)]
        [InlineData("gh", "")]
        [InlineData("git-remote-https", null)]
        [InlineData("chrome", null)]
        public void ShouldDemotePpidToLogOnly_ReturnsFalse_ForAllowlistedNameWithUnresolvedPath(string name, string? path)
        {
            Assert.False(ParentPidSpoofDetector.ShouldDemotePpidToLogOnly(
                name, path, selfSigned: false, allowlistedDevTool: true));
        }

        [Theory]
        [InlineData("evil", null)]
        [InlineData("evil.exe", "")]
        public void ShouldDemotePpidToLogOnly_ReturnsFalse_ForNonAllowlistedUnsignedPath(string name, string? path)
        {
            Assert.False(ParentPidSpoofDetector.ShouldDemotePpidToLogOnly(
                name, path, selfSigned: false, allowlistedDevTool: false));
        }

        [Fact]
        public void ShouldDemotePpidToLogOnly_AllowlistedDevTool_ResolvedUntrustedPath_ReturnsFalse()
        {
            Assert.False(ParentPidSpoofDetector.ShouldDemotePpidToLogOnly(
                "gh", @"C:\Temp\gh.exe", selfSigned: false, allowlistedDevTool: true));
        }

        // A validly-signed real tool whose path resolved is still demoted - via the selfSigned
        // branch, not via its name. This proves the tightening does not break the legitimate
        // signed tool whose top-of-scan signed-skip raced.
        [Fact]
        public void ShouldDemotePpidToLogOnly_AllowlistedDevTool_ResolvedSignedPath_Demotes()
        {
            Assert.True(ParentPidSpoofDetector.ShouldDemotePpidToLogOnly(
                "gh", @"C:\Program Files\GitHub CLI\gh.exe", selfSigned: true, allowlistedDevTool: true));
        }

        [Fact]
        public void IsStockWindowsConsoleHost_EmptyName_ReturnsFalse()
        {
            Assert.False(ParentPidSpoofDetector.IsStockWindowsConsoleHost("", @"C:\Windows\System32\conhost.exe"));
        }
    }
}
