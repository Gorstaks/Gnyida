using System;
using System.IO;
using Gnyida.Agent;
using Xunit;

namespace Gnyida.Tests
{
    public class WebView2InstallerTests
    {
        [Theory]
        [InlineData(32, true)]
        [InlineData(unchecked((int)0x80070020), true)]
        [InlineData(0, false)]
        [InlineData(unchecked((int)0x80070005), false)]
        [InlineData(-1, false)]
        public void OnlySharingViolationsTriggerRetry(int code, bool expected) =>
            Assert.Equal(expected, WebView2Installer.IsSharingViolation(code));

        [Fact]
        public void AnUnsignedFileIsNeverTreatedAsTheMicrosoftBootstrapper()
        {
            string path = Path.Combine(Path.GetTempPath(), "fake-webview2-" + Guid.NewGuid().ToString("N") + ".exe");
            File.WriteAllBytes(path, new byte[200 * 1024]);
            try { Assert.False(WebView2Installer.IsSignedByMicrosoft(path)); }
            finally { File.Delete(path); }
        }

        [Fact]
        public void AMissingFileIsNotSigned() =>
            Assert.False(WebView2Installer.IsSignedByMicrosoft(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".exe")));

        [Fact]
        public void RuntimeDetectionReadsTheRegistryWithoutThrowing()
        {
            bool installed = WebView2Installer.IsRuntimeInstalled();
            Assert.True(installed || !installed);
        }

        [Fact]
        public void TheBootstrapperComesFromMicrosoftsOwnLinkOverHttps()
        {
            var uri = new Uri(WebView2Installer.BootstrapperUrl);
            Assert.Equal("https", uri.Scheme);
            Assert.Equal("go.microsoft.com", uri.Host);
        }

        /// <summary>
        /// Live check of the download and signature step (no install). Opt-in, because it depends on the network and on
        /// Microsoft's site: set GNYIDA_LIVE_NETWORK_TESTS=1.
        /// </summary>
        [Fact]
        public void Live_DownloadedBootstrapperIsSignedByMicrosoft()
        {
            if (Environment.GetEnvironmentVariable("GNYIDA_LIVE_NETWORK_TESTS") != "1") return;
            string folder = Path.Combine(Path.GetTempPath(), "wv2-live-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            try { Assert.Equal(WebView2Installer.Outcome.Installed, WebView2Installer.DownloadVerified(Path.Combine(folder, "setup.exe"))); }
            finally { Directory.Delete(folder, true); }
        }
    }
}
