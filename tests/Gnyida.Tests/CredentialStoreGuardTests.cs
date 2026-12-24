using Xunit;
using Gnyida.Core;

namespace Gnyida.Tests
{
    /// <summary>
    /// Tests for CredentialStoreGuard's pure classification seams: store-family detection,
    /// store-file recognition, and the accessor allowlist that separates the owning browser
    /// from a token thief. Enforces the product contract: a foreign process reading a
    /// credential store is the TokenTheft shape; the owning browser, indexer and AV are fine.
    /// </summary>
    public class CredentialStoreGuardTests
    {
        private const string ChromeStore = @"C:\Users\Admin\AppData\Local\Google\Chrome\User Data\Default\Cookies";
        private const string EdgeStore = @"C:\Users\Admin\AppData\Local\Microsoft\Edge\User Data\Default\Login Data";
        private const string WebView2Store = @"C:\Users\Admin\AppData\Roaming\Ceprkac\WebView2UserData\EBWebView\Default\Cookies";
        private const string FirefoxStore = @"C:\Users\Admin\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default\cookies.sqlite";

        // ---- StoreFamily ---------------------------------------------------

        [Theory]
        [InlineData(ChromeStore, "chrome")]
        [InlineData(EdgeStore, "msedge")]
        [InlineData(WebView2Store, "webview2")]
        [InlineData(FirefoxStore, "firefox")]
        [InlineData(@"C:\Windows\Temp\x.bin", "other")]
        public void StoreFamily_ClassifiesKnownStores(string path, string expected)
        {
            Assert.Equal(expected, CredentialStoreGuard.StoreFamily(path));
        }

        [Fact]
        public void StoreFamily_HandlesEmptyAndNull()
        {
            Assert.Equal("other", CredentialStoreGuard.StoreFamily(""));
            Assert.Equal("other", CredentialStoreGuard.StoreFamily(null!));
        }

        // ---- IsStoreFile ---------------------------------------------------

        [Theory]
        [InlineData("Cookies", true)]
        [InlineData("cookies", true)]
        [InlineData("Login Data", true)]
        [InlineData("Local State", true)]
        [InlineData("logins.json", true)]
        [InlineData("key4.db", true)]
        [InlineData("cookies.sqlite", true)]
        [InlineData("Web Data", true)]
        [InlineData("random.txt", false)]
        [InlineData("history.db", false)]
        [InlineData("Cookies.bak", false)]
        public void IsStoreFile_MatchesOnlyCredentialStores(string name, bool expected)
        {
            Assert.Equal(expected, CredentialStoreGuard.IsStoreFile(name));
        }

        // ---- IsAllowedAccessor ----------------------------------------------

        [Theory]
        // The owning browser (and same-family siblings) may read its own store.
        [InlineData("chrome", ChromeStore, true)]
        [InlineData("chrome.exe", ChromeStore, true)]     // extension stripped by caller logic, also tolerated
        [InlineData("msedge", EdgeStore, true)]
        [InlineData("msedgewebview2", WebView2Store, true)]
        [InlineData("ceprkac", WebView2Store, true)]
        [InlineData("firefox", FirefoxStore, true)]
        // OS components that legitimately touch everything.
        [InlineData("searchindexer", ChromeStore, true)]
        [InlineData("msmpeng", WebView2Store, true)]
        [InlineData("gnyida.service", EdgeStore, true)]
        // Everything else is the token-theft shape.
        [InlineData("powershell", ChromeStore, false)]
        [InlineData("explorer", WebView2Store, false)]
        [InlineData("chrome", EdgeStore, false)]          // wrong browser family
        [InlineData("notepad", FirefoxStore, false)]
        [InlineData("", ChromeStore, false)]
        public void IsAllowedAccessor_SeparatesOwnerFromThief(string proc, string path, bool expected)
        {
            Assert.Equal(expected, CredentialStoreGuard.IsAllowedAccessor(proc, path));
        }

        [Fact]
        public void IsAllowedAccessor_NullProcess_IsDenied()
        {
            Assert.False(CredentialStoreGuard.IsAllowedAccessor(null, ChromeStore));
        }
    }
}
