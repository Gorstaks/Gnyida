using System;
using Gnyida.Core;
using Xunit;

namespace Gnyida.Tests
{
    /// <summary>
    /// Credential Store Guard: store-owner mapping, reader classification (a file name alone never proves
    /// ownership), and the SensitiveStoreReadRule contract that ownership is attribution only.
    /// </summary>
    public class CredentialStoreOwnershipTests
    {
        private static readonly string[] Roots = { @"C:\Program Files", @"C:\Program Files (x86)" };
        private static bool Signed(string _) => true;
        private static bool Unsigned(string _) => false;
        private static bool MustNotCheckSignature(string path) => throw new InvalidOperationException("signature checked for " + path);

        private const string ChromeCookies = @"C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies";
        private const string ChromeLocalApp = @"C:\Users\a\AppData\Local\Google\Chrome\Application\chrome.exe";
        private const string ChromeProgramFiles = @"C:\Program Files\Google\Chrome\Application\chrome.exe";

        private static CredentialStoreOwners.StoreOwner Owner(string storePath)
        {
            var owner = CredentialStoreOwners.FindOwner(storePath);
            Assert.NotNull(owner);
            return owner!;
        }

        [Theory]
        [InlineData(ChromeCookies, "Chrome")]
        [InlineData(@"C:\Users\a\AppData\Local\Microsoft\Edge\User Data\Profile 1\Network\Cookies", "Edge")]
        [InlineData(@"C:\Users\a\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Cookies", "Brave")]
        [InlineData(@"C:\Users\a\AppData\Local\Vivaldi\User Data\Default\Cookies", "Vivaldi")]
        [InlineData(@"C:\Users\a\AppData\Roaming\Opera Software\Opera Stable\Network\Cookies", "Opera")]
        [InlineData(@"C:\Users\a\AppData\Roaming\Mozilla\Firefox\Profiles\x.default\cookies.sqlite", "Firefox")]
        [InlineData(@"C:\Users\a\AppData\Local\SomeApp\EBWebView\Default\Network\Cookies", "WebView2")]
        [InlineData("c:/users/a/appdata/local/google/chrome/user data/default/network/cookies", "Chrome")]
        public void StoresMapToTheirOwningBrowser(string storePath, string expected)
            => Assert.Equal(expected, Owner(storePath).Name);

        [Theory]
        [InlineData(@"C:\Users\a\.aws\credentials")]
        [InlineData(@"C:\Users\a\.ssh\id_ed25519")]
        [InlineData(@"C:\Temp\Cookies")]
        [InlineData("")]
        [InlineData(null)]
        public void StoresWithoutABrowserOwnerHaveNoOwner(string? storePath)
            => Assert.Null(CredentialStoreOwners.FindOwner(storePath));

        [Theory]
        [InlineData(ChromeProgramFiles)]
        [InlineData(@"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe")]
        [InlineData(@"C:\PROGRAM FILES\Google\Chrome\Application\CHROME.EXE")]
        [InlineData(@"\\?\C:\Program Files\Google\Chrome\Application\chrome.exe")]
        public void OwnerInProgramFilesIsOwnerWithoutASignatureCheck(string image)
            => Assert.Equal(CredentialStoreOwnership.Owner,
                CredentialStoreOwners.Classify(Owner(ChromeCookies), image, MustNotCheckSignature, Roots));

        [Fact]
        public void PerUserInstallIsOwnerOnlyWithAValidSignature()
        {
            var chrome = Owner(ChromeCookies);
            Assert.Equal(CredentialStoreOwnership.Owner, CredentialStoreOwners.Classify(chrome, ChromeLocalApp, Signed, Roots));
            Assert.Equal(CredentialStoreOwnership.Foreign, CredentialStoreOwners.Classify(chrome, ChromeLocalApp, Unsigned, Roots));
        }

        [Fact]
        public void FailingSignatureCheckIsForeign()
            => Assert.Equal(CredentialStoreOwnership.Foreign,
                CredentialStoreOwners.Classify(Owner(ChromeCookies), ChromeLocalApp, MustNotCheckSignature, Roots));

        [Theory]
        [InlineData(@"C:\Users\a\AppData\Local\Temp\chrome.exe")]   // owner name, user-writable folder
        [InlineData(@"C:\Users\a\Downloads\chrome.exe")]
        [InlineData(@"C:\Program FilesEvil\Google\Chrome\Application\chrome.exe")] // prefix without a boundary
        [InlineData(@"C:\Users\a\AppData\Local\Temp\tool.exe")]
        [InlineData(@"C:\Program Files\Mozilla Firefox\firefox.exe")] // a browser, but not this store's owner
        public void AnyOtherReaderIsForeignEvenWhenSigned(string image)
            => Assert.Equal(CredentialStoreOwnership.Foreign,
                CredentialStoreOwners.Classify(Owner(ChromeCookies), image, Signed, Roots));

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("   ")]
        [InlineData("chrome.exe")]
        [InlineData("<>|bad?path")]
        public void UnresolvableImageIsUnknown(string? image)
            => Assert.Equal(CredentialStoreOwnership.Unknown,
                CredentialStoreOwners.Classify(Owner(ChromeCookies), image, Signed, Roots));

        // ---- SensitiveStoreReadRule: ownership is attribution only ----

        private static readonly long Birth = DateTime.UtcNow.AddMinutes(-1).ToFileTimeUtc();

        private static DetectionEvent Read(SensitiveStoreReadRule rule, string path = ChromeCookies)
        {
            var detection = rule.Evaluate(new FusedTelemetryContext
            {
                TriggeringEvent = new FileActivityTelemetry
                {
                    ProcessId = 4242, ProcessName = "reader.exe", FilePath = path,
                    OperationType = "READ", Timestamp = DateTime.UtcNow
                }
            });
            Assert.NotNull(detection);
            return detection!;
        }

        private static void AssertObserveOnlyAndCorrelatable(DetectionEvent d)
        {
            Assert.Equal("Sensitive File Access: ETW Credential Store Read", d.RuleName);
            Assert.Equal("true", d.Metadata["SensitiveFileAccess"]);
            Assert.Equal("KernelFileRead", d.Metadata["AccessSource"]);
            ResponsePolicy.ApplyTierLaw(d);
            Assert.Equal(DetectionTier.Tier2Indicator, d.Tier);
            Assert.Equal(ResponseAction.LogOnly, d.AuthorizedResponse);
            Assert.Null(d.Family);
            Assert.False(d.KillAuthorized);
            // The infostealer chains must still see the read.
            Assert.False(ResponsePolicy.IsWeakObserveSeed(d));
            Assert.False(ResponsePolicy.IsNonCorrelatingObserveNoise(d));
        }

        [Fact]
        public void ForeignReaderIsTaggedButStaysObserveOnly()
        {
            var image = @"C:\Users\a\AppData\Local\Temp\tool.exe";
            var d = Read(new SensitiveStoreReadRule(_ => Birth, _ => image, Signed, Roots));
            Assert.Equal("Foreign", d.Metadata["Ownership"]);
            Assert.Equal("Chrome", d.Metadata["StoreOwner"]);
            Assert.Equal(image, d.Metadata["ImagePath"]);
            Assert.Contains("foreign reader", d.Evidence);
            AssertObserveOnlyAndCorrelatable(d);
        }

        [Fact]
        public void OwningBrowserIsTaggedOwner()
        {
            var d = Read(new SensitiveStoreReadRule(_ => Birth, _ => ChromeProgramFiles, MustNotCheckSignature, Roots));
            Assert.Equal("Owner", d.Metadata["Ownership"]);
            Assert.Equal("Chrome", d.Metadata["StoreOwner"]);
            AssertObserveOnlyAndCorrelatable(d);
        }

        [Fact]
        public void UnpinnedLifetimeIsUnknownAndNeverLooksUpTheImage()
        {
            var d = Read(new SensitiveStoreReadRule(_ => 0, _ => throw new InvalidOperationException("looked up"), Signed, Roots));
            Assert.Equal("Unknown", d.Metadata["Ownership"]);
            Assert.False(d.Metadata.ContainsKey("ImagePath"));
            AssertObserveOnlyAndCorrelatable(d);
        }

        [Fact]
        public void PidReusedDuringTheLookupIsUnknown()
        {
            int calls = 0;
            var d = Read(new SensitiveStoreReadRule(_ => ++calls == 1 ? Birth : Birth + 1, _ => ChromeProgramFiles, Signed, Roots));
            Assert.Equal("Unknown", d.Metadata["Ownership"]);
            Assert.False(d.Metadata.ContainsKey("ImagePath"));
        }

        [Fact]
        public void StoreWithoutABrowserOwnerIsUnknown()
        {
            var d = Read(new SensitiveStoreReadRule(_ => Birth, _ => ChromeProgramFiles, Signed, Roots), @"C:\Users\a\.aws\credentials");
            Assert.Equal("Unknown", d.Metadata["Ownership"]);
            Assert.False(d.Metadata.ContainsKey("StoreOwner"));
            AssertObserveOnlyAndCorrelatable(d);
        }
    }
}
