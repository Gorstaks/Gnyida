using System;
using System.IO;
using Gnyida.Core;
using Xunit;

namespace Gnyida.Tests
{
    /// <summary>
    /// CredentialStoreGuard: store-family classification, store-file recognition, and the accessor allowlist that
    /// separates the owning browser from a thief. Pure logic only; no event log or SACL is touched.
    /// </summary>
    public class CredentialStoreGuardTests
    {
        private static readonly string ProgramFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        private static readonly string Windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        private static readonly string ProgramData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        private const string GnyidaDir = @"C:\Program Files\Gnyida\";

        private static bool Signed(string _) => true;
        private static bool Unsigned(string _) => false;

        [Theory]
        [InlineData(@"C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies", CredentialStoreFamily.Chrome)]
        [InlineData(@"C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\Login Data", CredentialStoreFamily.Chrome)]
        [InlineData(@"C:\Users\a\AppData\Local\Google\Chrome\User Data\Local State", CredentialStoreFamily.Chrome)]
        [InlineData(@"C:\Users\a\AppData\Local\Microsoft\Edge\User Data\Profile 1\Login Data For Account", CredentialStoreFamily.Edge)]
        [InlineData(@"C:\Users\a\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Cookies", CredentialStoreFamily.Brave)]
        [InlineData(@"C:\Users\a\AppData\Local\Vivaldi\User Data\Default\Login Data", CredentialStoreFamily.Vivaldi)]
        [InlineData(@"C:\Users\a\AppData\Roaming\Mozilla\Firefox\Profiles\x.default\logins.json", CredentialStoreFamily.Firefox)]
        [InlineData(@"C:\Users\a\AppData\Roaming\Mozilla\Firefox\Profiles\x.default\key4.db", CredentialStoreFamily.Firefox)]
        [InlineData(@"C:\Users\a\AppData\Local\Ceprkac\app\EBWebView\Default\Network\Cookies", CredentialStoreFamily.WebView2)]
        [InlineData(@"C:\Users\a\AppData\Local\Ceprkac\Local State", CredentialStoreFamily.WebView2)]
        public void StoreFilesAreClassifiedByFamily(string path, CredentialStoreFamily expected)
        {
            Assert.Equal(expected, CredentialStoreGuard.ClassifyStoreFile(path));
        }

        [Theory]
        [InlineData(@"C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\History")]
        [InlineData(@"C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\Cache\data_0")]
        [InlineData(@"C:\Temp\Cookies")]
        [InlineData(@"C:\Users\a\AppData\Roaming\Mozilla\Firefox\Profiles\x.default\places.sqlite")]
        [InlineData(@"C:\Users\a\Documents\logins.json")]
        [InlineData("")]
        public void OtherFilesAreNotStores(string path)
        {
            Assert.Null(CredentialStoreGuard.ClassifyStoreFile(path));
        }

        [Fact]
        public void NullPathIsNotAStore() => Assert.Null(CredentialStoreGuard.ClassifyStoreFile(null));

        [Fact]
        public void OwningBrowserInProgramFilesIsAllowedWithoutSignatureCheck()
        {
            var chrome = Path.Combine(ProgramFiles, "Google", "Chrome", "Application", "chrome.exe");
            Assert.True(CredentialStoreGuard.IsAllowedAccessor(CredentialStoreFamily.Chrome, chrome, Unsigned, GnyidaDir));
        }

        [Fact]
        public void BrowserNamedImageInAWritableFolderIsNotAllowedEvenWhenSigned()
        {
            // A file name alone never authorizes an accessor: chrome.exe dropped in Temp is a thief.
            Assert.False(CredentialStoreGuard.IsAllowedAccessor(
                CredentialStoreFamily.Chrome, @"C:\Users\a\AppData\Local\Temp\chrome.exe", Signed, GnyidaDir));
            Assert.False(CredentialStoreGuard.IsAllowedAccessor(
                CredentialStoreFamily.Chrome, @"C:\Users\a\Downloads\chrome.exe", Unsigned, GnyidaDir));
        }

        [Fact]
        public void PerUserBrowserInstallNeedsAValidSignature()
        {
            const string path = @"C:\Users\a\AppData\Local\Google\Chrome\Application\chrome.exe";
            Assert.True(CredentialStoreGuard.IsAllowedAccessor(CredentialStoreFamily.Chrome, path, Signed, GnyidaDir));
            Assert.False(CredentialStoreGuard.IsAllowedAccessor(CredentialStoreFamily.Chrome, path, Unsigned, GnyidaDir));
        }

        [Fact]
        public void BrowserIsOnlyAllowedForItsOwnStores()
        {
            var chrome = Path.Combine(ProgramFiles, "Google", "Chrome", "Application", "chrome.exe");
            Assert.False(CredentialStoreGuard.IsAllowedAccessor(CredentialStoreFamily.Firefox, chrome, Signed, GnyidaDir));
            Assert.False(CredentialStoreGuard.IsAllowedAccessor(CredentialStoreFamily.Edge, chrome, Signed, GnyidaDir));
        }

        [Fact]
        public void ProgramFilesPrefixWithoutSeparatorIsNotTrusted()
        {
            Assert.False(CredentialStoreGuard.IsAllowedAccessor(
                CredentialStoreFamily.Chrome, ProgramFiles + @"Evil\chrome.exe", Signed, GnyidaDir));
        }

        [Fact]
        public void WebView2HostsAreAllowedForTheWebView2FamilyOnly()
        {
            var host = Path.Combine(ProgramFiles, "Ceprkac", "msedgewebview2.exe");
            Assert.True(CredentialStoreGuard.IsAllowedAccessor(CredentialStoreFamily.WebView2, host, Unsigned, GnyidaDir));
            Assert.False(CredentialStoreGuard.IsAllowedAccessor(CredentialStoreFamily.Chrome, host, Unsigned, GnyidaDir));
        }

        [Fact]
        public void SearchIndexerNeedsSystem32AndASignature()
        {
            var indexer = Path.Combine(Windows, "System32", "SearchProtocolHost.exe");
            Assert.True(CredentialStoreGuard.IsAllowedAccessor(CredentialStoreFamily.Chrome, indexer, Signed, GnyidaDir));
            Assert.False(CredentialStoreGuard.IsAllowedAccessor(CredentialStoreFamily.Chrome, indexer, Unsigned, GnyidaDir));
            Assert.False(CredentialStoreGuard.IsAllowedAccessor(
                CredentialStoreFamily.Chrome, @"C:\Users\a\AppData\Local\Temp\SearchProtocolHost.exe", Signed, GnyidaDir));
        }

        [Fact]
        public void DefenderNeedsItsPlatformFolderAndASignature()
        {
            var engine = Path.Combine(ProgramData, "Microsoft", "Windows Defender", "Platform", "4.18.1", "MsMpEng.exe");
            Assert.True(CredentialStoreGuard.IsAllowedAccessor(CredentialStoreFamily.Edge, engine, Signed, GnyidaDir));
            Assert.False(CredentialStoreGuard.IsAllowedAccessor(CredentialStoreFamily.Edge, engine, Unsigned, GnyidaDir));
            Assert.False(CredentialStoreGuard.IsAllowedAccessor(
                CredentialStoreFamily.Edge, @"C:\Users\a\AppData\Roaming\MsMpEng.exe", Signed, GnyidaDir));
        }

        [Fact]
        public void GnyidaInstallFolderIsAllowed_ButASiblingFolderIsNot()
        {
            Assert.True(CredentialStoreGuard.IsAllowedAccessor(
                CredentialStoreFamily.Chrome, @"C:\Program Files\Gnyida\Gnyida.Service.exe", Unsigned, GnyidaDir));
            Assert.False(CredentialStoreGuard.IsAllowedAccessor(
                CredentialStoreFamily.Chrome, @"C:\Program Files\GnyidaEvil\x.exe", Unsigned, GnyidaDir));
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("   ")]
        public void EmptyAccessorIsNeverAllowed(string? image)
        {
            Assert.False(CredentialStoreGuard.IsAllowedAccessor(CredentialStoreFamily.Chrome, image, Signed, GnyidaDir));
        }

        private static CredentialStoreGuard.AccessEvent Event(string objectName, string image, int pid = 4242) =>
            new CredentialStoreGuard.AccessEvent(objectName, image, pid, 0x1, "S-1-5-21-1-2-3-1001");

        private const string ChromeCookies = @"C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies";

        [Fact]
        public void ForeignReaderProducesATier1TokenTheftDetection()
        {
            var d = CredentialStoreGuard.Evaluate(Event(ChromeCookies, @"C:\Users\a\AppData\Local\Temp\steal.exe"), Unsigned, GnyidaDir);
            Assert.NotNull(d);
            Assert.Equal("Credential Store: Foreign Reader", d!.RuleName);
            Assert.Equal(DetectionTier.Tier1Behavioral, d.Tier);
            Assert.Equal(TerminalFamily.TokenTheft, d.Family);
            Assert.Equal(4242, d.ProcessId);
            Assert.Equal("steal", d.ProcessName);
            Assert.Equal("Chrome", d.Metadata["StoreFamily"]);
            Assert.Equal("TokenTheft", ResponsePolicy.ClassifyTerminalOutcome(d));
        }

        [Fact]
        public void OwningBrowserProducesNoDetection()
        {
            var chrome = Path.Combine(ProgramFiles, "Google", "Chrome", "Application", "chrome.exe");
            Assert.Null(CredentialStoreGuard.Evaluate(Event(ChromeCookies, chrome), Unsigned, GnyidaDir));
        }

        [Fact]
        public void KernelAndNonStoreEventsProduceNoDetection()
        {
            Assert.Null(CredentialStoreGuard.Evaluate(Event(ChromeCookies, "System", pid: 4), Unsigned, GnyidaDir));
            Assert.Null(CredentialStoreGuard.Evaluate(Event(@"C:\Temp\notes.txt", @"C:\Temp\steal.exe"), Unsigned, GnyidaDir));
        }

        [Fact]
        public void UnparseableImagePathFailsClosed()
        {
            var d = CredentialStoreGuard.Evaluate(Event(ChromeCookies, "<>|bad?path"), Signed, GnyidaDir);
            Assert.NotNull(d);
        }

        private static string Xml(string eventId, string objectName, string image, string pid, string mask, string objectType = "File") =>
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>" + eventId + "</EventID></System>" +
            "<EventData><Data Name='SubjectUserSid'>S-1-5-21-1-2-3-1001</Data><Data Name='ObjectType'>" + objectType + "</Data>" +
            "<Data Name='ObjectName'>" + objectName + "</Data><Data Name='ProcessId'>" + pid + "</Data>" +
            "<Data Name='ProcessName'>" + image + "</Data><Data Name='AccessMask'>" + mask + "</Data></EventData></Event>";

        [Fact]
        public void Event4663IsDecoded()
        {
            Assert.True(CredentialStoreGuard.TryParseAccessEvent(Xml("4663", ChromeCookies, @"C:\x\steal.exe", "0x1a2c", "0x1"), out var ev));
            Assert.Equal(ChromeCookies, ev.ObjectName);
            Assert.Equal(@"C:\x\steal.exe", ev.ProcessImage);
            Assert.Equal(0x1a2c, ev.ProcessId);
            Assert.Equal(1u, ev.AccessMask);
        }

        [Fact]
        public void NonReadWriteAccessIsIgnored()
        {
            // 0x80 = ReadAttributes only (a directory listing, not a read of the store).
            Assert.False(CredentialStoreGuard.TryParseAccessEvent(Xml("4663", ChromeCookies, @"C:\x\a.exe", "0x10", "0x80"), out _));
        }

        [Theory]
        [InlineData("")]
        [InlineData("not xml")]
        [InlineData("<Event/>")]
        public void MalformedEventsAreRejected(string xml)
        {
            Assert.False(CredentialStoreGuard.TryParseAccessEvent(xml, out _));
        }

        [Fact]
        public void OtherEventIdsAndObjectTypesAreRejected()
        {
            Assert.False(CredentialStoreGuard.TryParseAccessEvent(Xml("4656", ChromeCookies, @"C:\x\a.exe", "0x10", "0x1"), out _));
            Assert.False(CredentialStoreGuard.TryParseAccessEvent(Xml("4663", ChromeCookies, @"C:\x\a.exe", "0x10", "0x1", "Key"), out _));
        }

        [Fact]
        public void DtdInEventXmlIsRejected()
        {
            var xml = "<!DOCTYPE e [<!ENTITY x \"y\">]>" + Xml("4663", ChromeCookies, @"C:\x\a.exe", "0x10", "0x1");
            Assert.False(CredentialStoreGuard.TryParseAccessEvent(xml, out _));
        }
    }
}
