using System.Linq;
using Gnyida.Core;
using Xunit;
namespace Gnyida.Tests
{
    /// <summary>
    /// rasdial/rasphone/mstsc starts and dial-up/VPN phonebook entries are reported (Tier2/LogOnly), and a
    /// process merely named like a VPN client no longer skips the UDP socket-explosion verdict.
    /// </summary>
    public class RemoteDialToolTests
    {
        private static DetectionEvent? Run(string name, string image, string cmd = "", bool scriptText = false)
        {
            var pt = new ProcessTelemetry
            {
                ProcessName = name, ProcessId = 4321, ImagePath = image, CommandLine = cmd,
                ParentProcessName = "cmd", ParentProcessId = 1000, IsScriptBlockText = scriptText
            };
            return new RemoteDialToolRule().Evaluate(new FusedTelemetryContext { TriggeringEvent = pt, ProcessId = pt.ProcessId });
        }

        [Theory]
        [InlineData("rasdial", @"C:\Windows\System32\rasdial.exe")]
        [InlineData("rasphone", @"C:\Windows\System32\rasphone.exe")]
        [InlineData("rasautou", @"C:\Windows\System32\rasautou.exe")]
        [InlineData("mstsc", @"C:\Windows\System32\mstsc.exe")]
        [InlineData("RASDIAL.EXE", @"C:\WINDOWS\SysWOW64\RASDIAL.EXE")]
        public void SystemCopy_IsReported_Tier2LogOnly(string name, string image)
        {
            var d = Run(name, image, image + " corpvpn user pass");
            Assert.NotNull(d);
            Assert.Equal(DetectionTier.Tier2Indicator, d!.Tier);
            Assert.Equal(ResponseAction.LogOnly, d.AuthorizedResponse);
            Assert.Equal("true", d.Metadata["SystemCopy"]);
            Assert.Equal(0.50, d.Confidence);
            Assert.Contains("PID 4321", d.Evidence);
            Assert.Equal("cmd", d.Metadata["ParentProcess"]);
        }

        [Fact]
        public void CopyOutsideSystem32_IsNamedAndScoredHigher()
        {
            var d = Run("rasdial", @"C:\Users\Admin\AppData\Local\Temp\rasdial.exe");
            Assert.NotNull(d);
            Assert.Equal("false", d!.Metadata["SystemCopy"]);
            Assert.Equal(0.70, d.Confidence);
            Assert.Contains("NON-SYSTEM path", d.Evidence);
            Assert.Equal(ResponseAction.LogOnly, d.AuthorizedResponse);
        }

        [Fact]
        public void RenamedToolIsMatchedByImageName()
        {
            // The image path names the tool even when the reported process name differs.
            var d = Run("updater", @"C:\ProgramData\x\mstsc.exe");
            Assert.NotNull(d);
            Assert.Equal("mstsc", d!.Metadata["Tool"]);
        }

        [Fact]
        public void NoPath_FallsBackToProcessName()
        {
            var d = Run("rasdial.exe", "");
            Assert.NotNull(d);
            Assert.Equal("rasdial", d!.Metadata["Tool"]);
            Assert.Equal(0.50, d.Confidence); // no path: not claimed to be a foreign copy
        }

        [Theory]
        [InlineData("notepad", @"C:\Windows\System32\notepad.exe")]
        [InlineData("rasdialer", @"C:\Tools\rasdialer.exe")]
        [InlineData("mstscax", @"C:\Windows\System32\mstscax.dll")]
        public void OtherProcesses_AreIgnored(string name, string image)
        {
            Assert.Null(Run(name, image));
        }

        [Fact]
        public void ScriptBlockTextNamingTheTool_IsIgnored()
        {
            Assert.Null(Run("powershell", @"C:\Windows\System32\rasdial.exe", "rasdial corpvpn", scriptText: true));
        }

        [Fact]
        public void NonProcessTelemetry_IsIgnored()
        {
            var ctx = new FusedTelemetryContext { TriggeringEvent = new NetworkTelemetry { ProcessName = "rasdial", ProcessId = 1 } };
            Assert.Null(new RemoteDialToolRule().Evaluate(ctx));
        }

        private const string Pbk =
            "[Office VPN]\r\n" +
            "Encoding=1\r\n" +
            "PBVersion=8\r\n" +
            "Type=2\r\n" +
            "\r\n" +
            "NETCOMPONENTS=\r\n" +
            "ms_msclient=1\r\n" +
            "\r\n" +
            "MEDIA=rastapi\r\n" +
            "Port=VPN2-0\r\n" +
            "Device=WAN Miniport (IKEv2)\r\n" +
            "\r\n" +
            "DEVICE=vpn\r\n" +
            "PhoneNumber=vpn.example.net\r\n" +
            "\r\n" +
            "; comment\r\n" +
            "[Dial home]\r\n" +
            "Type=1\r\n" +
            "PhoneNumber=5551234\r\n";

        [Fact]
        public void Phonebook_ParsesEntriesWithServerTypeAndDevice()
        {
            var entries = RasPhonebookMonitor.ParseEntries(Pbk);
            Assert.Equal(2, entries.Count);
            Assert.Equal("Office VPN", entries[0].Name);
            Assert.Equal("vpn.example.net", entries[0].Server);
            Assert.Equal("2", entries[0].Type);
            Assert.Equal("WAN Miniport (IKEv2)", entries[0].Device);
            Assert.Equal("Dial home", entries[1].Name);
            Assert.Equal("5551234", entries[1].Server);
            Assert.Equal("1", entries[1].Type);
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("Type=2\r\nPhoneNumber=1.2.3.4\r\n")] // keys before any section are not an entry
        public void Phonebook_EmptyOrSectionless_HasNoEntries(string? text)
        {
            Assert.Empty(RasPhonebookMonitor.ParseEntries(text));
        }

        [Fact]
        public void Phonebook_NewEntry_IsTier2LogOnly()
        {
            var entry = RasPhonebookMonitor.ParseEntries(Pbk).First();
            var d = RasPhonebookMonitor.BuildDetection(@"C:\ProgramData\Microsoft\Network\Connections\Pbk\rasphone.pbk", entry, presentAtStartup: false);
            Assert.Equal("Remote Access: New Dial-up/VPN Phonebook Entry", d.RuleName);
            Assert.Equal(DetectionTier.Tier2Indicator, d.Tier);
            Assert.Equal(ResponseAction.LogOnly, d.AuthorizedResponse);
            Assert.Contains("VPN entry 'Office VPN' dialing vpn.example.net", d.Evidence);
            Assert.Equal("vpn.example.net", d.Metadata["Server"]);
            Assert.Equal("WAN Miniport (IKEv2)", d.Metadata["Device"]);
        }

        [Fact]
        public void Phonebook_EntryPresentAtStartup_HasItsOwnRuleName()
        {
            var entry = RasPhonebookMonitor.ParseEntries(Pbk)[1];
            var d = RasPhonebookMonitor.BuildDetection(@"C:\x\rasphone.pbk", entry, presentAtStartup: true);
            Assert.Equal("Remote Access: Dial-up/VPN Phonebook Entry Present", d.RuleName);
            Assert.Contains("phone entry 'Dial home'", d.Evidence);
            Assert.Equal(ResponseAction.LogOnly, d.AuthorizedResponse);
        }

        [Fact]
        public void Udp_SocketExplosion_NotSkippedForVpnNameOutsideItsInstall()
        {
            var k = UserlandProtocolHeuristics.ClassifyUdpBind("rasphone", @"C:\ProgramData\x\rasphone.exe", 40000, 128);
            Assert.Equal(UserlandProtocolHeuristics.UdpVerdictKind.SocketExplosion, k);
        }
    }
}
