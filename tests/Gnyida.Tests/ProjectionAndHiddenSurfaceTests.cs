using System;
using System.Collections.Generic;
using System.Threading;
using Gnyida.Core;
using Xunit;
namespace Gnyida.Tests
{
    /// <summary>
    /// Cast firewall rules stay single across restarts; PE payloads in page-file-backed section views are
    /// found; hidden desktops and Windows projection states are reported (all Tier2/LogOnly).
    /// </summary>
    public class ProjectionAndHiddenSurfaceTests
    {
        // ---- Cast Device Guard: one rule per direction ----

        [Fact]
        public void CastRule_SingleMatchingRule_IsCurrent()
        {
            Assert.True(CastDeviceGuard.CastBlockRuleIsCurrent(1, true, 0, 2, 2, "192.168.1.100/255.255.255.255", "192.168.1.100"));
            Assert.True(CastDeviceGuard.CastBlockRuleIsCurrent(1, true, 0, 1, 1, "192.168.1.100", "192.168.1.100"));
        }

        [Theory]
        [InlineData(0, true, 0, 2, "192.168.1.100/255.255.255.255")]  // missing
        [InlineData(5, true, 0, 2, "192.168.1.100/255.255.255.255")]  // the duplicates seen on a real install
        [InlineData(1, false, 0, 2, "192.168.1.100/255.255.255.255")] // disabled
        [InlineData(1, true, 1, 2, "192.168.1.100/255.255.255.255")]  // allow instead of block
        [InlineData(1, true, 0, 1, "192.168.1.100/255.255.255.255")]  // wrong direction
        [InlineData(1, true, 0, 2, "192.168.1.101/255.255.255.255")]  // other address
        [InlineData(1, true, 0, 2, "192.168.1.100,10.0.0.1")]         // widened scope
        [InlineData(1, true, 0, 2, "*")]
        [InlineData(1, true, 0, 2, null)]
        public void CastRule_AnyOtherState_IsRebuilt(int count, bool enabled, int action, int direction, string? remote)
        {
            Assert.False(CastDeviceGuard.CastBlockRuleIsCurrent(count, enabled, action, direction, 2, remote, "192.168.1.100"));
        }

        // ---- Section-view payloads ----

        private static NativeProcessMemory.MEMORY_BASIC_INFORMATION Region(long start, long allocation, uint protection, uint type) => new()
        {
            BaseAddress = new IntPtr(start), AllocationBase = new IntPtr(allocation),
            RegionSize = new IntPtr(4096), State = NativeProcessMemory.MEM_COMMIT, Type = type, Protect = protection
        };

        private static IReadOnlyList<UnbackedPeScanner.Payload> ScanMapped(uint protection, bool fileBacked,
            bool passBackingCheck = true, byte[]? header = null)
        {
            var map = new Dictionary<ulong, NativeProcessMemory.MEMORY_BASIC_INFORMATION>
            {
                [4096] = Region(4096, 4096, 0x02, NativeProcessMemory.TypeMapped),
                [8192] = Region(8192, 4096, protection, NativeProcessMemory.TypeMapped),
            };
            var hdr = header ?? LoaderPayloadCoverageTests.Header();
            return UnbackedPeScanner.Scan(a => map.TryGetValue(a, out var v) ? v : (NativeProcessMemory.MEMORY_BASIC_INFORMATION?)null,
                _ => hdr, CancellationToken.None, 4096,
                passBackingCheck ? (Func<ulong, bool>)(_ => fileBacked) : null);
        }

        [Theory]
        [InlineData(0x10u)]
        [InlineData(0x20u)]
        [InlineData(0x40u)]
        public void PeInPagefileBackedExecutableView_IsSectionPayload(uint protection)
        {
            var payload = Assert.Single(ScanMapped(protection, fileBacked: false));
            Assert.True(payload.SectionView);
            Assert.Equal(4096ul, payload.Allocation);
            Assert.Equal(8192ul, payload.ExecutablePage);
        }

        [Fact]
        public void FileBackedView_IsNotInspected()
            => Assert.Empty(ScanMapped(0x20, fileBacked: true));

        [Fact]
        public void WithoutBackingCheck_MappedViewsStayOutOfScope()
            => Assert.Empty(ScanMapped(0x20, fileBacked: false, passBackingCheck: false));

        [Fact]
        public void NonExecutableOrJitShapedView_IsNotEvidence()
        {
            Assert.Empty(ScanMapped(0x04, fileBacked: false));                       // data view
            var noPe = LoaderPayloadCoverageTests.Header(); noPe[128] = 0;           // MZ only, no PE signature
            Assert.Empty(ScanMapped(0x20, fileBacked: false, header: noPe));
            Assert.Empty(ScanMapped(0x20, fileBacked: false, header: new byte[4096])); // double-mapped JIT code
        }

        [Fact]
        public void PrivatePayloads_AreNotMarkedAsSectionViews()
        {
            var map = new Dictionary<ulong, NativeProcessMemory.MEMORY_BASIC_INFORMATION>
            {
                [4096] = Region(4096, 4096, 0x02, NativeProcessMemory.TypePrivate),
                [8192] = Region(8192, 4096, 0x20, NativeProcessMemory.TypePrivate),
            };
            var payload = Assert.Single(UnbackedPeScanner.Scan(a => map.TryGetValue(a, out var v) ? v : (NativeProcessMemory.MEMORY_BASIC_INFORMATION?)null,
                _ => LoaderPayloadCoverageTests.Header(), CancellationToken.None, 4096, _ => false));
            Assert.False(payload.SectionView);
        }

        [Fact]
        public void SectionViewObservation_IsTier2_AndDoesNotClaimPrivateSource()
        {
            var d = EtwThreatIntelMonitor.CreateSectionViewPayloadObservation(4242, "notepad", @"C:\Windows\System32\notepad.exe",
                133000000000000000, new[] { new UnbackedPeScanner.Payload(0x10000, 0x11000, 0x20, sectionView: true) }, DateTime.UtcNow);
            Assert.Equal("Memory Payload: Executable PE in Section View", d.RuleName);
            Assert.Equal(DetectionTier.Tier2Indicator, d.Tier);
            Assert.Equal(ResponseAction.LogOnly, d.AuthorizedResponse);
            Assert.Equal("PagefileBackedSectionView", d.Metadata["PayloadEvidenceSource"]);
            Assert.Equal("0x10000", d.Metadata["PayloadAllocations"]);
        }

        // ---- Hidden desktop ----

        [Theory]
        [InlineData("Default", true)]
        [InlineData("winlogon", true)]
        [InlineData("Disconnect", true)]
        [InlineData("Screen-saver", true)]
        [InlineData("hiddendesktop", false)]
        [InlineData("Sysinternals Desktop 1", false)] // names are never an allowlist
        [InlineData("", false)]
        [InlineData(null, false)]
        public void StandardDesktops(string? name, bool standard)
            => Assert.Equal(standard, HiddenDesktopMonitor.IsStandardDesktop(name));

        [Fact]
        public void HiddenDesktopWithBrowser_ScoresHigh_AndNamesTheBrowser()
        {
            var d = HiddenDesktopMonitor.BuildDetection("WinSta0", "hvnc_7f3a",
                new List<(int, string)> { (900, "conhost"), (1234, "chrome") });
            Assert.Equal("Hidden Desktop: Extra Desktop in User Session", d.RuleName);
            Assert.Equal(0.85, d.Confidence);
            Assert.Equal(1234, d.ProcessId);
            Assert.Equal("chrome", d.ProcessName);
            Assert.Contains(@"WinSta0\hvnc_7f3a", d.Evidence);
            Assert.Equal("conhost:900,chrome:1234", d.Metadata["Owners"]);
            Assert.Equal(DetectionTier.Tier2Indicator, d.Tier);
            Assert.Equal(ResponseAction.LogOnly, d.AuthorizedResponse);
        }

        [Fact]
        public void HiddenDesktopWithoutWindows_IsLowConfidence()
        {
            var d = HiddenDesktopMonitor.BuildDetection("WinSta0", "Desk2", new List<(int, string)>());
            Assert.Equal(0.45, d.Confidence);
            Assert.Equal(0, d.ProcessId);
            Assert.Contains("no windows on it", d.Evidence);
            Assert.False(d.Metadata.ContainsKey("Owners"));
        }

        [Fact]
        public void HiddenDesktop_OwnerListIsBounded()
        {
            var owners = new List<(int, string)>();
            for (int i = 1; i <= 40; i++) owners.Add((i, "proc" + i));
            var d = HiddenDesktopMonitor.BuildDetection("WinSta0", "Desk2", owners);
            Assert.Equal(0.60, d.Confidence);
            Assert.Equal("40", d.Metadata["OwnerCount"]);
            Assert.Contains("and 24 more", d.Evidence);
        }

        // ---- Windows projection ----

        [Theory]
        [InlineData(7236, true)]
        [InlineData(7250, true)]
        [InlineData(8009, false)]
        [InlineData(443, false)]
        public void ProjectionPorts(int port, bool expected)
            => Assert.Equal(expected, WindowsProjectionMonitor.IsProjectionPort(port));

        [Theory]
        [InlineData("Microsoft Wi-Fi Direct Virtual Adapter #2", true)]
        [InlineData("microsoft wi-fi direct virtual adapter", true)]
        [InlineData("Realtek(R) PCI(e) Ethernet Controller", false)]
        [InlineData(null, false)]
        public void WifiDirectAdapter(string? description, bool expected)
            => Assert.Equal(expected, WindowsProjectionMonitor.IsWifiDirectAdapter(description));

        [Fact]
        public void Projection_OnlyNewStatesAreReported_Once()
        {
            var listener = new WindowsProjectionMonitor.Finding(WindowsProjectionMonitor.FindingKind.ProjectionListener,
                "listen:7236:500", "TCP 7236 listening", 500, "svchost");
            var adapter = new WindowsProjectionMonitor.Finding(WindowsProjectionMonitor.FindingKind.WifiDirectAdapter,
                "adapter:{x}", "Wi-Fi Direct adapter up");
            var previous = new HashSet<string> { "adapter:{x}" };
            var fresh = WindowsProjectionMonitor.NewSince(previous, new[] { listener, adapter, listener });
            var only = Assert.Single(fresh);
            Assert.Equal("listen:7236:500", only.Key);
        }

        [Fact]
        public void Projection_ListenerReport_IsTier2_WithOwner()
        {
            var f = new WindowsProjectionMonitor.Finding(WindowsProjectionMonitor.FindingKind.ProjectionListener,
                "listen:7250:500", "TCP 7250 listening, owned by 'svchost' (PID 500)", 500, "svchost");
            var d = WindowsProjectionMonitor.BuildDetection(f, presentAtStartup: false);
            Assert.Equal("Projection: PC Accepting Screen Projection", d.RuleName);
            Assert.Equal(500, d.ProcessId);
            Assert.Equal("500", d.Metadata["OwningPid"]);
            Assert.EndsWith("(new)", d.Evidence);
            Assert.Equal(DetectionTier.Tier2Indicator, d.Tier);
            Assert.Equal(ResponseAction.LogOnly, d.AuthorizedResponse);
        }

        [Fact]
        public void Projection_ServiceAtStartup_IsMarked()
        {
            var f = new WindowsProjectionMonitor.Finding(WindowsProjectionMonitor.FindingKind.WifiDirectService,
                "service:WFDSConMgrSvc", "Service WFDSConMgrSvc is running");
            var d = WindowsProjectionMonitor.BuildDetection(f, presentAtStartup: true);
            Assert.Equal("Projection: Wi-Fi Direct Service Running", d.RuleName);
            Assert.Contains("present when Gnyida started", d.Evidence);
            Assert.Equal("unknown", d.ProcessName);
        }
    }
}
