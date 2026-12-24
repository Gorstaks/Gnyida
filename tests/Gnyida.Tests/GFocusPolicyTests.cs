using System;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Gnyida.Core;
using Xunit;

namespace Gnyida.Tests;

public class GFocusPolicyTests
{
    [Fact]
    public void HostedWindowDetectionRequiresTheSystemFramePath()
    {
        Assert.True(GFocusVisibility.IsSystemFrame(System.IO.Path.Combine(Environment.SystemDirectory, "ApplicationFrameHost.exe")));
        Assert.False(GFocusVisibility.IsSystemFrame(@"C:\Temp\ApplicationFrameHost.exe"));
        Assert.False(GFocusVisibility.IsSystemFrame(@"C:\Apps\ChatGPT.exe"));
    }

    [Fact]
    public void NativePolicyPreflight()
    {
        if (Environment.GetEnvironmentVariable("GNYIDA_WFP_PREFLIGHT") != "1") return;
        using var id = WindowsIdentity.GetCurrent();
        using var process = System.Diagnostics.Process.GetCurrentProcess();
        string path = process.MainModule!.FileName;
        string sid = GFocusGuard.LogonSid(id.Token);
        var addresses = new[] { IPAddress.Parse("192.0.2.1"), IPAddress.Parse("2001:db8::1") };
        var rules = GFocusPolicy.Persistent(new GFocusAllowed(true, true, true, new[] { path }), new[] { path }, addresses)
            .Concat(GFocusMedia.Playback(path, sid)).ToList();
        foreach (bool ipv6 in new[] { false, true })
        {
            rules.Add(new FocusRule { V6 = ipv6, Image = path, Sid = sid });
            rules.Add(new FocusRule { V6 = ipv6, Image = path, Sid = sid, Protocol = 6, Remote = 443, Peer = addresses[ipv6 ? 1 : 0] });
        }
        var store = new GFocusStoreDownloads(_ => System.Threading.Tasks.Task.FromResult(addresses));
        store.Update(true, new[] { sid }, TimeSpan.Zero);
        store.Update(true, new[] { sid }, TimeSpan.FromSeconds(1));
        rules.AddRange(store.Rules);
        using var filters = new GFocusFilters(privateSublayer: true);
        filters.ValidateUncommitted(rules);
    }

    [Fact]
    public void MediaIsBoundToAppLogonPortAndDeadline()
    {
        const string image = @"C:\Apps\Player.exe";
        var media = new GFocusMedia();
        var sessions = new FocusLearning();
        media.Click(sessions, 10, 123, image, TimeSpan.Zero);
        Assert.False(media.Learning(10, 123, image, TimeSpan.FromSeconds(1)));
        sessions.See(10, 123, image, TimeSpan.Zero);
        media.Click(sessions, 10, 123, image, TimeSpan.FromSeconds(50));
        Assert.False(sessions.Eligible(10, 123, image, TimeSpan.FromSeconds(55)));
        Assert.False(media.Learning(11, 123, image, TimeSpan.FromSeconds(55)));
        Assert.False(media.Learning(10, 123, image, TimeSpan.FromSeconds(49)));
        Assert.True(media.Learning(10, 123, image, TimeSpan.FromSeconds(79)));
        Assert.False(media.Learning(10, 124, image, TimeSpan.FromSeconds(79)));
        Assert.False(media.Learning(10, 123, image, TimeSpan.FromSeconds(80)));
        var rules = GFocusMedia.Playback(image, "logon").ToArray();
        Assert.Equal(4, rules.Length);
        Assert.All(rules, r =>
        {
            Assert.False(r.Inbound);
            Assert.Equal(443, r.Remote);
            Assert.True(r.Protocol is 6 or 17);
            Assert.Equal("logon", r.Sid);
            Assert.Equal(image, r.Image);
        });
    }

    [Fact]
    public void MediaControlsExcludeChatAndSmallIcons()
    {
        Assert.True(GFocusMedia.IsMediaControl(true, false, null, 320, 180));
        Assert.True(GFocusMedia.IsMediaControl(false, true, "Play Video", 40, 40));
        Assert.False(GFocusMedia.IsMediaControl(false, false, "Play Video", 40, 40));
        Assert.False(GFocusMedia.IsMediaControl(false, true, "Send", 40, 40));
        Assert.False(GFocusMedia.IsMediaControl(true, false, null, 24, 24));
        Assert.True(GFocusMedia.IsMediaControl(false, true, "Play audio", 24, 24));
        Assert.True(GFocusMedia.IsMediaControl(false, true, "Play video: sample", 48, 48));
        Assert.False(GFocusMedia.IsMediaControl(false, true, "Play game", 48, 48));
        Assert.False(GFocusMedia.IsMediaControl(false, true, "Play", 0, 0));
    }

    [Fact]
    public void NavigationRequiresSameWindowRecentClickAndChangedWebAddress()
    {
        var navigation = new GFocusNavigation();
        bool See(int id, string url, bool click, int ms) =>
            navigation.Observe(new IntPtr(id), url, click, TimeSpan.FromMilliseconds(ms));
        Assert.False(See(1, "example.org", false, 0));
        Assert.False(See(1, "https://example.org/next", false, 10));
        Assert.False(See(1, "example.org/next#footer", true, 20));
        Assert.True(See(1, "example.org/followed", false, 500));
        Assert.False(See(1, "example.org/redirect", false, 600));
        Assert.False(See(1, "example.org/redirect", true, 700));
        Assert.False(See(2, "example.org/other-tab", false, 750));
        Assert.False(See(2, "example.org/other-tab", true, 800));
        Assert.False(See(2, "example.org/late", false, 2900));
        Assert.False(See(2, "file:///C:/test", true, 2950));
        Assert.False(See(2, "chrome://settings", true, 3000));
        Assert.False(See(0, "example.org", true, 3100));
        Assert.False(See(2, "example.org", false, 3150));
        Assert.True(See(2, "https://example.org/?q=new", true, 3170));
    }

    [Theory]
    [InlineData(12, "203.0.113.17", 6)]
    [InlineData(28, "2001:db8::5", 6)]
    [InlineData(42, "192.0.2.34", 17)]
    [InlineData(58, "2001:db8::8", 17)]
    public void ReadsOutboundNetworkPayload(int eventId, string address, int protocol)
    {
        var bytes = IPAddress.Parse(address).GetAddressBytes();
        int offset = 8 + bytes.Length * 2;
        var buffer = Marshal.AllocHGlobal(offset + 2);
        try
        {
            Marshal.WriteInt32(buffer, 42);
            Marshal.Copy(bytes, 0, buffer + 8, bytes.Length);
            Marshal.WriteByte(buffer, offset, 1);
            Marshal.WriteByte(buffer, offset + 1, 187);
            var e = new EtwRawEvent { EventId = (ushort)eventId, UserData = buffer, UserDataLength = (ushort)(offset + 2) };
            Assert.True(GFocusTraffic.Decode(e, out var item));
            Assert.Equal(42, item.Pid);
            Assert.Equal(IPAddress.Parse(address), item.Ip);
            Assert.Equal(443, item.Port);
            Assert.Equal(protocol, item.Protocol);
            e.UserDataLength--;
            Assert.False(GFocusTraffic.Decode(e, out _));
            e.UserDataLength++;
            e.EventId = 43;
            Assert.False(GFocusTraffic.Decode(e, out _));
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    [Fact]
    public void EndpointsSurviveDeadlineButNotExit()
    {
        var window = new FocusLearning();
        window.See(21, 100, "app", TimeSpan.Zero);
        var ip = IPAddress.Parse("192.0.2.7");
        window.Remember(21, 100, "app", ip, 443, 6);
        window.Remember(21, 100, "app", ip, 443, 6);
        window.Remember(21, 100, "app", ip, 443, 17);
        window.Remember(21, 100, "app", IPAddress.Any, 443, 6);
        Assert.False(window.Eligible(21, 100, "app", TimeSpan.FromMinutes(1)));
        Assert.Equal(2, window.Pins.Count);
        window.See(21, 100, "app", TimeSpan.FromSeconds(61));
        Assert.True(window.Eligible(21, 100, "app", TimeSpan.FromSeconds(90)));
        Assert.False(window.Eligible(21, 100, "app", TimeSpan.FromSeconds(91)));
        window.Prune((_, born, _) => born == 101);
        Assert.Empty(window.Pins);
    }

    [Fact]
    public void FocusExpiresAndDoesNotTransferToReusedPid()
    {
        var window = new FocusLearning();
        window.See(21, 100, "app", TimeSpan.Zero);
        window.See(21, 100, "app", TimeSpan.FromSeconds(5));
        Assert.True(window.Eligible(21, 100, "app", TimeSpan.FromSeconds(30)));
        Assert.False(window.Eligible(21, 100, "app", TimeSpan.FromSeconds(35)));
        Assert.True(window.Eligible(21, 100, "app", TimeSpan.FromSeconds(34.99)));
        Assert.False(window.Eligible(21, 101, "app", TimeSpan.FromSeconds(6)));
        Assert.False(window.Eligible(21, 100, "other", TimeSpan.FromSeconds(6)));
        Assert.False(window.Eligible(21, 100, "app", TimeSpan.FromSeconds(35)));
        window.Prune((_, _, _) => false);
        Assert.False(window.Eligible(21, 100, "app", TimeSpan.Zero));
    }

    [Fact]
    public void DefaultAllowlistIncludesWindowsConnectivityChecks()
    {
        var allowed = GFocusAllowlist.Parse(GFocusAllowlist.Template.Split(new[] { "\r\n" }, StringSplitOptions.None));
        Assert.True(allowed.Gnyida && allowed.Dhcp && allowed.Dns && allowed.Ncsi && !allowed.Ipv6);
        Assert.Equal(new[]
        {
            @"C:\Program Files\GitHub CLI\gh.exe",
            @"C:\Program Files\Git\ucrt64\libexec\git-core\git-remote-https.exe",
            @"C:\Program Files\Git\mingw64\libexec\git-core\git-remote-https.exe",
            @"C:\Program Files\Git\usr\bin\ssh.exe",
            @"C:\ProgramData\chocolatey\choco.exe",
        }, allowed.Images);
    }

    [Fact]
    public void WsresetPermitSignalIsAnchoredToSystem32()
    {
        Assert.True(GFocusStoreDownloads.IsWsreset(GFocusStoreDownloads.WsresetPath));
        Assert.True(GFocusStoreDownloads.IsWsreset(GFocusStoreDownloads.WsresetPath.ToUpperInvariant()));
        Assert.Equal(GFocusStoreDownloads.WsresetPath,
            System.IO.Path.Combine(Environment.SystemDirectory, "wsreset.exe"));
        // The filename alone never qualifies: a same-named drop in a user-writable folder is not the installer.
        Assert.False(GFocusStoreDownloads.IsWsreset(@"C:\Users\Public\wsreset.exe"));
        Assert.False(GFocusStoreDownloads.IsWsreset(@"C:\Windows\Temp\wsreset.exe"));
        Assert.False(GFocusStoreDownloads.IsWsreset(@"C:\Windows\SysWOW64\wsreset.exe"));
        Assert.False(GFocusStoreDownloads.IsWsreset(System.IO.Path.Combine(Environment.SystemDirectory, "wsreset2.exe")));
        Assert.False(GFocusStoreDownloads.IsWsreset(""));
    }
    [Fact]
    public void StoreDownloadsExpireAndNeverAllowBareServiceHost()
    {
        const string user = "S-1-5-5-123-456";
        int calls = 0;
        var store = new GFocusStoreDownloads(name =>
        {
            Assert.Equal("displaycatalog.mp.microsoft.com", name);
            calls++;
            return System.Threading.Tasks.Task.FromResult(new[]
            {
                IPAddress.Loopback, IPAddress.IPv6Loopback, IPAddress.Parse("192.168.1.1"),
                IPAddress.Parse("169.254.10.11"), IPAddress.Parse("fc00::1"), IPAddress.Parse("::ffff:10.0.0.1"),
                IPAddress.Parse("150.171.109.101"), IPAddress.Parse("2603:1061:14:69::1")
            });
        });
        store.Update(false, new[] { user }, TimeSpan.Zero);
        store.Update(true, new[] { "S-1-5-18" }, TimeSpan.Zero);
        Assert.Empty(store.Rules);
        Assert.Equal(0, calls);
        store.Update(true, new[] { user }, TimeSpan.Zero);
        store.Update(true, new[] { user, user }, TimeSpan.FromSeconds(1));
        Assert.Equal(6, store.Rules.Count);
        Assert.Equal(2, store.Rules.Count(r => r.Sid == user));
        foreach (var r in store.Rules)
        {
            Assert.False(r.Inbound);
            Assert.Equal(6, r.Protocol);
            Assert.Equal(System.IO.Path.Combine(Environment.SystemDirectory, "svchost.exe"), r.Image);
            if (r.Sid == user)
            {
                Assert.Equal(443, r.Remote);
                Assert.Equal(IPAddress.Parse(r.V6 ? "2603:1061:14:69::1" : "150.171.109.101"), r.Peer);
            }
            else
            {
                Assert.Equal(GFocusStoreDownloads.DeliverySid, r.Sid);
                Assert.True(r.Remote == 80 || r.Remote == 443);
            }
        }
        Assert.True(store.Update(true, Array.Empty<string>(), TimeSpan.FromSeconds(2)));
        Assert.Empty(store.Rules);
        store.Update(true, new[] { user }, TimeSpan.FromSeconds(3));
        Assert.True(store.Update(false, new[] { user }, TimeSpan.FromSeconds(4)));
        Assert.Empty(store.Rules);
    }

    [Fact]
    public void StalledStoreDnsCannotKeepCatalogOpen()
    {
        var pending = new System.Threading.Tasks.TaskCompletionSource<IPAddress[]>();
        int calls = 0;
        var store = new GFocusStoreDownloads(_ => ++calls == 1
            ? System.Threading.Tasks.Task.FromResult(new[] { IPAddress.Parse("150.171.109.101") }) : pending.Task);
        var users = new[] { "S-1-5-5-123-456" };
        store.Update(true, users, TimeSpan.Zero);
        store.Update(true, users, TimeSpan.FromSeconds(1));
        Assert.Contains(store.Rules, r => r.Peer != null);
        store.Update(true, users, TimeSpan.FromSeconds(31));
        store.Update(true, users, TimeSpan.FromSeconds(62));
        Assert.DoesNotContain(store.Rules, r => r.Peer != null);
        store.Update(false, users, TimeSpan.FromSeconds(63));
        pending.SetResult(new[] { IPAddress.Parse("150.171.109.102") });
        store.Update(false, users, TimeSpan.FromSeconds(64));
        Assert.Empty(store.Rules);
        Assert.Equal(2, calls);
    }

    [Fact]
    public void StoreRequiresExplicitIdentityAndOutboundTlsPort()
    {
        Assert.True(GFocusAllowlist.Parse(GFocusAllowlist.Template.Split('\n')).Store);
        Assert.False(GFocusAllowed.None.Store);
        Assert.False(GFocusAllowlist.Parse(new[] { "ncsi", "# store", "store.exe" }).Store);
        var allowed = GFocusAllowlist.Parse(new[] { "STORE", "store" });
        var rules = GFocusPolicy.Persistent(allowed, Array.Empty<string>(), Array.Empty<IPAddress>());
        Assert.Equal(4, rules.Count(r => r.Block));
        var permits = rules.Where(r => !r.Block && !r.Loopback).ToArray();
        Assert.Equal(10, permits.Length);
        Assert.Equal(10, permits.Select(r => (r.PackageSid, r.Sid, r.V6)).Distinct().Count());
        Assert.Equal(4, permits.Count(r => r.PackageSid != null));
        foreach (var r in permits)
        {
            Assert.False(r.Inbound);
            Assert.Equal(6, r.Protocol);
            Assert.Equal(443, r.Remote);
            if (r.PackageSid == null)
            {
                Assert.Equal(System.IO.Path.Combine(Environment.SystemDirectory, "svchost.exe"), r.Image);
                Assert.StartsWith("S-1-5-80-", r.Sid);
            }
            else
            {
                Assert.Null(r.Sid);
                Assert.Null(r.Image);
                Assert.StartsWith("S-1-15-2-", r.PackageSid);
            }
            GFocusFilters.WithFilter(r, IntPtr.Zero, Guid.Empty, f =>
            {
                Assert.Equal(r.PackageSid == null ? 4u : 3u, f.Count);
                var conditions = Enumerable.Range(0, (int)f.Count).Select(i =>
                    Marshal.PtrToStructure<GFocusFilters.Condition>(f.Conditions + i * Marshal.SizeOf<GFocusFilters.Condition>())).ToArray();
                if (r.PackageSid != null)
                {
                    var package = Assert.Single(conditions, c => c.Value.Type == 13);
                    Assert.Equal(new Guid("71bc78fa-f17c-4997-a602-6abb261f351c"), package.Field);
                    Assert.Equal(r.PackageSid, new SecurityIdentifier(package.Value.Data).Value);
                }
                else
                {
                    Assert.Contains(conditions, c => c.Value.Type == 12);
                    Assert.Contains(conditions, c => c.Value.Type == 14);
                }
                return 0;
            });
        }
    }

    [Fact]
    public void ConnectivityChecksRequireServiceIdentityAndOutboundHttp()
    {
        var allowed = GFocusAllowlist.Parse(new[] { "NCSI", "ncsi" });
        var rules = GFocusPolicy.Persistent(allowed, Array.Empty<string>(), Array.Empty<IPAddress>())
            .Where(r => !r.Block && !r.Loopback).ToArray();
        Assert.Equal(4, rules.Length);
        Assert.Equal(4, rules.Select(r => (r.Sid, r.V6)).Distinct().Count());
        Assert.All(rules, r =>
        {
            Assert.False(r.Inbound);
            Assert.Equal(6, r.Protocol);
            Assert.Equal(80, r.Remote);
            Assert.Equal(System.IO.Path.Combine(Environment.SystemDirectory, "svchost.exe"), r.Image);
            Assert.StartsWith("S-1-5-80-", r.Sid);
        });
        Assert.False(GFocusAllowlist.Parse(new[] { "dns", "# ncsi" }).Ncsi);
        Assert.False(GFocusAllowed.None.Ncsi);
    }

    [Fact]
    public void PersistentBlocksEverythingButLoopbackAndAllowlist()
    {
        const string service = @"C:\Program Files\Gnyida\Gnyida.Service.exe";
        const string agent = @"C:\Program Files\Gnyida\Gnyida.Agent.exe";
        const string app = @"C:\Program Files\App\app.exe";
        var servers = new[] { IPAddress.Parse("192.0.2.1"), IPAddress.Parse("2001:db8::1") };
        var gnyida = new[] { service, agent };
        var rules = GFocusPolicy.Persistent(new GFocusAllowed(true, true, true, new[] { app, service.ToUpperInvariant() }), gnyida, servers);
        Assert.Equal(4 * 3 + 4 + 3 * 4, rules.Count);
        Assert.All(rules, r => Assert.Null(r.Sid));
        foreach (bool v6 in new[] { false, true })
        foreach (bool inbound in new[] { false, true })
        {
            var layer = rules.Where(r => r.V6 == v6 && r.Inbound == inbound).ToArray();
            var block = Assert.Single(layer, r => r.Block);
            Assert.True(block.Image == null && block.Protocol == 0 && !block.Loopback && block.Peer == null);
            Assert.Single(layer, r => !r.Block && r.Loopback && r.Image == null && r.Protocol == 0);
            var dhcp = Assert.Single(layer, r => !r.Block && r.Protocol == 17 && r.Peer == null);
            Assert.Equal(v6 ? 546 : 68, dhcp.Local);
            Assert.Equal(v6 ? 547 : 67, dhcp.Remote);
            Assert.Single(layer, r => r.Image == service);
            Assert.Single(layer, r => r.Image == agent);
            Assert.Single(layer, r => r.Image == app);
        }

        // Removing every allowlist entry leaves only block and loopback.
        var none = GFocusPolicy.Persistent(GFocusAllowed.None, gnyida, servers);
        Assert.Equal(8, none.Count);
        Assert.All(none, r => Assert.True(r.Block || r.Loopback));
    }

    [Fact]
    public void DnsPermitsOnlyConfiguredServersOutbound()
    {
        var servers = new[] { IPAddress.Parse("192.0.2.1"), IPAddress.Parse("2001:db8::1") };
        var rules = GFocusPolicy.Dns(servers.Concat(servers).Append(IPAddress.Any)).ToArray();
        Assert.Equal(4, rules.Length);
        foreach (bool v6 in new[] { false, true })
        foreach (int protocol in new[] { 6, 17 })
            Assert.Single(rules, r => r.V6 == v6 && !r.Block && !r.Inbound && r.Protocol == protocol
                && r.Remote == 53 && servers[v6 ? 1 : 0].Equals(r.Peer));
    }

    [Fact]
    public void AllowlistAcceptsKeywordsAndAbsoluteExecutablePaths()
    {
        var allowed = GFocusAllowlist.Parse(new[]
        {
            "# comment", "", "  C:\\Program Files\\App\\app.exe  ", "\"D:\\Tools\\tool.EXE\"", "DNS",
            "c:\\program files\\app\\APP.exe", "relative\\app.exe", "\\\\server\\share\\app.exe", "# gnyida",
            "C:\\Program Files\\App\\..\\Other\\x.exe", "C:\\Program Files\\App\\script.ps1", "C:/forward/app.exe",
        });
        Assert.Equal(new[] { "C:\\Program Files\\App\\app.exe", "D:\\Tools\\tool.EXE" }, allowed.Images);
        Assert.True(allowed.Dns);
        Assert.False(allowed.Gnyida);
        Assert.False(allowed.Dhcp);
        var many = Enumerable.Range(0, 400).Select(i => $"C:\\Apps\\a{i}.exe").Append("dhcp");
        var capped = GFocusAllowlist.Parse(many);
        Assert.Equal(GFocusAllowlist.MaxEntries, capped.Images.Length);
        Assert.True(capped.Dhcp);
        // The largest allowlist still fits the persistent filter key space.
        var biggest = GFocusPolicy.Persistent(new GFocusAllowed(true, true, true, capped.Images),
            new[] { "C:\\G\\s.exe", "C:\\G\\a.exe" }, Enumerable.Range(1, 16).Select(i => IPAddress.Parse("192.0.2." + i)));
        Assert.True(biggest.Count <= GFocusFilters.MaxPersistentFilters);
    }
    [Fact]
    public void BrowserNamesAreRecognized()
    {
        Assert.True(GFocusNavigation.IsBrowser("Chrome"));
        Assert.True(GFocusNavigation.IsBrowser("msedgewebview2"));
        Assert.False(GFocusNavigation.IsBrowser("chrome-helper"));
        Assert.False(GFocusNavigation.IsBrowser("backup"));
    }

    [Fact]
    public void ForegroundSkipsDwellOnlyForExposedValidWindows()
    {
        var dwell = new GFocusDwell();
        Assert.False(dwell.Ready((IntPtr)1, 10, 1, "app", 0, false, TimeSpan.Zero, foreground: true));
        Assert.False(dwell.Ready((IntPtr)1, 10, 1, "app", 0, true, TimeSpan.Zero));
        Assert.True(dwell.Ready((IntPtr)1, 10, 1, "app", 0, true, TimeSpan.Zero, foreground: true));
    }

    [Fact]
    public void CompilesWindowsFiltersWithoutInstallingThem()
    {
        using var id = WindowsIdentity.GetCurrent();
        using var process = System.Diagnostics.Process.GetCurrentProcess();
        var image = new FocusRule { Image = process.MainModule!.FileName, Sid = GFocusGuard.LogonSid(id.Token) };
        var rules = GFocusPolicy.Persistent(new GFocusAllowed(true, true, true, Array.Empty<string>()), new[] { image.Image! },
            new[] { IPAddress.Loopback, IPAddress.IPv6Loopback }).Append(image);
        foreach (var rule in rules)
        {
            GFocusFilters.WithFilter(rule, IntPtr.Zero, Guid.Empty, f =>
            {
                Assert.Equal(rule.Block ? 0x1001u : 0x1002u, f.Action);
                uint expected = rule.Block ? 0u : rule.Loopback ? 1u : rule.Image == null ? 3u : rule.Sid == null ? 1u : 2u;
                Assert.Equal(expected, f.Count);
                if (rule.Loopback)
                {
                    var flags = Marshal.PtrToStructure<GFocusFilters.Condition>(f.Conditions);
                    Assert.Equal(6u, flags.Match);
                    Assert.Equal(3u, flags.Value.Type);
                    Assert.Equal(1, flags.Value.Data.ToInt32());
                }
                if (rule.Image != null)
                {
                    var app = Marshal.PtrToStructure<GFocusFilters.Condition>(f.Conditions);
                    Assert.Equal(12u, app.Value.Type);
                    Assert.True(Marshal.ReadInt32(app.Value.Data) > 0);
                }
                if (rule.Image != null && rule.Sid != null)
                {
                    var user = Marshal.PtrToStructure<GFocusFilters.Condition>(f.Conditions + Marshal.SizeOf<GFocusFilters.Condition>());
                    Assert.Equal(14u, user.Value.Type);
                    Assert.True(Marshal.ReadInt32(user.Value.Data) > 0);
                }
                return 0;
            });
        }
    }

    [Fact]
    public void WindowsLogonSidAndX64Layout()
    {
        if (IntPtr.Size != 8) return;
        using var id = WindowsIdentity.GetCurrent();
        Assert.StartsWith("S-1-5-5-", GFocusGuard.LogonSid(id.Token));
        Assert.Equal(72, Marshal.SizeOf<GFocusFilters.Session>());
        Assert.Equal(72, Marshal.SizeOf<GFocusFilters.Layer>());
        Assert.Equal(40, Marshal.SizeOf<GFocusFilters.Condition>());
        Assert.Equal(200, Marshal.SizeOf<GFocusFilters.Filter>());
        Assert.Equal(128, Marshal.OffsetOf<GFocusFilters.Filter>("Action").ToInt32());
    }
}
