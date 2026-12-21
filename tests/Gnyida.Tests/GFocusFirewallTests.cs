using System;
using System.Linq;
using System.Net;
using Gnyida.Core;
using Xunit;
namespace Gnyida.Tests;
public class GFocusFirewallTests
{
    [Theory]
    [InlineData("Gnyida-Offline-Gnyida.Agent.exe-IN", 0, true)]
    [InlineData("Gnyida-PortBlock-445", 0, true)]
    [InlineData("Gnyida-OutboundWhitelist-Allow", 1, false)]
    [InlineData("Gnyida-GFocus-DHCPv4-In", 0, false)]
    [InlineData("Core Networking - DHCP (DHCP-In)", 1, false)]
    [InlineData("Some Game", 0, false)]
    [InlineData("gnyida-lowercase", 0, false)]
    public void OnlyGnyidaBlocksSurviveAsForeignRules(string name, int action, bool keep) =>
        Assert.Equal(keep, WindowsFirewallLockdown.KeepForeign(name, action));

    [Fact]
    public void WindowsFirewallExceptionsFollowTheAllowlist()
    {
        Assert.Empty(WindowsFirewallLockdown.Desired(GFocusAllowed.None));
        const string app = @"C:\Program Files\App\app.exe";
        var rules = WindowsFirewallLockdown.Desired(new GFocusAllowed(true, true, true, new[] { app }, ipv6: true));
        Assert.Equal(4, rules.Count);
        Assert.Contains(rules, r => r.Name == "Gnyida-GFocus-DHCPv4-In" && r.LocalPorts == "68" && r.RemotePorts == "67");
        Assert.Contains(rules, r => r.Name == "Gnyida-GFocus-DHCPv6-In" && r.LocalPorts == "546" && r.RemotePorts == "547");
        Assert.Contains(rules, r => r.Protocol == 58 && r.IcmpTypes == GFocusPolicy.NeighborDiscoveryIcmpTypes);
        var program = Assert.Single(rules, r => r.Program == app);
        Assert.StartsWith("Gnyida-GFocus-App-", program.Name);
        Assert.Equal(program.Name, WindowsFirewallLockdown.Desired(
            new GFocusAllowed(false, false, false, new[] { app.ToLowerInvariant() })).Single().Name);
        Assert.All(rules, r => Assert.False(WindowsFirewallLockdown.KeepForeign(r.Name, 1)));
    }

    [Fact]
    public void Ipv6KeywordPermitsOnlyNeighborDiscovery()
    {
        var allowed = GFocusAllowlist.Parse(new[] { "ipv6" });
        Assert.True(allowed.Ipv6);
        Assert.False(GFocusAllowlist.Parse(GFocusAllowlist.Template.Split('\n')).Ipv6);
        Assert.False(GFocusAllowlist.Parse(new[] { "dns" }).Ipv6);
        var rules = GFocusPolicy.Persistent(allowed, Array.Empty<string>(), Array.Empty<IPAddress>());
        var icmp = rules.Where(r => r.Protocol == 58).ToArray();
        Assert.Equal(10, icmp.Length);
        Assert.All(icmp, r => Assert.True(r.V6 && !r.Block && r.Local >= 133 && r.Local <= 137));
    }

    [Theory]
    [InlineData(4, 2, true)]
    [InlineData(3, 2, true)]
    [InlineData(2, 2, false)]
    [InlineData(0, 2, false)]
    [InlineData(4, 3, true)]
    [InlineData(3, 3, false)]
    public void DisabledOrDelayedFirewallDependenciesAreRepaired(int current, int expected, bool weakened) =>
        Assert.Equal(weakened, FirewallDependencyGuard.Weakened(current, expected));

    [Fact]
    public void FirewallDependenciesCoverFilteringEngineAndWmi()
    {
        var names = FirewallDependencyGuard.Dependencies.Select(d => d.Name).ToArray();
        foreach (var required in new[] { "BFE", "MpsSvc", "mpsdrv", "RpcSs", "Winmgmt", "Dhcp", "Dnscache" })
            Assert.Contains(required, names);
        Assert.False(FirewallDependencyGuard.Dependencies.Single(d => d.Name == "mpsdrv").Run);
    }
}
