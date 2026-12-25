using System.Linq;
using Gnyida.Core;
using Xunit;
namespace Gnyida.Tests;
public class FirewallDependencyGuardTests
{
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
