using System;
using System.Collections.Generic;
using Gnyida.Core;
using Xunit;
using Identity = Gnyida.Core.ProcessAncestryCache.Identity;

namespace Gnyida.Tests;

public class GFocusOwnerTests
{
    private static Dictionary<int, (Identity App, int Session, string Sid)> Tree(string host, string helper) =>
        new()
        {
            [30] = (new Identity { Pid = 30, ParentPid = 20, CreationTicks = 3, ImagePath = helper }, 1, "A"),
            [20] = (new Identity { Pid = 20, ParentPid = 10, CreationTicks = 2, ImagePath = helper }, 1, "A"),
            [10] = (new Identity { Pid = 10, CreationTicks = 1, ImagePath = host }, 1, "A")
        };

    [Theory]
    [InlineData(@"C:\Apps\ChatGPT.exe", @"C:\Local\codex.exe")]
    [InlineData(@"C:\App\unknown.exe", @"D:\Other\unsigned.exe")]
    [InlineData(@"C:\App\browser.exe", @"C:\App\browser.exe")]
    public void AllLiveDescendantsInheritAtTheRequestedTime(string host, string helper)
    {
        var apps = Tree(host, helper);
        apps[30].App.ImagePath = @"D:\Tools\network.exe";
        bool Active(Identity a, TimeSpan at) => a.Pid == 10 && at < TimeSpan.FromSeconds(30);
        Assert.True(GFocusGuard.Inherits(apps, 20, TimeSpan.Zero, Active));
        Assert.True(GFocusGuard.Inherits(apps, 30, TimeSpan.Zero, Active));
        Assert.False(GFocusGuard.Inherits(apps, 30, TimeSpan.FromSeconds(30), Active));
        Assert.False(GFocusGuard.Inherits(apps, 10, TimeSpan.Zero, Active));
    }

    [Fact]
    public void RejectsBrokenCrossSessionAndReusedParentChains()
    {
        var apps = Tree("host", "helper");
        var broker = apps[20].App;
        bool Allowed() => GFocusGuard.Inherits(apps, 30, TimeSpan.Zero, (a, _) => a.Pid == 10);
        apps[20] = (broker, 2, "A");
        Assert.False(Allowed());
        apps[20] = (broker, 1, "B");
        Assert.False(Allowed());
        apps[20] = (broker, 1, "A");
        broker.CreationTicks = 4;
        Assert.False(Allowed());
        apps.Remove(20);
        Assert.False(Allowed());
    }
}
