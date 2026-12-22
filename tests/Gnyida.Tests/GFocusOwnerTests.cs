using System.Collections.Generic;
using Gnyida.Core;
using Xunit;
using Identity = Gnyida.Core.ProcessAncestryCache.Identity;

namespace Gnyida.Tests;

public class GFocusOwnerTests
{
    private const string Web = @"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\1\msedgewebview2.exe";
    private const string Chat = @"C:\Program Files\WindowsApps\OpenAI.Codex\app\ChatGPT.exe";
    private const string Browser = @"C:\Program Files\Ceprkac\Ceprkac.exe";

    private static Dictionary<int, (Identity App, int Session, string Sid)> Tree(string host, string helper) =>
        new()
        {
            [30] = (new Identity { Pid = 30, ParentPid = 20, CreationTicks = 3, ImagePath = helper }, 1, "A"),
            [20] = (new Identity { Pid = 20, ParentPid = 10, CreationTicks = 2, ImagePath = helper }, 1, "A"),
            [10] = (new Identity { Pid = 10, CreationTicks = 1, ImagePath = host }, 1, "A")
        };

    [Theory]
    [InlineData(Browser, Web)]
    [InlineData(Chat, Chat)]
    public void VisibleHostCoversBrokerAndNetworkUtility(string host, string helper)
    {
        var apps = Tree(host, helper);
        var owners = GFocusGuard.Owners(apps, a => a.Pid == 10, _ => null, path => path == Web);
        Assert.Same(apps[10].App, owners[20]);
        Assert.Same(apps[10].App, owners[30]);
        Assert.Empty(GFocusGuard.Owners(apps, _ => false, _ => null, _ => true));
    }

    [Fact]
    public void RejectsUntrustedOrBrokenWebViewChain()
    {
        var apps = Tree(Browser, Web);
        Assert.Empty(GFocusGuard.Owners(apps, a => a.Pid == 10, _ => null, _ => false));
        var broker = apps[20].App;
        bool Allowed() => GFocusGuard.Owners(apps, a => a.Pid == 10, _ => null, _ => true).ContainsKey(30);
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
