using Gnyida.Core;
using System.Runtime.InteropServices;
using Xunit;

namespace Gnyida.Tests;

public sealed class Release453Tests
{
    [Fact]
    public void EmptyArrivalCanResumeOnWriteAndCannotOccupyQueueForever()
    {
        var queue = new ArrivalQueue();
        const string path = @"C:\empty.bin";
        queue.Notify(path, WatcherChangeTypes.Created);
        var first = Assert.Single(queue.Ready(0));
        queue.WaitForContent(first, 0);
        Assert.Empty(queue.Ready(29999));
        queue.Notify(path, WatcherChangeTypes.Changed);
        Assert.False(queue.Current(first));
        var replacement = Assert.Single(queue.Ready(0));
        for (int i = 0; i < 10; i++) queue.WaitForContent(replacement, i * 30000);
        Assert.Empty(queue.Ready(long.MaxValue));
    }

    [Fact]
    public void LockedArrivalHasTwoDeferredRecoveryPasses()
    {
        var queue = new ArrivalQueue();
        queue.Notify("test", WatcherChangeTypes.Created);
        var item = Assert.Single(queue.Ready(0));
        long now = 0;
        foreach (var delay in new[] { 1, 2, 3, 4, 30, 60 })
        {
            Assert.True(queue.Recover(item, now));
            now += delay * 1000;
            Assert.Empty(queue.Ready(now - 1));
            Assert.Same(item, Assert.Single(queue.Ready(now)));
        }
        Assert.False(queue.Recover(item, now));
        Assert.False(queue.Current(item));
    }

    [Theory]
    [InlineData(null, "SharedHost")]
    [InlineData("Other", "SharedHost")]
    [InlineData("Dnscache.exe", "SharedHost")]
    [InlineData("DNSCACHE", "SocketModuleMatch")]
    public void SocketModuleRequiresExactHostedName(string? module, string expected)
    {
        var data = new Dictionary<string, string>();
        Assert.Equal(expected, OutboundConnectionWhitelist.Attribution(new[] { "Dnscache", "Dhcp" }, module, data));
        Assert.Equal(expected == "SocketModuleMatch", data.ContainsKey("ServiceModule"));
        Assert.Equal("Unknown", OutboundConnectionWhitelist.Attribution(Array.Empty<string>(), module, new Dictionary<string,string>()));
    }

    [Theory]
    [InlineData(2, 160, 20)]
    [InlineData(23, 192, 52)]
    public void ModuleTableUsesAlignedRowsAndChecksBounds(int family, int stride, int pidOffset)
    {
        var table = new byte[8 + 2 * stride];
        BitConverter.GetBytes(3).CopyTo(table, 0);
        BitConverter.GetBytes(42).CopyTo(table, 8 + stride + pidOffset);
        var pin = GCHandle.Alloc(table, GCHandleType.Pinned);
        try
        {
            var pids = new List<int>();
            NativeConnectionTable.WalkTcp(pin.AddrOfPinnedObject(), table.Length, family,
                _ => true, (row, _) => pids.Add(row.Pid));
            Assert.Equal(new[] { 0, 42 }, pids);
        }
        finally { pin.Free(); }
    }

    [Fact]
    public void CatalogDoesNotTrustAnUnsignedFileWithSystemName()
    {
        var dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N")));
        var path = Path.Combine(dir.FullName, "mswsock.dll");
        try
        {
            File.WriteAllText(path, "unsigned");
            Assert.False(WindowsServicingTrust.VerifyCatalogSignature(path, null, requireMicrosoft: true));
        }
        finally { File.Delete(path); dir.Delete(); }
    }

    [Fact]
    public void CollectionSourcesExposeIndependentProgress()
    {
        foreach (var type in new[] { typeof(AgenticProcessMonitor), typeof(ApplicationLogonMonitor),
            typeof(NetworkMonitor), typeof(AppNetworkPolicyMonitor), typeof(LocalServerMonitor),
            typeof(LanDeviceInventoryMonitor), typeof(OutboundConnectionWhitelist), typeof(WinsockLspIntegrityMonitor) })
            Assert.True(typeof(ISensorProgressSource).IsAssignableFrom(type));
    }
}
