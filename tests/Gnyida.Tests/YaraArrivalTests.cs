using Gnyida.Core;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Gnyida.Tests;

public sealed class YaraArrivalTests
{
    private const string Final = @"C:\Users\Alice\Downloads\sample.bin";

    [Fact]
    public void ChangesInvalidateSamplesAndInFlightResults()
    {
        var queue = new ArrivalQueue();
        queue.Notify(Final, WatcherChangeTypes.Changed);
        Assert.Empty(queue.Ready(0));
        queue.Notify(Final, WatcherChangeTypes.Created);
        var first = Assert.Single(queue.Ready(0));
        var stamp = (100L, new DateTime(2026, 1, 1));
        Assert.False(queue.Settled(first, stamp, 0));
        Assert.Empty(queue.Ready(2999));
        Assert.False(queue.Settled(first, (101, stamp.Item2), 3000));
        Assert.False(queue.Settled(first, stamp, 6000));
        Assert.True(queue.Settled(first, stamp, 9000));
        queue.Notify(Final, WatcherChangeTypes.Changed);
        Assert.False(queue.Current(first));
        queue.Finish(first);
        var replacement = Assert.Single(queue.Ready(9001));
        Assert.False(queue.Settled(replacement, stamp, 9001));
        Assert.Empty(queue.Ready(12000));
        queue.Notify(Final, WatcherChangeTypes.Deleted);
        Assert.Empty(queue.Ready(12001));
    }

    [Theory]
    [InlineData(".crdownload")]
    [InlineData(".partial")]
    [InlineData(".part")]
    [InlineData(".DOWNLOAD")]
    [InlineData(".tmp")]
    [InlineData(":Zone.Identifier")]
    public void FinalRenameAdmitsOnlyCompletedName(string suffix)
    {
        using var scanner = new YaraScanner(NullLogger<YaraScanner>.Instance);
        using var monitor = new YaraArrivalMonitor(scanner, NullLogger<YaraArrivalMonitor>.Instance);
        var dir = Path.GetDirectoryName(Final)!;
        var name = Path.GetFileName(Final);
        monitor.Observe(this, new FileSystemEventArgs(WatcherChangeTypes.Created, dir, name + suffix));
        Assert.Empty(monitor.Pending.Ready(0));
        monitor.Observe(this, new RenamedEventArgs(WatcherChangeTypes.Renamed, dir, name, name + suffix));
        Assert.Equal(Final, Assert.Single(monitor.Pending.Ready(0)).Path);
        Assert.Equal(DetectionTier.Tier2Indicator, YaraScanner.Tier);
        Assert.Equal(ResponseAction.LogOnly, YaraScanner.Action);
        Assert.False(AutomaticFileInspectionPolicy.IsEnabled(new GnyidaConfig { EnableProactiveFileInspection = true }));
    }

    [Fact]
    public void RejectsServicingRuntimeAndSelfBeforeOpeningFiles()
    {
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        Assert.False(YaraArrivalMonitor.Candidate(Path.Combine(windows, @"System32\DriverStore\Temp\stage.dll")));
        Assert.False(YaraArrivalMonitor.Candidate(Path.Combine(windows, @"WinSxS\build\setup.exe")));
        Assert.False(YaraArrivalMonitor.Candidate(Path.Combine(AppContext.BaseDirectory, "test.bin")));
        Assert.False(YaraArrivalMonitor.Candidate(@"C:\Downloads\vc_redist.x64.exe"));
        Assert.False(YaraArrivalMonitor.Candidate(@"\\server\share\sample.exe"));
        Assert.True(YaraArrivalMonitor.Candidate(Final));
    }

    [Fact]
    public void RetriesAndQueueRemainBounded()
    {
        var queue = new ArrivalQueue();
        queue.Notify(Final, WatcherChangeTypes.Created);
        var ticket = Assert.Single(queue.Ready(0));
        for (int i = 1; i <= 4; i++)
        {
            Assert.True(queue.Retry(ticket, 0));
            Assert.Empty(queue.Ready(i * 1000 - 1));
            Assert.Same(ticket, Assert.Single(queue.Ready(i * 1000)));
        }
        Assert.False(queue.Retry(ticket, 0));
        Assert.Empty(queue.Ready(long.MaxValue));
        for (int i = 0; i < ArrivalQueue.Limit; i++)
            Assert.True(queue.Notify(Final + i, WatcherChangeTypes.Created));
        Assert.False(queue.Notify(Final, WatcherChangeTypes.Created));
        Assert.True(queue.Notify(Final + "0", WatcherChangeTypes.Changed));
    }

    [Fact]
    public async Task WatcherReceivesNewAndRenamedFilesWithoutWalkingExistingFiles()
    {
        var dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N")));
        try
        {
            using var scanner = new YaraScanner(NullLogger<YaraScanner>.Instance);
            using var monitor = new YaraArrivalMonitor(scanner, NullLogger<YaraArrivalMonitor>.Instance);
            File.WriteAllText(Path.Combine(dir.FullName, "old.bin"), "existing");
            using var watcher = monitor.Subscribe(dir.FullName);
            var partial = Path.Combine(dir.FullName, "test.crdownload");
            var complete = Path.Combine(dir.FullName, "test.bin");
            var created = Path.Combine(dir.FullName, "new.bin");
            File.WriteAllText(partial, "sample");
            File.Move(partial, complete);
            File.WriteAllText(created, "sample");
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            while (monitor.Pending.Ready(0).Length < 2)
                await Task.Delay(25, deadline.Token);
            var paths = monitor.Pending.Ready(0).Select(i => i.Path).ToArray();
            Assert.Equal(2, paths.Length);
            Assert.Contains(created, paths);
            Assert.Contains(complete, paths);
        }
        finally { dir.Delete(true); }
    }
}
