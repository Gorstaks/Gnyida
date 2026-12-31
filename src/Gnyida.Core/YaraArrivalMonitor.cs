using System.Diagnostics;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core;

// Only creates and final rename destinations admit work. Changes can postpone an
// existing arrival but cannot turn this into a general content-change scanner.
internal sealed class ArrivalQueue
{
    internal sealed class Item
    {
        public string Path { get; }
        public long Due { get; set; }
        public (long Length, DateTime Write)? Sample { get; set; }
        public int Attempts { get; set; }
        public int RecoveryPasses { get; set; }
        public int EmptyChecks { get; set; }
        public Item(string path) => Path = path;
    }

    private readonly Dictionary<string, Item> _items = new(StringComparer.OrdinalIgnoreCase);
    internal const int Limit = 1024;
    internal const int QuietMs = 3000;

    internal bool Notify(string path, WatcherChangeTypes kind)
    {
        lock (_items)
        {
            if (kind == WatcherChangeTypes.Deleted) { _items.Remove(path); return true; }
            bool exists = _items.ContainsKey(path);
            if (!exists && kind == WatcherChangeTypes.Changed) return true;
            if (!exists && _items.Count >= Limit) return false;
            // Replacing the ticket invalidates any sample or scan already in flight.
            _items[path] = new Item(path);
            return true;
        }
    }

    internal Item[] Ready(long now)
    {
        lock (_items) return _items.Values.Where(x => x.Due <= now).OrderBy(x => x.Due).Take(128).ToArray();
    }

    internal bool Current(Item item)
    {
        lock (_items) return _items.TryGetValue(item.Path, out var current) && current == item;
    }

    internal bool Settled(Item item, (long Length, DateTime Write) sample, long now)
    {
        if (!Current(item)) return false;
        if (item.Sample == sample) return now >= item.Due;
        item.Sample = sample;
        item.Due = now + QuietMs;
        return false;
    }

    internal void Finish(Item item)
    {
        lock (_items) if (Current(item)) _items.Remove(item.Path);
    }

    // Retain an empty placeholder for delayed writes. Changed replaces the ticket immediately.
    internal void WaitForContent(Item item, long now)
    {
        if (++item.EmptyChecks >= 10) { Finish(item); return; }
        item.Sample = null;
        item.Due = now + 30000;
    }

    internal bool Recover(Item item, long now)
    {
        if (!Current(item)) return true;
        if (item.Attempts < 4) return Retry(item, now);
        if (++item.RecoveryPasses > 2) { Finish(item); return false; }
        item.Sample = null;
        item.Due = now + 30000 * item.RecoveryPasses;
        return true;
    }

    internal bool Retry(Item item, long now)
    {
        if (!Current(item) || ++item.Attempts > 4) { Finish(item); return false; }
        item.Sample = null;
        item.Due = now + 1000 * item.Attempts;
        return true;
    }
}

public sealed class YaraArrivalMonitor : BackgroundService, ISensorProgressSource
{
    private readonly YaraScanner _scanner;
    private readonly ILogger<YaraArrivalMonitor> _log;
    private readonly ArrivalQueue _pending = new();
    private readonly Stopwatch _clock = Stopwatch.StartNew();
    private readonly Dictionary<string, FileSystemWatcher> _watchers = new(StringComparer.OrdinalIgnoreCase);
    private int _faults, _drops, _failures, _completed, _recovered;
    private long _nextScan;
    public SensorProgress Progress { get; } = new(TimeSpan.FromMinutes(2))
    {
        Scope = "Fixed-drive YARA arrival subscriptions. Missed events are not reconstructed by a disk walk."
    };

    public YaraArrivalMonitor(YaraScanner scanner, ILogger<YaraArrivalMonitor> log)
    {
        _scanner = scanner;
        _log = log;
    }

    internal static bool Candidate(string path)
    {
        if (path.Length < 4 || path.Length > 32767 || !char.IsLetter(path[0]) || path[1] != ':' || path[2] != '\\' ||
            !InstallerHeuristics.IsValidPathHint(path) || path.Contains("/")) return false;
        string name = Path.GetFileName(path);
        if (name.Length == 0 || name.StartsWith("~$", StringComparison.Ordinal) ||
            name.StartsWith(".org.chromium.", StringComparison.OrdinalIgnoreCase)) return false;
        switch (Path.GetExtension(name).ToLowerInvariant())
        {
            case ".part": case ".partial": case ".crdownload": case ".download":
            case ".filepart": case ".opdownload": case ".tmp": case ".temp": case ".!ut":
            case ".aria2": case ".bc!": case ".!qb": return false;
        }
        if (path.Equals(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "NanoAV", "NanoAV.dll"), StringComparison.OrdinalIgnoreCase)) return false;
        // Game identity can require a signature check. Leave it to Eligible after settling.
        return !FileVerdictScanner.IsOwnDirectory(path) &&
            !FileVerdictScanner.IsOsServicingTree(path, Environment.GetFolderPath(Environment.SpecialFolder.Windows)) &&
            !InstallerHeuristics.IsDirectXOrRuntimeRedist(name, path);
    }

    internal ArrivalQueue Pending => _pending;

    internal void Observe(object sender, FileSystemEventArgs e)
    {
        try
        {
            if (e is RenamedEventArgs rename) _pending.Notify(rename.OldFullPath, WatcherChangeTypes.Deleted);
            if ((e.ChangeType == WatcherChangeTypes.Changed || e.ChangeType == WatcherChangeTypes.Deleted ||
                Candidate(e.FullPath)) && !_pending.Notify(e.FullPath, e.ChangeType))
                Interlocked.Increment(ref _drops);
        }
        catch (Exception ex)
        {
            Interlocked.Increment(ref _drops);
            _log.LogDebug(ex, "Invalid YARA arrival event");
        }
    }

    internal FileSystemWatcher Subscribe(string root)
    {
        var watcher = new FileSystemWatcher(root)
        {
            IncludeSubdirectories = true, InternalBufferSize = 65536,
            NotifyFilter = NotifyFilters.FileName | NotifyFilters.Size | NotifyFilters.LastWrite
        };
        try
        {
            watcher.Created += Observe;
            watcher.Renamed += Observe;
            watcher.Changed += Observe;
            watcher.Deleted += Observe;
            watcher.Error += (_, _) => Interlocked.Increment(ref _faults);
            watcher.EnableRaisingEvents = true;
            return watcher;
        }
        catch { watcher.Dispose(); throw; }
    }

    private void RefreshSubscriptions()
    {
        bool rebuild = Interlocked.Exchange(ref _faults, 0) > 0;
        var roots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var drive in DriveInfo.GetDrives())
        {
            try
            {
                if (drive.DriveType == DriveType.Fixed && drive.IsReady) roots.Add(drive.Name);
            }
            catch (Exception ex) { _log.LogWarning(ex, "Cannot check YARA volume {Volume}", drive.Name); _failures++; }
        }
        foreach (string key in _watchers.Keys.ToArray())
        {
            if (!rebuild && roots.Contains(key) && _watchers[key].EnableRaisingEvents) continue;
            _watchers[key].Dispose();
            _watchers.Remove(key);
        }
        foreach (string root in roots)
        {
            if (_watchers.ContainsKey(root)) continue;
            try { _watchers.Add(root, Subscribe(root)); }
            catch (Exception ex) { _log.LogWarning(ex, "Cannot watch YARA volume {Volume}", root); _failures++; }
        }
        int dropped = Interlocked.Exchange(ref _drops, 0);
        if (rebuild || dropped != 0 || _failures != 0 || _watchers.Count == 0 ||
            (!_scanner.Available && _clock.ElapsedMilliseconds >= 30000))
        {
            Progress.Failed("YARA arrival coverage incomplete. No catch-up walk.");
            _log.LogWarning("YARA arrival coverage gap. Watchers {Count}, reset {Reset}, dropped {Dropped}, failed {Errors}, rules available {Available}",
                _watchers.Count, rebuild, dropped, _failures, _scanner.Available);
        }
        else if (_scanner.Available) Progress.Succeeded(_completed);
        if (_recovered > 0) _log.LogInformation("YARA arrival retries completed for {Count} tickets", _recovered);
        _completed = _recovered = 0;
        _failures = 0;
    }

    internal static (long Length, DateTime Write)? Sample(string path)
    {
        var info = new FileInfo(path);
        // Exists hides access errors. Only a genuinely vanished path ends the ticket quietly.
        try
        {
            if ((info.Attributes & (FileAttributes.Directory | FileAttributes.Offline | FileAttributes.ReparsePoint)) != 0 ||
                info.Length > 256L * 1024 * 1024) return null;
            return (info.Length, info.LastWriteTimeUtc);
        }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
    }

    internal async Task PumpAsync(CancellationToken ct)
    {
        foreach (var item in _pending.Ready(_clock.ElapsedMilliseconds))
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                if (!_pending.Current(item)) continue;
                if (item.Sample.HasValue && (!_scanner.Available || _clock.ElapsedMilliseconds < _nextScan)) continue;
                var stamp = Sample(item.Path);
                if (!stamp.HasValue) { _pending.Finish(item); continue; }
                if (stamp.Value.Length == 0) { _pending.WaitForContent(item, _clock.ElapsedMilliseconds); continue; }
                if (!_pending.Settled(item, stamp.Value, _clock.ElapsedMilliseconds) ||
                    !_scanner.Available || _clock.ElapsedMilliseconds < _nextScan) continue;
                bool Stable() => _pending.Current(item) && Sample(item.Path) == stamp;
                long start = _clock.ElapsedMilliseconds;
                try
                {
                    if (await _scanner.InspectArrivalAsync(item.Path, Stable, ct).ConfigureAwait(false))
                    {
                        if (item.Attempts > 0) _recovered++;
                        _completed++;
                        _pending.Finish(item);
                    }
                    else if (_pending.Current(item)) item.Sample = null;
                }
                finally
                {
                    long end = _clock.ElapsedMilliseconds;
                    // At most two launches per second, with at least as much idle time as scan time.
                    _nextScan = end + Math.Max(500, end - start);
                }
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                if (!_pending.Recover(item, _clock.ElapsedMilliseconds))
                {
                    _failures++;
                    if (_failures == 1) _log.LogWarning("YARA arrival exhausted retries for {Extension}: {Reason} ({Code})",
                        Path.GetExtension(item.Path), ex.GetType().Name, ex.HResult);
                }
            }
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Yield();
        long refresh = 0;
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                if (_clock.ElapsedMilliseconds >= refresh)
                {
                    RefreshSubscriptions();
                    refresh = _clock.ElapsedMilliseconds + 30000;
                }
                await PumpAsync(stoppingToken).ConfigureAwait(false);
                await Task.Delay(250, stoppingToken).ConfigureAwait(false);
            }
        }
        finally
        {
            foreach (var watcher in _watchers.Values) watcher.Dispose();
            _watchers.Clear();
        }
    }
}
