using System.Diagnostics;
using System.Management;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Channels;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core;

public interface IYaraScanner
{
    void ObserveStart(string path);
    Task InspectAsync(IEnumerable<string> paths, ScanResult result, CancellationToken ct);
}

// Findings never enter reputation, correlation, response or containment.
public sealed class YaraScanner : BackgroundService, IYaraScanner
{
    private readonly ILogger<YaraScanner> _log;
    private readonly Channel<string> _starts = Channel.CreateBounded<string>(32);
    private readonly SemaphoreSlim _slot = new(1);
    private readonly string _root = YaraUpdates.Installed ? YaraUpdates.Root : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "GnyidaYara");
    internal const string EngineHash = "0BCBC58048BEF61B7A6A37602D68FDF2D23780BC1CF35ABC25AAA3E4678979EC";
    private const string Probe = "GnyidaCompatibilityProbe";
    private volatile string? _rules;
    private DateTime _nextRefresh;
    internal static DetectionTier Tier => DetectionTier.Tier2Indicator;
    internal static ResponseAction Action => ResponseAction.LogOnly;

    public YaraScanner(ILogger<YaraScanner> log) => _log = log;

    public void ObserveStart(string path)
    {
        // Never enqueue the scanner itself.
        if (_rules != null && !path.StartsWith(_root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) &&
            !_starts.Writer.TryWrite(path))
            _log.LogDebug("YARA-X process queue full, skipped {Path}", path);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromSeconds(15), stoppingToken).ConfigureAwait(false);
        while (!stoppingToken.IsCancellationRequested)
        {
            await _slot.WaitAsync(stoppingToken).ConfigureAwait(false);
            try
            {
                if (DateTime.UtcNow >= _nextRefresh)
                {
                    _nextRefresh = DateTime.UtcNow.AddMinutes(5);
                    await RefreshAsync(stoppingToken).ConfigureAwait(false);
                }
                if (_starts.Reader.TryRead(out var path) && _rules != null)
                {
                    await ScanOneAsync(path, null, stoppingToken).ConfigureAwait(false);
                    continue;
                }
            }
            catch (Exception ex) when (!(ex is OperationCanceledException && stoppingToken.IsCancellationRequested))
            {
                _log.LogWarning(ex, "YARA-X inspection unavailable");
            }
            finally { _slot.Release(); }
            await Task.Delay(1000, stoppingToken).ConfigureAwait(false);
        }
    }

    private bool DefenderInactive()
    {
        try
        {
            using var query = new ManagementObjectSearcher(@"root\Microsoft\Windows\Defender",
                "SELECT AntivirusEnabled, RealTimeProtectionEnabled, AMRunningMode FROM MSFT_MpComputerStatus");
            query.Options.Timeout = TimeSpan.FromSeconds(5);
            using var rows = query.Get();
            foreach (ManagementObject row in rows)
                using (row)
                    return row["AntivirusEnabled"] is false || row["RealTimeProtectionEnabled"] is false ||
                        (row["AMRunningMode"] as string)?.IndexOf("Passive", StringComparison.OrdinalIgnoreCase) >= 0;
        }
        catch (Exception ex) { _log.LogDebug(ex, "Defender status unknown"); }
        return false;
    }

    internal static string[] Sources(bool inactive) => inactive
        ? new[] { "Forge", "Elastic" } : new[] { "Elastic", "Forge" };

    internal static FileStream Verified(string path, string digest)
    {
        var stream = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            using var sha = SHA256.Create();
            if (stream.Length > 256L * 1024 * 1024 ||
                BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "") != digest)
                throw new InvalidDataException("YARA-X checksum mismatch");
            return stream;
        }
        catch { stream.Dispose(); throw; }
    }

    private async Task RefreshAsync(CancellationToken ct)
    {
        if (!Directory.Exists(_root)) { _rules = null; return; }
        _rules = await SelectAsync(_root, DefenderInactive(), RunAsync, ct).ConfigureAwait(false);
    }

    internal async Task<string?> SelectAsync(string root, bool inactive,
        Func<string, string, CancellationToken, Task<string[]>> verify, CancellationToken ct)
    {
        foreach (var source in Sources(inactive))
        foreach (var suffix in new[] { ".current", ".previous" })
        {
            ct.ThrowIfCancellationRequested();
            var pointer = Path.Combine(root, source + suffix);
            if (!File.Exists(pointer)) continue;
            try
            {
                if (new FileInfo(pointer).Length > 128) throw new InvalidDataException("Invalid YARA-X pointer");
                var id = File.ReadAllText(pointer).Trim();
                if (!Regex.IsMatch(id, @"\A[A-F0-9]{64}\z")) throw new InvalidDataException("Invalid YARA-X digest");
                var hits = await verify(id, Path.Combine(root, "probe.txt"), ct).ConfigureAwait(false);
                if (!hits.Contains(Probe)) throw new InvalidDataException("YARA-X self-test failed");
                if (_rules != id) _log.LogInformation("YARA-X activated {Source} {Digest}", source + suffix, id);
                return id;
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                _log.LogWarning(ex, "Rejected YARA-X bundle {Pointer}", pointer);
            }
        }
        return null;
    }

    internal static string[] Parse(string output, string path)
    {
        if (string.IsNullOrWhiteSpace(output)) return Array.Empty<string>();
        using var doc = JsonDocument.Parse(output);
        var root = doc.RootElement;
        if (!string.Equals(root.GetProperty("path").GetString(), path, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Unexpected YARA-X target");
        return root.GetProperty("rules").EnumerateArray().Select(rule =>
        {
            var name = rule.GetProperty("identifier").GetString() ?? "";
            if (!Regex.IsMatch(name, @"\A[A-Za-z_][A-Za-z0-9_]{0,255}\z"))
                throw new InvalidDataException("Invalid YARA-X identifier");
            return name;
        }).Distinct().ToArray();
    }

    private Task<string[]> RunAsync(string id, string path, CancellationToken ct) =>
        RunAsync(id, path, null, ct);

    private async Task<string[]> RunAsync(string id, string path, Func<bool>? stable, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var exe = Path.Combine(_root, "yr.exe");
        using var engine = Verified(exe, EngineHash);
        using var rules = Verified(Path.Combine(_root, id + ".yarc"), id);
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo(exe,
                "scan -C " + (stable != null ? "--no-mmap " : "") +
                "--threads 1 --timeout 8 --skip-larger 268435456 --output-format=ndjson " + id + ".yarc \"" + path + "\"")
            {
                WorkingDirectory = _root, UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true, StandardOutputEncoding = Encoding.UTF8
            }
        };
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(12000);
        if (stable != null && !stable()) throw new IOException("Arrival changed during verification");
        process.Start();
        try
        {
            // YARA-X can return zero even when Windows refused the read. Keep diagnostics bounded.
            var errors = process.StandardError.ReadBlockAsync(new char[4096], 0, 4096);
            var output = new char[65536];
            var read = process.StandardOutput.ReadBlockAsync(output, 0, output.Length);
            await process.WaitForExitAsync(deadline.Token).ConfigureAwait(false);
            var count = await read.ConfigureAwait(false);
            if (await errors.ConfigureAwait(false) != 0 || process.ExitCode != 0 || count == output.Length) throw new InvalidDataException("YARA-X scan incomplete");
            return Parse(new string(output, 0, count), path);
        }
        finally
        {
            if (!process.HasExited) process.Kill();
        }
    }

    internal static bool Eligible(string path)
    {
        if (path.Length < 4 || path.IndexOfAny(new[] { '*', '?' }) >= 0 || path[1] != ':' || path[2] != '\\' ||
            path.IndexOfAny(Path.GetInvalidPathChars()) >= 0 || path.IndexOf(':', 2) >= 0 ||
            path.EndsWith("\\", StringComparison.Ordinal) || path.Contains("/")) return false;
        if (!string.Equals(Path.GetFullPath(path), path, StringComparison.OrdinalIgnoreCase)) return false;
        var file = new FileInfo(path);
        if (new DriveInfo(path.Substring(0, 3)).DriveType != DriveType.Fixed ||
            !file.Exists || file.Length > 256L * 1024 * 1024 ||
            (file.Attributes & FileAttributes.ReparsePoint) != 0) return false;
        for (var dir = file.Directory; dir != null; dir = dir.Parent)
            if ((dir.Attributes & FileAttributes.ReparsePoint) != 0) return false;
        return !SelfPathGuard.IsGnyidaSelfBinary(path) && !SelfPathGuard.IsUnderInstallDirectory(path) &&
            !SecurityValidation.ShouldSkipReputationForGamePath(path) &&
            !InstallerHeuristics.IsDirectXOrRuntimeRedist(file.Name, path);
    }

    internal bool Available => _rules != null;

    internal async Task<bool> InspectArrivalAsync(string path, Func<bool> stable, CancellationToken ct)
    {
        await _slot.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var id = _rules;
            if (id == null || !stable()) return false;
            if (!YaraArrivalMonitor.Candidate(path) || !Eligible(path) ||
                path.StartsWith(_root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) return true;
            // Do not hold a handle on the target while launching or waiting for the engine.
            using (var file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                if (file.Length == 0) throw new IOException("Empty YARA arrival");
            if (!stable()) return false;
            var hits = await RunAsync(id, path, stable, ct).ConfigureAwait(false);
            if (!stable()) return false;
            var names = string.Join(", ", hits.Where(n => n != Probe).Take(20));
            if (names.Length != 0)
                _log.LogWarning("YARA-X arrival {Tier} {Action} {Path} {Rules} {Bundle}", Tier, Action, path, names, id);
            return true;
        }
        finally { _slot.Release(); }
    }

    private async Task ScanOneAsync(string path, ScanResult? result, CancellationToken ct)
    {
        if (_rules == null || path.StartsWith(_root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) || !Eligible(path)) return;
        var hits = await RunAsync(_rules, path, ct).ConfigureAwait(false);
        if (result != null) result.Stats.YaraScanned++;
        var names = string.Join(", ", hits.Where(n => n != Probe).Take(20));
        if (names.Length == 0) return;
        _log.LogWarning("YARA-X {Tier} {Action} {Path} {Rules} {Bundle}", Tier, Action, path, names, _rules);
        result?.AddFinding(new ScanFinding { Category = ScanCategory.Yara, Severity = ScanSeverity.Medium,
            Title = "YARA-X indicator", Description = $"{Tier} / {Action} - {names}", Path = path });
    }

    public async Task InspectAsync(IEnumerable<string> paths, ScanResult result, CancellationToken ct)
    {
        result.Stats.YaraAvailable = _rules != null;
        if (_rules == null) return;
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(60000);
        foreach (var path in paths.Distinct(StringComparer.OrdinalIgnoreCase).Take(128))
        {
            try
            {
                await _slot.WaitAsync(budget.Token).ConfigureAwait(false);
                try { await ScanOneAsync(path, result, budget.Token).ConfigureAwait(false); }
                finally { _slot.Release(); }
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                result.Stats.YaraErrors++;
                _log.LogWarning(ex, "YARA-X scan incomplete for {Path}", path);
                if (budget.IsCancellationRequested) break;
            }
        }
    }
}
