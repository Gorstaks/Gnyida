using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core;

/// <summary>
/// GFocus default-deny networking, always on. Inbound and outbound are blocked except loopback and the
/// allowlist file (by default: gnyida, dhcp, dns, ncsi, store); those are persistent WFP filters that stay in force at
/// boot, while the service is stopped and after a crash. On top, dynamic permits are learned from the
/// Agent's visibility reports and vanish with the service.
/// </summary>
public sealed class GFocusService : BackgroundService
{
    private const int MaxQueuedReports = 256;
    private const int MaxDnsServers = 16;
    private readonly ProcessAncestryCache _ancestry;
    private readonly ILogger<GFocusService> _logger;
    private readonly ILogger<UnifiedEtwSession> _etwLogger;
    private readonly GFocusAllowlist _allowlist = new();
    private readonly ConcurrentQueue<GFocusReport> _reports = new();
    private readonly SemaphoreSlim _wake = new(0, 1);
    private string? _installed;
    private bool _storeEnabled;
    private int _installedCount;
    private string[] _status = Array.Empty<string>();

    public GFocusService(ProcessAncestryCache ancestry,
        ILogger<GFocusService> logger, ILogger<UnifiedEtwSession> etwLogger)
    {
        _ancestry = ancestry;
        _logger = logger;
        _etwLogger = etwLogger;
    }

    public IReadOnlyList<string> Status => Volatile.Read(ref _status);

    internal static IReadOnlyList<string> GnyidaImages(string installDirectory) => new[]
    {
        Path.Combine(installDirectory, PipeServerIdentity.ServiceExeName),
        Path.Combine(installDirectory, PipeClientIdentity.AgentExeName),
    };

    /// <summary>Uninstall only, after the services have stopped.</summary>
    public static void RemoveBaseline() => GFocusFilters.RemovePersistent();

    internal string? AllowlistText() => _allowlist.ReadText();

    /// <summary>Elevated dashboard approval only (checked by the IPC host). Applied on the next sync.</summary>
    internal void SaveAllowlist(string text)
    {
        _allowlist.Write(text);
        _logger.LogInformation("[GFocus] Allowlist saved from the dashboard");
    }

    internal bool Report(GFocusReport report)
    {
        if (_reports.Count >= MaxQueuedReports) return false;
        _reports.Enqueue(report);
        if (_wake.CurrentCount == 0)
        {
            try { _wake.Release(); }
            catch (SemaphoreFullException) { /* Another report already woke the loop. */ }
        }
        return true;
    }

    private static IPAddress[] CurrentDns() =>
        NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up)
            .SelectMany(n => n.GetIPProperties().DnsAddresses.Cast<IPAddress>())
            .Where(ip => !ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any))
            .Distinct().OrderBy(ip => ip.ToString(), StringComparer.Ordinal).Take(MaxDnsServers).ToArray();

    /// <summary>
    /// Rewrites the persistent filters when the allowlist or DNS servers change. On failure the previous
    /// persistent set stays in force (a transaction never leaves a partial set).
    /// </summary>
    private void SyncPersistent()
    {
        var allowed = _allowlist.Current();
        _storeEnabled = allowed.Store;
        // A missing program has no WFP app ID; it is skipped until it exists.
        var images = allowed.Images.Where(File.Exists).ToArray();
        var dns = allowed.Dns ? CurrentDns() : Array.Empty<IPAddress>();
        var gnyida = allowed.Gnyida ? GnyidaImages(AppDomain.CurrentDomain.BaseDirectory) : Array.Empty<string>();
        string signature = string.Join("|", new[] { allowed.Dhcp ? "dhcp" : "", allowed.Ipv6 ? "ipv6" : "", allowed.Ncsi ? "ncsi" : "", allowed.Store ? "store" : "" }
            .Concat(gnyida).Concat(images).Concat(dns.Select(d => d.ToString())));
        // Someone deleting a GFocus filter or the sublayer (BFE tampering) forces a full reinstall.
        if (signature == _installed && GFocusFilters.PersistentIntact(_installedCount)) return;
        if (signature == _installed)
            _logger.LogWarning("[GFocus] Persistent filters were removed or changed outside Gnyida; reinstalling");
        var effective = new GFocusAllowed(allowed.Gnyida, allowed.Dhcp, allowed.Dns, images, allowed.Ipv6, allowed.Ncsi, allowed.Store);
        var rules = GFocusPolicy.Persistent(effective, gnyida, dns);
        GFocusFilters.InstallPersistent(rules);
        _installed = signature;
        _installedCount = rules.Count;
        _logger.LogInformation("[GFocus] Default deny in force; allowlist: {Gnyida}{Dhcp}{Dns}{Count} program(s)",
            allowed.Gnyida ? "gnyida, " : "", allowed.Dhcp ? "dhcp, " : "", allowed.Dns ? $"dns ({dns.Length}), " : "", images.Length);
    }

    protected override async Task ExecuteAsync(CancellationToken token)
    {
        try { _allowlist.EnsureFile(); }
        catch (Exception ex) { _logger.LogWarning(ex, "[GFocus] Allowlist file unavailable at {Path}", GFocusAllowlist.DefaultPath); }

        while (!token.IsCancellationRequested)
        {
            try
            {
                SyncPersistent();
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[GFocus] Could not install the persistent default deny; retrying");
                try { await Task.Delay(TimeSpan.FromSeconds(15), token).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
            }
        }

        try
        {
            using var traffic = new GFocusTraffic(_etwLogger);
            await traffic.StartAsync(token).ConfigureAwait(false);
            if (!traffic.Active)
                _logger.LogError("[GFocus] Network tracing unavailable; only the allowlist has network access");
            using var filters = new GFocusFilters();
            var guard = new GFocusGuard(_ancestry, traffic, new GFocusMedia(), filters);
            bool degraded = false, syncFailed = false;
            var nextSync = DateTime.UtcNow.AddSeconds(2);
            while (!token.IsCancellationRequested)
            {
                // Every 2 s, or 15 s after a failure: cheap timestamp and adapter checks, rare rewrites.
                if (DateTime.UtcNow >= nextSync)
                {
                    try
                    {
                        SyncPersistent();
                        syncFailed = false;
                        nextSync = DateTime.UtcNow.AddSeconds(2);
                    }
                    catch (Exception ex)
                    {
                        if (!syncFailed) _logger.LogError(ex, "[GFocus] Allowlist change not applied; previous allowlist stays in force");
                        syncFailed = true;
                        nextSync = DateTime.UtcNow.AddSeconds(15);
                    }
                }
                var batch = new List<GFocusReport>();
                while (batch.Count < MaxQueuedReports && _reports.TryDequeue(out var report)) batch.Add(report);
                var status = guard.Refresh(batch, _storeEnabled);
                Volatile.Write(ref _status, status);
                bool failed = status.Length == 1 && status[0].StartsWith("Only ", StringComparison.Ordinal);
                if (failed && !degraded) _logger.LogWarning("[GFocus] {Status}", status[0]);
                degraded = failed;
                try { await _wake.WaitAsync(750, token).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (Exception ex)
        {
            // Dynamic permits are gone with the session; the persistent filters keep blocking.
            _logger.LogError(ex, "[GFocus] Learning stopped; only loopback and the allowlist have network access");
        }
    }

    public override void Dispose()
    {
        _wake.Dispose();
        base.Dispose();
    }
}
