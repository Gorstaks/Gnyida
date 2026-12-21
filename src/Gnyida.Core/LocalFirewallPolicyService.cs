using System;
using System.Management;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core
{
    public sealed class FirewallPolicyStatus
    {
        private string _json = "{\"PolicyCompliant\":false,\"Status\":\"not_verified\"}";
        private long _checkedUtcTicks;
        public string Json
        {
            get
            {
                var checkedAt = Interlocked.Read(ref _checkedUtcTicks);
                if (checkedAt > 0 && DateTime.UtcNow.Ticks - checkedAt > TimeSpan.FromMinutes(3).Ticks)
                    return "{\"PolicyCompliant\":false,\"Status\":\"verification_stale\"}";
                return Volatile.Read(ref _json);
            }
        }
        public void Update(string json)
        {
            Interlocked.Exchange(ref _json, json);
            Interlocked.Exchange(ref _checkedUtcTicks, DateTime.UtcNow.Ticks);
        }
    }

    /// <summary>Reconciles inbound defaults and reports effective/domain policy, never writing domain GPOs.</summary>
    public sealed class LocalFirewallPolicyService : BackgroundService
    {
        private readonly IWindowsFirewallPolicyBridge _bridge;
        private readonly FirewallPolicyStatus _status;
        private readonly ILogger<LocalFirewallPolicyService> _logger;
        private readonly DnsRepairService? _dnsPolicy;
        private readonly SemaphoreSlim _changed = new(0, 1);
        private readonly RepeatedStateLogGate _logGate = new();
        private static readonly TimeSpan LogReminder = TimeSpan.FromMinutes(15);
        public LocalFirewallPolicyService(IWindowsFirewallPolicyBridge bridge, FirewallPolicyStatus status,
            ILogger<LocalFirewallPolicyService> logger, DnsRepairService? dnsPolicy = null)
        { _bridge = bridge; _status = status; _logger = logger; _dnsPolicy = dnsPolicy; }
        private readonly WindowsFirewallLockdown _lockdown = new();
        private readonly GFocusAllowlist _allowlist = new();

        protected override Task ExecuteAsync(CancellationToken ct) => Task.Run(() => RunAsync(ct), ct);
        private async Task RunAsync(CancellationToken ct)
        {
            using var local = Watch(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy");
            using var group = Watch(@"SOFTWARE\Policies\Microsoft\WindowsFirewall");
            while (!ct.IsCancellationRequested)
            {
                // GFocus owns Windows Firewall rules: delete every rule that is not a Gnyida block or an
                // allowlist exception. Separate failure boundary so the inbound baseline still runs.
                try
                {
                    int deleted = _lockdown.Apply(_allowlist.Current());
                    if (deleted > 0) _logger.LogInformation("[FirewallPolicy] Deleted {Count} Windows Firewall rule(s) outside the GFocus allowlist", deleted);
                }
                catch (Exception ex) when (!(ex is OperationCanceledException))
                {
                    _logger.LogError(ex, "[FirewallPolicy] Could not remove Windows Firewall rules outside the GFocus allowlist; retrying");
                }
                try
                {
                    var json = await _bridge.RunAsync("Apply", ct).ConfigureAwait(false);
                    _status.Update(json);
                    using var result = JsonDocument.Parse(json);
                    var root = result.RootElement;
                    bool isCompliant = root.TryGetProperty("PolicyCompliant", out var compliant) && compliant.ValueKind == JsonValueKind.True;
                    // Every pass is still verified and published to the status object. Only the log line is
                    // thinned: a changed result logs at once, an unchanged one repeats as a 15-minute reminder.
                    bool log = _logGate.ShouldLog(StateSignature(root, isCompliant), DateTimeOffset.UtcNow, LogReminder);
                    if (!isCompliant)
                    {
                        if (log) _logger.LogError("[FirewallPolicy] Effective firewall policy has conflicts: {Result}", json);
                        else _logger.LogDebug("[FirewallPolicy] Effective firewall policy still has the same conflicts: {Result}", json);
                    }
                    else if (log) _logger.LogInformation("[FirewallPolicy] Effective self-blocks and inbound baseline verified: {Result}", json);
                    else _logger.LogDebug("[FirewallPolicy] Effective self-blocks and inbound baseline still verified: {Result}", json);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
                catch (Exception ex)
                {
                    _status.Update(JsonSerializer.Serialize(new { PolicyCompliant = false, Status = "verification_failed", Error = ex.Message }));
                    _logger.LogError(ex, "[FirewallPolicy] Policy reconciliation failed; protection is not verified. Retrying");
                }
                // Separate failure boundary: firewall trouble must not disable approved DNS policy.
                try
                {
                    if (_dnsPolicy != null)
                        foreach (var receipt in await _dnsPolicy.ReconcileApprovedAsync(ct).ConfigureAwait(false))
                            _logger.LogWarning("[DnsPolicy] Approved resolver reconciliation {Status}: {Detail}", receipt.Status, receipt.Detail);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
                catch (Exception ex) { _logger.LogError(ex, "Approved DNS policy reconciliation failed; no verified repair claim"); }
                try
                {
                    await _changed.WaitAsync(TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
                    // Coalesce registry notifications from a Windows update / policy refresh.
                    await Task.Delay(TimeSpan.FromSeconds(2), ct).ConfigureAwait(false);
                    while (_changed.Wait(0)) { }
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            }
        }

        // What makes two results the same state: compliance, the conflict list, and whether this pass changed anything.
        internal static string StateSignature(JsonElement root, bool compliant)
        {
            string conflicts = root.TryGetProperty("Conflicts", out var c) ? c.GetRawText() : "";
            string changed = root.TryGetProperty("Changed", out var ch) ? ch.GetRawText() : "";
            return (compliant ? "ok" : "conflict") + "|" + changed + "|" + conflicts;
        }

        // RegistryTreeChangeEvent cannot watch a key that does not exist (the Group Policy firewall
        // key is absent on machines without firewall policy). Watch the nearest existing ancestor:
        // a tree change on the ancestor also fires when the policy key is created.
        internal static string NearestExistingKey(string path)
        {
            string current = path;
            while (current.Length > 0)
            {
                try
                {
                    using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(current, false);
                    if (key != null) return current;
                }
                catch (Exception ex) when (ex is System.Security.SecurityException || ex is UnauthorizedAccessException || ex is ArgumentException)
                {
                    // An unreadable key cannot be proven to exist; fall through to its parent.
                    BestEffort.Debug(ex, "LocalFirewallPolicyService.NearestExistingKey()");
                }
                int cut = current.LastIndexOf('\\');
                if (cut <= 0) break;
                current = current.Substring(0, cut);
            }
            return path;
        }

        private ManagementEventWatcher? Watch(string path)
        {
            ManagementEventWatcher? watcher = null;
            try
            {
                string watched = NearestExistingKey(path);
                watcher = new ManagementEventWatcher(new ManagementScope(@"\\.\root\default"), new WqlEventQuery(
                    "SELECT * FROM RegistryTreeChangeEvent WHERE Hive='HKEY_LOCAL_MACHINE' AND RootPath='" + watched.Replace("\\", "\\\\") + "'"));
                watcher.EventArrived += (_, __) => { try { _changed.Release(); } catch (SemaphoreFullException ex) { _logger.LogDebug(ex, "[LocalFirewallPolicyService] Watch failed"); } };
                watcher.Start();
                return watcher;
            }
            catch (Exception ex)
            {
                watcher?.Dispose();
                _logger.LogWarning(ex, "[FirewallPolicy] Registry notifications unavailable; polling remains active every 15 seconds");
                return null;
            }
        }
    }
}
