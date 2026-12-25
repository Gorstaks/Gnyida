using System;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core;

/// <summary>
/// Removes what GFocus (the firewall, removed in 4.4.3) left behind. GFocus installed a persistent
/// WFP sublayer and filters that stayed in force at boot, while the service was stopped and after a
/// crash, plus Gnyida-GFocus-* Windows Firewall rules and %ProgramData%\Gnyida\gfocus-allow.txt.
/// Nothing here ever installs a filter: these paths only delete, so an upgraded or uninstalled
/// machine returns to the Windows default network policy and cannot be left offline by a leftover
/// default deny. Runs at every service start (idempotent) and again from uninstall cleanup.
/// </summary>
public static class GFocusCleanup
{
    /// <summary>Fixed by the retired GFocus release; service, setup and uninstall address the same objects.</summary>
    private static readonly Guid SubLayerKey = new("6b1d2f4e-8a37-4c95-b0e2-3f7a9c5d1e00");
    private const int MaxPersistentFilters = 2048;
    private const uint FilterNotFound = 0x80320003, SubLayerNotFound = 0x80320007;

    [StructLayout(LayoutKind.Sequential)]
    private struct Session
    {
        public Guid Key; public IntPtr Name, Description; public uint Flags, Timeout, Pid;
        public IntPtr Sid, Username; public int Kernel;
    }

    private const string Lib = "fwpuclnt.dll";
    [DllImport(Lib)] private static extern uint FwpmEngineOpen0(IntPtr server, uint auth, IntPtr identity, ref Session session, out IntPtr engine);
    [DllImport(Lib)] private static extern uint FwpmEngineClose0(IntPtr engine);
    [DllImport(Lib)] private static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport(Lib)] private static extern uint FwpmTransactionBegin0(IntPtr engine, uint flags);
    [DllImport(Lib)] private static extern uint FwpmTransactionCommit0(IntPtr engine);
    [DllImport(Lib)] private static extern uint FwpmTransactionAbort0(IntPtr engine);
    [DllImport(Lib)] private static extern uint FwpmFilterDeleteByKey0(IntPtr engine, ref Guid key);

    private static Guid PersistentFilterKey(int index)
    {
        var bytes = SubLayerKey.ToByteArray();
        int value = index + 1;
        bytes[14] = (byte)(value >> 8);
        bytes[15] = (byte)value;
        return new Guid(bytes);
    }

    private static void Check(uint code)
    {
        if (code != 0) throw new InvalidOperationException($"GFocus cleanup WFP error 0x{code:X8}");
    }

    /// <summary>
    /// Deletes the persistent GFocus sublayer and its baseline filters in one transaction.
    /// Missing objects are already gone, not an error. Throws when the filtering engine cannot
    /// be reached, so the caller retries; a machine with the baseline still in force stays blocked.
    /// </summary>
    public static void RemoveBaseline()
    {
        if (IntPtr.Size != 8) return; // GFocus required x64; nothing of it can exist elsewhere.
        var name = Marshal.StringToHGlobalUni("Gnyida GFocus cleanup");
        var engine = IntPtr.Zero;
        try
        {
            var session = new Session { Name = name, Flags = 0, Timeout = 3000 };
            Check(FwpmEngineOpen0(IntPtr.Zero, 10, IntPtr.Zero, ref session, out engine));
            Check(FwpmTransactionBegin0(engine, 0));
            try
            {
                for (int i = 0; i < MaxPersistentFilters; i++)
                {
                    var key = PersistentFilterKey(i);
                    uint deleted = FwpmFilterDeleteByKey0(engine, ref key);
                    if (deleted != FilterNotFound) Check(deleted);
                }
                var sub = SubLayerKey;
                uint removed = FwpmSubLayerDeleteByKey0(engine, ref sub);
                if (removed != SubLayerNotFound) Check(removed);
                Check(FwpmTransactionCommit0(engine));
            }
            catch { FwpmTransactionAbort0(engine); throw; }
        }
        finally
        {
            if (engine != IntPtr.Zero) FwpmEngineClose0(engine);
            Marshal.FreeHGlobal(name);
        }
    }

    /// <summary>
    /// Deletes the Gnyida-GFocus-* inbound allow rules the retired allowlist needed from the local
    /// Windows Firewall store. Returns the number of rules removed.
    /// </summary>
    public static int RemoveWindowsFirewallRules()
    {
        object? policyObject = null, rulesObject = null;
        try
        {
            policyObject = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", true)!);
            dynamic policy = policyObject!;
            rulesObject = policy.Rules;
            dynamic rules = rulesObject!;
            int removed = 0;
            // Inventory first; removing while enumerating the COM collection is unreliable.
            var names = new System.Collections.Generic.List<string>();
            foreach (dynamic entry in rules)
            {
                try
                {
                    string name = (string)entry.Name ?? "";
                    string group = (string)entry.Grouping ?? "";
                    if (name.StartsWith("Gnyida-GFocus-", StringComparison.Ordinal)
                        || string.Equals(group, "Gnyida GFocus", StringComparison.Ordinal))
                        names.Add(name);
                }
                finally { Release(entry); }
            }
            foreach (var name in names)
            {
                try { rules.Remove(name); removed++; }
                catch (COMException) { /* Already gone, or a read-only store; nothing recreates these rules. */ }
            }
            return removed;
        }
        finally
        {
            Release(rulesObject);
            Release(policyObject);
        }
    }

    /// <summary>Deletes the retired allowlist file. The protected ProgramData directory itself stays.</summary>
    public static void DeleteAllowlistFile()
    {
        try
        {
            string path = System.IO.Path.Combine(ProgramDataGuard.GnyidaRoot, "gfocus-allow.txt");
            if (System.IO.File.Exists(path)) System.IO.File.Delete(path);
        }
        catch (Exception ex) when (ex is System.IO.IOException or UnauthorizedAccessException)
        {
            BestEffort.Debug(ex, "GFocusCleanup.DeleteAllowlistFile()");
        }
    }

    /// <summary>Uninstall: Windows' own default firewall policy and rules.</summary>
    public static void RestoreWindowsDefaults()
    {
        object? policyObject = null;
        try
        {
            policyObject = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", true)!);
            dynamic policy = policyObject!;
            policy.RestoreLocalFirewallDefaults();
        }
        finally { Release(policyObject); }
    }

    private static void Release(object? value)
    {
        if (value != null && Marshal.IsComObject(value)) Marshal.ReleaseComObject(value);
    }
}

/// <summary>
/// One-shot upgrade cleanup: removes the retired GFocus persistent network baseline so machines
/// upgraded from a GFocus release do not keep a default-deny firewall with no service to manage it.
/// Retries until the filtering engine confirms removal (a failure leaves the machine blocked, which
/// is worse than a retry loop), then completes and never runs again until the next service start.
/// </summary>
public sealed class GFocusCleanupService : BackgroundService
{
    private static readonly TimeSpan RetryInterval = TimeSpan.FromSeconds(30);
    private readonly ILogger<GFocusCleanupService> _logger;

    public GFocusCleanupService(ILogger<GFocusCleanupService> logger) => _logger = logger;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Yield(); // never delay the rest of host startup
        bool failed = false;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                GFocusCleanup.RemoveBaseline();
                int rules = GFocusCleanup.RemoveWindowsFirewallRules();
                GFocusCleanup.DeleteAllowlistFile();
                if (failed || rules > 0)
                    _logger.LogWarning("[GFocus] Retired firewall baseline removed ({Count} Windows Firewall rule(s)); network policy is back to Windows defaults", rules);
                return;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                if (!failed) _logger.LogError(ex, "[GFocus] Could not remove the retired firewall baseline; the machine may stay offline. Retrying");
                failed = true;
                try { await Task.Delay(RetryInterval, stoppingToken).ConfigureAwait(false); }
                catch (OperationCanceledException) { return; }
            }
        }
    }
}
