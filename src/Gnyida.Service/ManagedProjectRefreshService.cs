using System;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Gnyida.Core;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace Gnyida.Service
{
    internal sealed class ManagedProjectRefreshService : BackgroundService
    {
        private readonly IWindowsFirewallPolicyBridge bridge;
        private readonly ILogger<ManagedProjectRefreshService> log;

        public ManagedProjectRefreshService(IWindowsFirewallPolicyBridge bridge, ILogger<ManagedProjectRefreshService> log)
        {
            this.bridge = bridge;
            this.log = log;
        }

        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            await Task.Delay(TimeSpan.FromSeconds(20), stoppingToken).ConfigureAwait(false);
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    if (IsUnrestricted())
                        await bridge.RunAsync("RefreshManagedProjects", stoppingToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { return; }
                catch (Exception ex) { log.LogWarning(ex, "GCenter permit refresh failed"); }
                await Task.Delay(TimeSpan.FromSeconds(90), stoppingToken).ConfigureAwait(false);
            }
        }

        private static bool IsUnrestricted()
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\GnyidaOwnerEgress");
            if (!(key?.GetValue("Activated") is string prefix) ||
                !(key.GetValue("Snapshot") is string snapshot)) return false;
            using var doc = JsonDocument.Parse(snapshot);
            var state = doc.RootElement;
            return state.TryGetProperty("InternetMode", out var mode) && mode.GetString() == "Unrestricted"
                && state.TryGetProperty("Prefix", out var saved) && saved.GetString() == prefix;
        }
    }
}
