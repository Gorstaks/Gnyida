using System;
using System.Collections.Generic;
using System.ServiceProcess;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace Gnyida.Core
{
    /// <summary>
    /// Gnyida's firewall-backed protections (self network isolation, the inbound baseline) depend on
    /// Windows Firewall and the services under it. Disabling any of them silently turns filtering off
    /// or stalls it, so every 5 seconds this restores each one's Windows default start type and starts
    /// it if it is stopped. Every repair is logged. Firewall profiles and self-block rules are verified
    /// by <see cref="LocalFirewallPolicyService"/>.
    /// </summary>
    public sealed class FirewallDependencyGuard : BackgroundService
    {
        private const int Automatic = 2, Manual = 3;

        internal sealed class Dependency
        {
            internal Dependency(string name, int start, bool run, string purpose)
            {
                Name = name; Start = start; Run = run; Purpose = purpose;
            }
            internal string Name { get; }
            /// <summary>Windows default start type (2 automatic, 3 manual).</summary>
            internal int Start { get; }
            /// <summary>Must be running, not just startable.</summary>
            internal bool Run { get; }
            internal string Purpose { get; }
        }

        internal static readonly IReadOnlyList<Dependency> Dependencies = new[]
        {
            new Dependency("BFE", Automatic, true, "Base Filtering Engine, holds every firewall filter"),
            new Dependency("MpsSvc", Automatic, true, "Windows Defender Firewall"),
            new Dependency("mpsdrv", Manual, false, "Windows Defender Firewall authorization driver"),
            new Dependency("RpcSs", Automatic, true, "Remote Procedure Call, required by BFE"),
            new Dependency("RpcEptMapper", Automatic, true, "RPC endpoint mapper, required by BFE"),
            new Dependency("DcomLaunch", Automatic, true, "DCOM server process launcher, required by RPC"),
            new Dependency("NlaSvc", Automatic, true, "Network Location Awareness, selects the firewall profile"),
            new Dependency("Dhcp", Automatic, true, "DHCP client, automatic IP configuration"),
            new Dependency("Dnscache", Automatic, true, "DNS client, name resolution"),
            // Filtering works without WMI, but Gnyida's firewall policy script (NetSecurity cmdlets) and its
            // change watcher do not, so local GPO and IPsec rules could no longer be removed.
            new Dependency("Winmgmt", Automatic, true, "WMI, used by Gnyida's firewall policy cleanup"),
        };

        private readonly ILogger<FirewallDependencyGuard> _logger;
        private readonly HashSet<string> _failing = new(StringComparer.OrdinalIgnoreCase);

        public FirewallDependencyGuard(ILogger<FirewallDependencyGuard> logger) => _logger = logger;

        /// <summary>A start type is weakened when it is disabled (4) or later than the Windows default.</summary>
        internal static bool Weakened(int current, int expected) => current > expected;

        protected override async Task ExecuteAsync(CancellationToken token)
        {
            while (!token.IsCancellationRequested)
            {
                foreach (var dependency in Dependencies)
                {
                    try
                    {
                        Repair(dependency);
                        if (_failing.Remove(dependency.Name))
                            _logger.LogInformation("[FirewallGuard] {Service} is healthy again", dependency.Name);
                    }
                    catch (Exception ex) when (!(ex is OperationCanceledException))
                    {
                        if (_failing.Add(dependency.Name))
                            _logger.LogError(ex, "[FirewallGuard] Could not repair {Service} ({Purpose}); firewall protection may be degraded",
                                dependency.Name, dependency.Purpose);
                    }
                }
                try { await Task.Delay(TimeSpan.FromSeconds(5), token).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
        }

        private void Repair(Dependency dependency)
        {
            using (var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + dependency.Name, true))
            {
                if (key == null) throw new InvalidOperationException(dependency.Name + " is not registered");
                int current = key.GetValue("Start") is int value ? value : -1;
                if (current < 0 || Weakened(current, dependency.Start))
                {
                    key.SetValue("Start", dependency.Start, RegistryValueKind.DWord);
                    _logger.LogWarning("[FirewallGuard] {Service} start type was {Current}; restored to {Expected} ({Purpose})",
                        dependency.Name, current, dependency.Start, dependency.Purpose);
                }
            }
            if (!dependency.Run) return;
            using var controller = new ServiceController(dependency.Name);
            controller.Refresh();
            if (controller.Status == ServiceControllerStatus.Stopped)
            {
                _logger.LogWarning("[FirewallGuard] {Service} was stopped; starting it ({Purpose})", dependency.Name, dependency.Purpose);
                controller.Start();
            }
        }
    }
}
