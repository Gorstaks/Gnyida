// System Integrity Monitor Group - firewall, secure boot, scheduled tasks, TLS certificates, UAC, WMI persistence, and boot integrity

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace Gnyida.Core
{


    // 
    // WMI Persistence Monitor - filter + consumer + binding (T1546.003)
    // v2.2.8: names alone are spoofable. Snapshot the triple across
    // root\subscription and root\default. Hostile CommandLine / ActiveScript
    // consumers are a persistence terminal, not LogOnly wallpaper.
    // 
    public sealed class WmiPersistenceMonitor : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<WmiPersistenceMonitor> _logger;
        private readonly HashSet<string> _baselineSubscriptions = new(StringComparer.OrdinalIgnoreCase);

        public WmiPersistenceMonitor(DetectionEngine de, ILogger<WmiPersistenceMonitor> l) { _detectionEngine = de; _logger = l; }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[WmiPersistenceMonitor] Started - filter/consumer/binding triple");
            SnapshotSubscriptions(_baselineSubscriptions);

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(30000, ct);
                    var current = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    SnapshotSubscriptions(current);
                    foreach (var sub in current.Except(_baselineSubscriptions))
                    {
                        bool hostile = WmiPersistenceSignals.LooksHostile(sub);
                        int pid = WmiPersistenceSignals.TryGetLiveWmiHostPid();
                        if (hostile)
                            WmiPersistenceSignals.MarkHostileObserved();

                        await _detectionEngine.EmitAsync(new DetectionEvent
                        {
                            RuleName = hostile
                                ? "WMI Persistence: Hostile Event Subscription"
                                : "Persistence: New WMI Event Subscription",
                            Evidence = hostile
                                ? $"Hostile WMI persistence object: '{sub}'"
                                : $"New WMI event subscription detected: '{sub}'",
                            Reasoning = hostile
                                ? "A WMI __EventFilter / EventConsumer / __FilterToConsumerBinding was created " +
                                  "whose command or script executes a LOLBin or user-writable payload (T1546.003). " +
                                  "WmiPrvSE.exe / scrcons.exe will run it as SYSTEM with no autorun entry."
                                : "A new WMI event subscription was created. Name-only consumers without an executable " +
                                  "command are observe fuel; the filter+consumer+binding triple is the implant.",
                            Confidence = hostile ? 0.92 : 0.75,
                            Tier = hostile ? DetectionTier.Tier1Behavioral : DetectionTier.Tier2Indicator,
                            AuthorizedResponse = ResponseAction.LogOnly,
                            ProcessName = pid > 4 ? "WmiPrvSE.exe" : "SYSTEM",
                            ProcessId = pid,
                            SignalType = SignalType.SecurityEvasion,
                            // Terminal WmiPersistence only for the hostile branch (rule name
                            // "WMI Persistence: Hostile Event Subscription" matches a fragment).
                            // The non-hostile "Persistence: New WMI Event Subscription" matches no
                            // fragment and stays non-terminal today - keep it null.
                            Family = hostile ? (TerminalFamily?)TerminalFamily.WmiPersistence : null,
                            Metadata = new Dictionary<string, string>
                            {
                                { "WmiSnapshotKey", sub },
                                { "HostileConsumer", hostile ? "true" : "false" },
                            }
                        });
                        _baselineSubscriptions.Add(sub);
                    }
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[WmiPersistenceMonitor] Error"); }
            }
        }

        internal static void SnapshotSubscriptions(HashSet<string> target)
        {
            foreach (var ns in WmiPersistenceSignals.SubscriptionNamespaces)
            {
                SnapshotClass(target, ns, "__EventFilter", "filter",
                    o => Combine(o, "Name", "Query"));
                SnapshotClass(target, ns, "CommandLineEventConsumer", "cmdConsumer",
                    o => Combine(o, "Name", "CommandLineTemplate", "ExecutablePath"));
                SnapshotClass(target, ns, "ActiveScriptEventConsumer", "scriptConsumer",
                    o => Combine(o, "Name", "ScriptText", "ScriptingEngine"));
                SnapshotClass(target, ns, "__EventConsumer", "consumer",
                    o => Combine(o, "Name", "__CLASS"));
                SnapshotClass(target, ns, "__FilterToConsumerBinding", "binding",
                    o => Combine(o, "Filter", "Consumer"));
            }
        }

        private static void SnapshotClass(
            HashSet<string> target, string ns, string className, string kind,
            Func<ManagementBaseObject, string> detail)
        {
            try
            {
                using var searcher = new ManagementObjectSearcher(ns, "SELECT * FROM " + className);
                searcher.Options.Timeout = TimeSpan.FromSeconds(8);
                foreach (ManagementObject obj in searcher.Get())
                {
                    try
                    {
                        var name = obj["Name"]?.ToString()
                                   ?? obj["Filter"]?.ToString()
                                   ?? obj.GetHashCode().ToString();
                        target.Add(WmiPersistenceSignals.SnapshotKey(kind, ns, name, detail(obj)));
                    }
                    catch (Exception ex) { BestEffort.Debug(ex, "WmiPersistenceMonitor.SnapshotClass #1"); }
                    finally { obj.Dispose(); }
                }
            }
            catch (Exception ex) { BestEffort.Debug(ex, "WmiPersistenceMonitor.SnapshotClass #2"); }
        }

        private static string Combine(ManagementBaseObject obj, params string[] props)
        {
            var parts = new List<string>(props.Length);
            foreach (var p in props)
            {
                try
                {
                    var v = obj[p]?.ToString();
                    if (!string.IsNullOrWhiteSpace(v))
                        parts.Add(v!);
                }
                catch (Exception ex) { BestEffort.Debug(ex, "WmiPersistenceMonitor.Combine"); }
            }
            return string.Join(" ", parts);
        }
    }
}
