using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace Gnyida.Core
{

    // 
    // Traffic Volume Baseline - detects anomalous upload spikes from NIC-level implants
    // Monitors raw network interface BytesSent to catch exfiltration invisible to process monitoring
    // 
    public sealed class TrafficVolumeBaseline : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly GnyidaConfig _config;
        private readonly ILogger<TrafficVolumeBaseline> _logger;

        private readonly List<long> _baselineSamples = new();
        private long _lastBytesSent;
        private bool _baselineComplete;
        private double _baselineAverage;

        private const int BaselinePeriodSamples = 10; // 10 samples x 30s = 5 minutes
        private const double SpikeMultiplier = 3.0;

        public TrafficVolumeBaseline(DetectionEngine de, GnyidaConfig config, ILogger<TrafficVolumeBaseline> l)
        {
            _detectionEngine = de; _config = config; _logger = l;
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[TrafficVolumeBaseline] Started");

            // Initialize last bytes sent
            _lastBytesSent = GetTotalBytesSent();

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(30000, ct);

                    var currentBytesSent = GetTotalBytesSent();
                    var delta = currentBytesSent - _lastBytesSent;
                    _lastBytesSent = currentBytesSent;

                    if (delta < 0) delta = 0; // Counter reset

                    if (!_baselineComplete)
                    {
                        _baselineSamples.Add(delta);
                        if (_baselineSamples.Count >= BaselinePeriodSamples)
                        {
                            _baselineAverage = _baselineSamples.Average();
                            _baselineComplete = true;
                            _logger.LogInformation(
                                "[TrafficVolumeBaseline] Baseline complete: avg {Avg:F0} bytes/30s over {N} samples",
                                _baselineAverage, _baselineSamples.Count);
                        }
                        continue;
                    }

                    // After baseline: check for spikes
                    if (_baselineAverage > 0 && delta > _baselineAverage * SpikeMultiplier)
                    {
                        // v1.9.9: Torrent seeding / P2P / downloaders explain most home-user spikes.
                        // Observe only - never Exfil terminal, never Tier1.
                        if (BulkTransferNoise.IsAnyBulkTransferProcessRunning(out var bulkClient))
                        {
                            await _detectionEngine.EmitAsync(new DetectionEvent
                            {
                                RuleName = "Traffic Anomaly: Bulk Transfer Upload (Observe)",
                                Evidence =
                                    $"Upload bytes in last 30s: {delta:N0} while bulk-transfer client '{bulkClient}' is running " +
                                    $"(baseline avg: {_baselineAverage:N0}).",
                                Reasoning =
                                    "Upload volume spike coincides with a known torrent/P2P/downloader. " +
                                    "Seeding and bulk transfers are normal user activity - observe only.",
                                Confidence = 0.40,
                                Tier = DetectionTier.Tier2Indicator,
                                AuthorizedResponse = ResponseAction.LogOnly,
                                ProcessName = bulkClient ?? "SYSTEM",
                                ProcessId = 0,
                                SignalType = SignalType.Generic,
                                Metadata = new Dictionary<string, string>
                                {
                                    ["BulkTransfer"] = "true",
                                    ["BulkTransferClient"] = bulkClient ?? "",
                                    ["ObserveOnly"] = "true",
                                    ["WeakObserveSeed"] = "true",
                                    ["ActualBytes"] = delta.ToString(),
                                    ["BaselineAvg"] = _baselineAverage.ToString("F0"),
                                    ["Ratio"] = (delta / _baselineAverage).ToString("F1")
                                }
                            });
                        }
                        else
                        {
                            await _detectionEngine.EmitAsync(new DetectionEvent
                            {
                                RuleName = "Traffic Anomaly: Upload Volume Spike Detected",
                                Evidence = $"Upload bytes in last 30s: {delta:N0} (baseline avg: {_baselineAverage:N0}, " +
                                           $"threshold: {_baselineAverage * SpikeMultiplier:N0}, ratio: {delta / _baselineAverage:F1}x)",
                                Reasoning =
                                    "Network upload volume exceeded 3x the baseline average (no known bulk-transfer client detected). " +
                                    "Observe-only host-wide signal - not process-attributed. " +
                                    "May indicate heavy upload or rare process-invisible stack abuse; does not alone authorize response.",
                                Confidence = 0.55,
                                Tier = DetectionTier.Tier2Indicator,
                                AuthorizedResponse = ResponseAction.LogOnly,
                                ProcessName = "SYSTEM",
                                ProcessId = 0,
                                SignalType = SignalType.Generic,
                                Metadata = new Dictionary<string, string>
                                {
                                    ["ActualBytes"] = delta.ToString(),
                                    ["BaselineAvg"] = _baselineAverage.ToString("F0"),
                                    ["Ratio"] = (delta / _baselineAverage).ToString("F1"),
                                    ["ObserveOnly"] = "true",
                                    ["WeakObserveSeed"] = "true"
                                }
                            });
                        }
                    }

                    // Slowly adapt baseline (exponential moving average)
                    _baselineAverage = _baselineAverage * 0.9 + delta * 0.1;
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[TrafficVolumeBaseline] Error"); }
            }
        }

        /// <summary>
        /// Bytes sent on every up, non-loopback, NON-tunnel adapter. With a VPN active the same
        /// payload is counted once on the tunnel adapter (plaintext) and again on the physical
        /// adapter (encrypted), so summing both doubled the volume on every VPN connect and broke
        /// the baseline. Counting only non-tunnel adapters measures what actually leaves the host.
        /// </summary>
        private static long GetTotalBytesSent()
        {
            long total = 0;
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    if (VpnTunnelClassifier.IsTunnel(ni)) continue;
                    var stats = ni.GetIPStatistics();
                    total += stats.BytesSent;
                }
            }
            catch (Exception ex) { BestEffort.Debug(ex, "TrafficVolumeBaseline.GetTotalBytesSent()"); }
            return total;
        }
    }
}
