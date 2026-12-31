using System;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core
{
    /// <summary>
    /// Periodic health check: process stats, memory, handles, log file size,
    /// quarantine count, thread pool availability.
    /// </summary>
    public sealed class GnyidaHealthCheck : BackgroundService
    {
        private readonly ILogger<GnyidaHealthCheck> _logger;
        private readonly JsonlEventLogger _eventLogger;
        private readonly GnyidaMetrics _metrics;
        private static readonly TimeSpan Interval = TimeSpan.FromMinutes(5);

        public GnyidaHealthCheck(
            ILogger<GnyidaHealthCheck> logger,
            JsonlEventLogger eventLogger,
            GnyidaMetrics metrics)
        {
            _logger = logger;
            _eventLogger = eventLogger;
            _metrics = metrics;
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[GnyidaHealthCheck] Started (interval: {Interval})", Interval);

            do
            {
                try
                {
                    using var proc = Process.GetCurrentProcess();
                    var workingSetMb = proc.WorkingSet64 / (1024.0 * 1024.0);
                    var handleCount = proc.HandleCount;
                    var threadCount = proc.Threads.Count;

                    // Log file size (use configured path from logger)
                    double logFileSizeMb = 0;
                    var logPath = _eventLogger.LogFilePath;
                    if (File.Exists(logPath))
                    {
                        logFileSizeMb = new FileInfo(logPath).Length / (1024.0 * 1024.0);
                    }

                    // Quarantine count (derive from log directory)
                    int quarantineCount = 0;
                    var logDir = Path.GetDirectoryName(logPath);
                    var quarantineDir = logDir != null ? Path.Combine(logDir, "Quarantine") : null;
                    if (quarantineDir != null && Directory.Exists(quarantineDir))
                    {
                        quarantineCount = System.Linq.Enumerable.Count(Directory.EnumerateFiles(quarantineDir));
                    }

                    // Thread pool
                    ThreadPool.GetAvailableThreads(out int workerThreads, out int ioThreads);

                    var health = new
                    {
                        WorkingSetMB = workingSetMb,
                        PrivateMB = proc.PrivateMemorySize64 / 1048576d,
                        ManagedMB = GC.GetTotalMemory(false) / 1048576d,
                        Gen2Collections = GC.CollectionCount(2),
                        HandleCount = handleCount,
                        ThreadCount = threadCount,
                        LogFileSizeMB = logFileSizeMb,
                        QuarantinedFiles = quarantineCount,
                        AvailableWorkerThreads = workerThreads,
                        AvailableIOThreads = ioThreads,
                        Uptime = (DateTime.UtcNow - proc.StartTime.ToUniversalTime()).ToString(@"d\.hh\:mm\:ss"),
                        DetectionsTotal = _metrics.GetDetectionsCount(),
                        ResponsesTotal = _metrics.GetResponsesCount(),
                        AuditIntegrityDegraded = _eventLogger.AuditIntegrityDegraded,
                        LoggerDroppedEvents = _eventLogger.DroppedEvents
                    };

                    await _eventLogger.LogEventAsync("health", health, ct);

                    // Warn if resources are getting high
                    if (workingSetMb > 500)
                        _logger.LogWarning("[GnyidaHealthCheck] High memory usage: {MB:F0}MB", workingSetMb);
                    if (handleCount > 5000)
                        _logger.LogWarning("[GnyidaHealthCheck] High handle count: {Handles}", handleCount);
                    if (logFileSizeMb > 40)
                        _logger.LogWarning("[GnyidaHealthCheck] Log file approaching rotation threshold: {MB:F0}MB", logFileSizeMb);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogError(ex, "[GnyidaHealthCheck] Error"); }

                try
                {
                    await Task.Delay(Interval, ct);
                }
                catch (OperationCanceledException) { break; }
            }
            while (!ct.IsCancellationRequested);
        }
    }
}
