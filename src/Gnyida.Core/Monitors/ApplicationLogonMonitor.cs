using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;

using System.Linq;
using System.Net;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace Gnyida.Core
{
    // Independent of the Security log. Application data never enters the Windows isolation tracker.
    public sealed class ApplicationLogonMonitor : BackgroundService, ISensorProgressSource
    {
        public SensorProgress Progress { get; } = new(TimeSpan.FromSeconds(105)) { Scope = "Application log and installed OpenSSH sign-in channels" };
        private readonly DetectionEngine _engine;
        private readonly ILogger<ApplicationLogonMonitor> _logger;
        private readonly Channel[] _channels =
        {
            new("OpenSSH/Operational", "OpenSSH", 4),
            new("Application", "SQL Server", 18456)
        };

        public ApplicationLogonMonitor(DetectionEngine engine, ILogger<ApplicationLogonMonitor> logger)
        {
            _engine = engine;
            _logger = logger;
        }

        private sealed class Channel
        {
            internal readonly string Path, Name;
            internal readonly int Id;
            internal readonly LoginLogHealth Health = new();
            internal long Cursor;
            internal bool Seen;
            internal DateTime RetryAfter;
            internal BruteForceTracker Local = new();
            internal DistributedLogonTracker Distributed = new();

            internal Channel(string path, string name, int id)
            {
                Path = path;
                Name = name;
                Id = id;
            }
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                bool complete = true;
                foreach (var channel in _channels)
                {
                    if (DateTime.UtcNow < channel.RetryAfter) { complete = false; continue; }
                    List<DetectionEvent> findings;
                    try
                    {
                        findings = Read(channel, ct);
                        var recovery = channel.Health.Update(channel.Name, true);
                        if (recovery != null) findings.Insert(0, recovery);
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
                    catch (Exception ex)
                    {
                        channel.RetryAfter = DateTime.UtcNow.AddMinutes(1);
                        if (ex is EventLogNotFoundException && !channel.Seen && channel.Id == 4 && !SshInstalled())
                        {
                            channel.RetryAfter = DateTime.MinValue;
                            continue; // Optional component absent on most workstations.
                        }
                        complete = false;
                        Progress.Failed(channel.Name + " " + ex.GetType().Name);
                        _logger.LogDebug(ex, "Unable to process {Channel} sign-in events", channel.Name);
                        var gap = channel.Health.Update(channel.Name, false);
                        if (gap == null) continue;
                        findings = new List<DetectionEvent> { gap };
                    }
                    foreach (var finding in findings)
                    {
                        ct.ThrowIfCancellationRequested();
                        try { await _engine.EmitAsync(finding).ConfigureAwait(false); }
                        catch (Exception ex) when (!(ex is OperationCanceledException))
                        {
                            _logger.LogWarning(ex, "Unable to deliver {Channel} sign-in notice", channel.Name);
                        }
                    }
                }
                if (complete && !ct.IsCancellationRequested) Progress.Succeeded();
                await Task.Delay(TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
            }
        }

        private static bool SshInstalled()
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\sshd");
            return key != null;
        }

        private static List<DetectionEvent> Read(Channel channel, CancellationToken ct)
        {
            using var config = new EventLogConfiguration(channel.Path);
            channel.Seen = true;
            if (!config.IsEnabled) throw new InvalidOperationException("Channel disabled");
            var findings = new List<DetectionEvent>();
            if (channel.Cursor > 0)
            {
                using var tail = new EventLogReader(new EventLogQuery(channel.Path, PathType.LogName, "*") { ReverseDirection = true });
                using var latest = tail.ReadEvent();
                if (BruteForceLogonMonitor.LogRestarted(channel.Cursor, latest?.RecordId ?? 0))
                {
                    channel.Cursor = 0;
                    channel.Local = new BruteForceTracker();
                    channel.Distributed = new DistributedLogonTracker();
                }
            }
            var filter = FormattableString.Invariant(
                $"*[System[EventRecordID > {channel.Cursor} and EventID={channel.Id} and TimeCreated[timediff(@SystemTime) <= 120000]]]");
            using var reader = new EventLogReader(new EventLogQuery(channel.Path, PathType.LogName, filter));
            for (int i = 0; i < 2048; i++)
            {
                ct.ThrowIfCancellationRequested();
                using var record = reader.ReadEvent();
                if (record == null) break;
                if (!record.RecordId.HasValue || record.RecordId.Value <= channel.Cursor) continue;
                channel.Cursor = record.RecordId.Value;
                if (!record.TimeCreated.HasValue) continue;
                var values = record.Properties.Take(8).Select(p => p.Value as string ?? "").ToArray();
                var item = Parse(record.ProviderName ?? "", record.Id, record.TimeCreated.Value.ToUniversalTime(), values);
                if (!item.HasValue) continue;
                var spread = channel.Distributed.Observe(item.Value, channel.Name);
                if (spread != null) findings.Add(spread);
                var verdict = channel.Local.Observe(item.Value);
                if (verdict.Kind != BruteForceKind.None)
                    findings.Add(LoginNotice.Create("Repeated application sign-in failures", channel.Name,
                        $"{verdict.Failures} failures from {verdict.Source} across {verdict.DistinctAccounts} account(s) in {verdict.WindowSeconds} seconds. Check saved credentials and service configuration."));
            }
            return findings;
        }

        private static readonly Regex SshFailure = new(
            @"^(?:sshd(?:-session)?(?:\[\d+\])?: )?Failed password for (?:invalid user )?(?<user>\S{1,256}) from (?<ip>[a-fA-F0-9:.]+) port \d{1,5}(?: ssh2)?(?: \[preauth\])?$",
            RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));

        internal static LogonObservation? Parse(string provider, int id, DateTime utc, params string[] fields)
        {
            string account, source;
            if (id == 4 && provider.Equals("OpenSSH", StringComparison.OrdinalIgnoreCase))
            {
                if (fields.Length < 2 || (fields[0] != "sshd" && fields[0] != "sshd-session") || fields[1].Length > 1024) return null;
                var match = SshFailure.Match(fields[1]);
                if (!match.Success) return null;
                account = match.Groups["user"].Value;
                source = match.Groups["ip"].Value;
            }
            else if (id == 18456 && (provider.Equals("MSSQLSERVER", StringComparison.OrdinalIgnoreCase) ||
                     provider.StartsWith("MSSQL$", StringComparison.OrdinalIgnoreCase)))
            {
                if (fields.Length < 3) return null;
                account = fields[0].Trim();
                var client = fields[2].Trim();
                if (!client.StartsWith("[CLIENT:", StringComparison.OrdinalIgnoreCase) || !client.EndsWith("]", StringComparison.Ordinal)) return null;
                source = client.Substring(8, client.Length - 9).Trim();
            }
            else return null;
            if (account.Length == 0 || account.Length > 256 || account.Any(char.IsControl) ||
                source.Length > 64 || (!source.Contains(":") && source.Count(c => c == '.') != 3) ||
                !IPAddress.TryParse(source, out _)) return null;
            var ip = BruteForceTracker.NormalizeSource(source);
            return ip.Length == 0 ? null : new LogonObservation(utc, ip, account, false);
        }
    }
}
