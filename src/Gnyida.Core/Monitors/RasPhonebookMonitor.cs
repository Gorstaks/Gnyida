using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core
{
    /// <summary>
    /// Watches the Windows dial-up / VPN phonebooks (rasphone.pbk, machine-wide and per user). rasdial and
    /// rasphone dial only entries stored there, so malware that wants its own VPN or dial-up route has to
    /// write one first. An entry left behind outlives a dialer run that finished in a second, which a
    /// process sweep would miss.
    ///
    /// The first sweep reports entries that already exist (once); later sweeps report entries that appear.
    /// Removed entries are not reported. Observe-only, Tier2 / LogOnly: Gnyida never edits a phonebook.
    /// Reads are bounded (1 MiB per file) and share-tolerant.
    /// </summary>
    public sealed class RasPhonebookMonitor : BackgroundService
    {
        private static readonly TimeSpan ScanInterval = TimeSpan.FromSeconds(30);
        private const long MaxPhonebookBytes = 1024 * 1024;

        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<RasPhonebookMonitor> _logger;
        // Phonebook path -> entry names already reported.
        private readonly ConcurrentDictionary<string, HashSet<string>> _known = new(StringComparer.OrdinalIgnoreCase);

        public RasPhonebookMonitor(DetectionEngine detectionEngine, ILogger<RasPhonebookMonitor> logger)
        {
            _detectionEngine = detectionEngine;
            _logger = logger;
        }

        /// <summary>One phonebook entry: section name plus the fields that say where it dials.</summary>
        internal readonly struct PhonebookEntry
        {
            public PhonebookEntry(string name, string server, string type, string device)
            {
                Name = name; Server = server; Type = type; Device = device;
            }
            public string Name { get; }
            /// <summary>PhoneNumber= (VPN server or phone number).</summary>
            public string Server { get; }
            /// <summary>Type= (1 phone, 2 VPN, 3 direct, 4 Internet/PPPoE, 5 broadband).</summary>
            public string Type { get; }
            /// <summary>Device= (e.g. WAN Miniport (IKEv2)).</summary>
            public string Device { get; }
        }

        /// <summary>
        /// Parses rasphone.pbk text (INI form: "[Entry name]" then key=value lines). The first PhoneNumber,
        /// Type and Device in each section win. Pure (InternalsVisibleTo Gnyida.Tests).
        /// </summary>
        internal static List<PhonebookEntry> ParseEntries(string? text)
        {
            var result = new List<PhonebookEntry>();
            if (string.IsNullOrEmpty(text)) return result;

            string? name = null;
            string server = "", type = "", device = "";
            void Flush()
            {
                if (name != null) result.Add(new PhonebookEntry(name, server, type, device));
            }

            foreach (var raw in text!.Split('\n'))
            {
                var line = raw.Trim();
                if (line.Length == 0 || line[0] == ';') continue;
                if (line[0] == '[' && line[line.Length - 1] == ']')
                {
                    Flush();
                    name = line.Substring(1, line.Length - 2).Trim();
                    server = type = device = "";
                    continue;
                }
                if (name == null) continue;
                int eq = line.IndexOf('=');
                if (eq <= 0) continue;
                var key = line.Substring(0, eq).Trim();
                var value = line.Substring(eq + 1).Trim();
                if (server.Length == 0 && key.Equals("PhoneNumber", StringComparison.OrdinalIgnoreCase)) server = value;
                else if (type.Length == 0 && key.Equals("Type", StringComparison.OrdinalIgnoreCase)) type = value;
                else if (device.Length == 0 && key.Equals("Device", StringComparison.OrdinalIgnoreCase)) device = value;
            }
            Flush();
            return result;
        }

        /// <summary>Builds the Tier2 detection for one entry. Pure (InternalsVisibleTo Gnyida.Tests).</summary>
        internal static DetectionEvent BuildDetection(string phonebookPath, PhonebookEntry entry, bool presentAtStartup)
        {
            string target = entry.Server.Length > 0 ? entry.Server : "(no server)";
            string kind = entry.Type switch
            {
                "1" => "phone", "2" => "VPN", "3" => "direct", "4" => "Internet/PPPoE", "5" => "broadband",
                _ => "unknown type",
            };
            var metadata = new Dictionary<string, string>
            {
                ["Phonebook"] = phonebookPath,
                ["Entry"] = entry.Name,
                ["Server"] = entry.Server,
                ["EntryType"] = entry.Type,
            };
            if (entry.Device.Length > 0) metadata["Device"] = entry.Device;
            return new DetectionEvent
            {
                RuleName = presentAtStartup
                    ? "Remote Access: Dial-up/VPN Phonebook Entry Present"
                    : "Remote Access: New Dial-up/VPN Phonebook Entry",
                ProcessName = "unknown",
                ProcessId = 0,
                Confidence = presentAtStartup ? 0.45 : 0.60,
                Tier = DetectionTier.Tier2Indicator,
                AuthorizedResponse = ResponseAction.LogOnly,
                SignalType = SignalType.NetworkC2,
                Evidence = $"{kind} entry '{entry.Name}' dialing {target} in '{phonebookPath}'" +
                           (presentAtStartup ? " (present when Gnyida started)" : " (new)"),
                Reasoning = "rasdial/rasphone dial only phonebook entries, so a VPN or dial-up route set up by malware " +
                            "leaves one here. The file does not name the writer, so this is a Tier2 indicator only " +
                            "(LogOnly); it feeds correlation.",
                Metadata = metadata
            };
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[RasPhonebookMonitor] Started - dial-up/VPN phonebook entries, observe-only");
            try { await Task.Delay(TimeSpan.FromSeconds(20), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }

            bool firstSweep = true;
            while (!ct.IsCancellationRequested)
            {
                try { await SweepAsync(firstSweep, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[RasPhonebookMonitor] Sweep failed"); }
                firstSweep = false;
                try { await Task.Delay(ScanInterval, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
        }

        private async Task SweepAsync(bool firstSweep, CancellationToken ct)
        {
            foreach (var path in PhonebookPaths())
            {
                ct.ThrowIfCancellationRequested();
                string? text = ReadBounded(path);
                if (text == null) continue;

                var known = _known.GetOrAdd(path, _ => new HashSet<string>(StringComparer.OrdinalIgnoreCase));
                foreach (var entry in ParseEntries(text))
                {
                    bool isNew;
                    lock (known) { isNew = known.Add(entry.Name); }
                    if (!isNew) continue;
                    await _detectionEngine.EmitAsync(BuildDetection(path, entry, firstSweep)).ConfigureAwait(false);
                }
            }
        }

        private string? ReadBounded(string path)
        {
            try
            {
                var info = new FileInfo(path);
                if (!info.Exists) return null;
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                int len = (int)Math.Min(info.Length, MaxPhonebookBytes);
                var buffer = new byte[len];
                int read = 0;
                while (read < len)
                {
                    int n = fs.Read(buffer, read, len - read);
                    if (n <= 0) break;
                    read += n;
                }
                // rasphone.pbk is written as ANSI or UTF-16; detect the BOM, else read as the system ANSI page.
                if (read >= 2 && buffer[0] == 0xFF && buffer[1] == 0xFE)
                    return Encoding.Unicode.GetString(buffer, 2, read - 2);
                if (read >= 3 && buffer[0] == 0xEF && buffer[1] == 0xBB && buffer[2] == 0xBF)
                    return Encoding.UTF8.GetString(buffer, 3, read - 3);
                return Encoding.Default.GetString(buffer, 0, read);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[RasPhonebookMonitor] Could not read {Path}", path);
                return null;
            }
        }

        /// <summary>The machine-wide phonebook plus each user profile's phonebook.</summary>
        private IEnumerable<string> PhonebookPaths()
        {
            var paths = new List<string>();
            const string Relative = @"Microsoft\Network\Connections\Pbk\rasphone.pbk";
            try
            {
                var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                if (!string.IsNullOrEmpty(programData)) paths.Add(Path.Combine(programData, Relative));
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[RasPhonebookMonitor] ProgramData lookup failed"); }

            try
            {
                var usersDir = Path.Combine(Environment.GetEnvironmentVariable("SystemDrive") ?? "C:", "Users");
                if (Directory.Exists(usersDir))
                {
                    foreach (var dir in Directory.GetDirectories(usersDir))
                    {
                        var name = Path.GetFileName(dir);
                        if (name.Equals("Public", StringComparison.OrdinalIgnoreCase) ||
                            name.Equals("Default", StringComparison.OrdinalIgnoreCase) ||
                            name.Equals("Default User", StringComparison.OrdinalIgnoreCase) ||
                            name.Equals("All Users", StringComparison.OrdinalIgnoreCase))
                            continue;
                        paths.Add(Path.Combine(dir, "AppData", "Roaming", Relative));
                    }
                }
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[RasPhonebookMonitor] Profile enumeration failed"); }
            return paths;
        }
    }
}
