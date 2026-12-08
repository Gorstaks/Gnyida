// Canary File Monitor - decoy documents in every user profile that ransomware touches early.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace Gnyida.Core
{
    /// <summary>
    /// Plants hidden decoy documents in the Desktop, Documents and Pictures folders of every local
    /// user profile and raises a kill-grade detection when one is deleted, renamed or rewritten.
    ///
    /// Why it looks like this:
    /// - The service runs as LocalSystem, so SpecialFolder.Desktop resolves to the SYSTEM profile,
    ///   which ransomware skips. Profiles are therefore read from the ProfileList registry key.
    /// - Most ransomware encrypts in place, so content is compared by SHA-256, not only existence.
    ///   Comparing content (not LastWriteTime) also ignores harmless touches by backup/indexing tools.
    /// - Names and content are derived from the machine GUID, so they are stable across restarts
    ///   (no pile-up of decoys) but differ between machines (no fixed fingerprint to skip).
    /// - Names start with '!', '0' or '_' so a directory walker reaches them before real files.
    /// - A file at a decoy name whose content is not ours is treated as user data and never touched.
    /// - After a hit the decoy is re-planted so later encryption passes are caught too.
    /// </summary>
    public sealed class CanaryFileMonitor : BackgroundService
    {
        internal const string LegacyCanaryName = ".~gnyida_canary.tmp";
        internal const string LegacyCanaryContent = "GNYIDA_CANARY";

        internal const string RuleDeleted = "Canary File: Deleted";
        internal const string RuleRenamed = "Canary File: Renamed";
        internal const string RuleModified = "Canary File: Modified";

        internal const int DecoysPerDirectory = 2;

        internal static readonly string[] ProfileSubfolders = { "Desktop", "Documents", "Pictures" };

        internal static readonly string[] DecoyNamePool =
        {
            "!Invoices_Archive.xlsx",
            "!Tax_Return_Scan.pdf",
            "!Passwords_Backup.docx",
            "!Recovery_Codes.docx",
            "!Family_Photos_Index.xlsx",
            "0_Bank_Statements.pdf",
            "0_Contracts_Signed.docx",
            "0_Payroll_Summary.xlsx",
            "_Budget_Planning.xlsx",
            "_Insurance_Policy.pdf",
        };

        private static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(10);
        private static readonly TimeSpan RescanInterval = TimeSpan.FromMinutes(10);
        private static readonly TimeSpan AlertCooldown = TimeSpan.FromSeconds(60);

        internal enum CanaryState { Intact, Deleted, Renamed, Modified }

        private sealed class Decoy
        {
            public string Path = "";
            public byte[] ExpectedHash = Array.Empty<byte>();
            public string? RenamedTo;
            public DateTime LastAlertUtc = DateTime.MinValue;
        }

        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<CanaryFileMonitor> _logger;
        private readonly object _lock = new();
        private readonly Dictionary<string, Decoy> _decoys = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, FileSystemWatcher> _watchers = new(StringComparer.OrdinalIgnoreCase);
        private readonly SemaphoreSlim _wake = new(0, 1);
        private string _secret = "";

        public CanaryFileMonitor(DetectionEngine de, ILogger<CanaryFileMonitor> l) { _detectionEngine = de; _logger = l; }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[CanaryFileMonitor] Started");
            _secret = ReadMachineSecret();
            RemoveLegacyCanaries();
            Refresh();
            var lastRescan = DateTime.UtcNow;

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await _wake.WaitAsync(PollInterval, ct).ConfigureAwait(false);
                    await CheckAllAsync().ConfigureAwait(false);

                    if (DateTime.UtcNow - lastRescan > RescanInterval)
                    {
                        Refresh();
                        lastRescan = DateTime.UtcNow;
                    }
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[CanaryFileMonitor] Error"); }
            }
        }

        public override void Dispose()
        {
            lock (_lock)
            {
                foreach (var w in _watchers.Values)
                {
                    try { w.Dispose(); } catch { /* best effort */ }
                }
                _watchers.Clear();
            }
            _wake.Dispose();
            base.Dispose();
        }

        // 
        // Planting and watching
        // 

        private void Refresh()
        {
            var dirs = ResolveTargetDirectories(ReadProfileDirectories(), ProcessOwnFolders(), Directory.Exists);
            int planted = 0;
            foreach (var dir in dirs)
            {
                planted += PlantInDirectory(dir);
                EnsureWatcher(dir);
            }
            _logger.LogDebug("[CanaryFileMonitor] Tracking {Count} decoys in {Dirs} folders (+{New} new)",
                _decoys.Count, dirs.Count, planted);
        }

        private int PlantInDirectory(string dir)
        {
            int tracked = 0, added = 0;
            foreach (var name in OrderDecoyNames(_secret, dir))
            {
                if (tracked >= DecoysPerDirectory) break;
                var path = Path.Combine(dir, name);

                lock (_lock)
                {
                    if (_decoys.ContainsKey(path)) { tracked++; continue; }
                }

                var content = BuildDecoyContent(_secret, path);
                var expected = Sha256(content);
                try
                {
                    if (File.Exists(path))
                    {
                        // Only adopt a file that is byte-for-byte ours. Anything else is user data.
                        var actual = TryHashFile(path);
                        if (actual == null || !actual.SequenceEqual(expected)) continue;
                    }
                    else
                    {
                        WriteDecoy(path, content, createNew: true);
                        added++;
                    }

                    lock (_lock)
                    {
                        _decoys[path] = new Decoy { Path = path, ExpectedHash = expected };
                    }
                    tracked++;
                }
                catch (Exception ex)
                {
                    _logger.LogDebug(ex, "[CanaryFileMonitor] Could not plant {Path}", path);
                }
            }
            return added;
        }

        private void EnsureWatcher(string dir)
        {
            lock (_lock)
            {
                if (_watchers.ContainsKey(dir)) return;
            }
            try
            {
                var w = new FileSystemWatcher(dir)
                {
                    Filter = "*",
                    IncludeSubdirectories = false,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                    InternalBufferSize = 16 * 1024,
                };
                w.Changed += (_, e) => OnFsEvent(e.FullPath, null);
                w.Deleted += (_, e) => OnFsEvent(e.FullPath, null);
                w.Renamed += (_, e) => OnFsEvent(e.OldFullPath, e.FullPath);
                w.Error += (_, _) => Wake(); // buffer overflow: fall back to a full check
                w.EnableRaisingEvents = true;
                lock (_lock) { _watchers[dir] = w; }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[CanaryFileMonitor] Watcher failed for {Dir}; polling only", dir);
            }
        }

        private void OnFsEvent(string path, string? renamedTo)
        {
            lock (_lock)
            {
                if (!_decoys.TryGetValue(path, out var d)) return;
                if (renamedTo != null) d.RenamedTo = renamedTo;
            }
            Wake();
        }

        private void Wake()
        {
            try { _wake.Release(); }
            catch (SemaphoreFullException) { /* a check is already pending */ }
            catch (ObjectDisposedException) { /* shutting down */ }
        }

        // 
        // Checking
        // 

        private async Task CheckAllAsync()
        {
            Decoy[] snapshot;
            lock (_lock) { snapshot = _decoys.Values.ToArray(); }

            foreach (var d in snapshot)
            {
                bool exists = File.Exists(d.Path);
                byte[]? actual = exists ? TryHashFile(d.Path) : null;
                string? renamedTo;
                lock (_lock) { renamedTo = d.RenamedTo; }

                var state = Classify(exists, actual, d.ExpectedHash, renamedTo);
                if (state == CanaryState.Intact) continue;

                var now = DateTime.UtcNow;
                if (now - d.LastAlertUtc >= AlertCooldown)
                {
                    d.LastAlertUtc = now;
                    await _detectionEngine.EmitAsync(BuildDetection(state, d.Path, renamedTo)).ConfigureAwait(false);
                }

                Replant(d);
            }
        }

        private void Replant(Decoy d)
        {
            try
            {
                WriteDecoy(d.Path, BuildDecoyContent(_secret, d.Path), createNew: false);
                lock (_lock) { d.RenamedTo = null; }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[CanaryFileMonitor] Re-plant failed for {Path}", d.Path);
            }
        }

        internal static DetectionEvent BuildDetection(CanaryState state, string path, string? renamedTo)
        {
            string rule, evidence;
            double confidence;
            switch (state)
            {
                case CanaryState.Modified:
                    rule = RuleModified;
                    evidence = $"Canary file content was rewritten: {path}";
                    confidence = 0.95;
                    break;
                case CanaryState.Renamed:
                    rule = RuleRenamed;
                    evidence = $"Canary file was renamed: {path} -> {renamedTo}";
                    confidence = 0.93;
                    break;
                default:
                    rule = RuleDeleted;
                    evidence = $"Canary file was deleted: {path}";
                    confidence = 0.90;
                    break;
            }

            var metadata = new Dictionary<string, string> { ["CanaryPath"] = path, ["CanaryState"] = state.ToString() };
            if (!string.IsNullOrEmpty(renamedTo)) metadata["RenamedTo"] = renamedTo!;

            return new DetectionEvent
            {
                RuleName = rule,
                Evidence = evidence,
                Reasoning = "A hidden decoy document planted by Gnyida in a user folder was touched. No legitimate " +
                            "program has a reason to open, rename or rewrite it. Rewriting or renaming is the typical " +
                            "pattern of ransomware encrypting files in place.",
                Confidence = confidence,
                Tier = DetectionTier.Tier1Behavioral,
                AuthorizedResponse = ResponseAction.KillProcessTree,
                ProcessName = "SYSTEM",
                ProcessId = 0,
                Metadata = metadata,
            };
        }

        // 
        // Pure helpers (InternalsVisibleTo Gnyida.Tests)
        // 

        internal static CanaryState Classify(bool exists, byte[]? actualHash, byte[] expectedHash, string? renamedTo)
        {
            if (!exists) return renamedTo != null ? CanaryState.Renamed : CanaryState.Deleted;
            if (actualHash == null) return CanaryState.Intact; // locked or unreadable; re-checked next round
            return actualHash.SequenceEqual(expectedHash) ? CanaryState.Intact : CanaryState.Modified;
        }

        internal static bool IsUserProfileSid(string? sid) =>
            sid != null && sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase);

        internal static List<string> ResolveTargetDirectories(
            IEnumerable<string> profileDirs, IEnumerable<string> extraDirs, Func<string, bool> dirExists)
        {
            var result = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            void Add(string? dir)
            {
                if (string.IsNullOrWhiteSpace(dir)) return;
                var norm = dir!.TrimEnd('\\', '/');
                if (norm.Length == 0 || !dirExists(norm) || !seen.Add(norm)) return;
                result.Add(norm);
            }

            foreach (var profile in profileDirs)
            {
                if (string.IsNullOrWhiteSpace(profile)) continue;
                foreach (var sub in ProfileSubfolders) Add(Path.Combine(profile, sub));
            }
            foreach (var extra in extraDirs) Add(extra);
            return result;
        }

        /// <summary>Every pool name, in an order that is stable for (secret, directory) and differs between machines.</summary>
        internal static List<string> OrderDecoyNames(string secret, string directory)
        {
            var dirKey = directory.TrimEnd('\\', '/').ToLowerInvariant();
            using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
            return DecoyNamePool
                .Select(n => (Name: n, Key: Convert.ToBase64String(hmac.ComputeHash(Encoding.UTF8.GetBytes(dirKey + "|" + n)))))
                .OrderBy(x => x.Key, StringComparer.Ordinal)
                .Select(x => x.Name)
                .ToList();
        }

        /// <summary>Deterministic content for a decoy path: a format-appropriate header and 6-18 KB of pseudo-random body.</summary>
        internal static byte[] BuildDecoyContent(string secret, string path)
        {
            var key = Encoding.UTF8.GetBytes(secret);
            var pathKey = Encoding.UTF8.GetBytes(path.ToLowerInvariant());
            using var hmac = new HMACSHA256(key);

            var seed = hmac.ComputeHash(pathKey);
            int length = 6144 + ((seed[0] | (seed[1] << 8)) % 12288);

            byte[] header = Path.GetExtension(path).ToLowerInvariant() switch
            {
                ".pdf" => Encoding.ASCII.GetBytes("%PDF-1.7\n%\u00E2\u00E3\u00CF\u00D3\n"),
                ".docx" or ".xlsx" => new byte[] { 0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x06, 0x00 },
                _ => Array.Empty<byte>(),
            };

            var buf = new byte[length];
            Buffer.BlockCopy(header, 0, buf, 0, Math.Min(header.Length, length));
            int offset = header.Length;
            int counter = 0;
            while (offset < length)
            {
                var block = hmac.ComputeHash(seed.Concat(BitConverter.GetBytes(counter++)).ToArray());
                int n = Math.Min(block.Length, length - offset);
                Buffer.BlockCopy(block, 0, buf, offset, n);
                offset += n;
            }
            return buf;
        }

        internal static byte[] Sha256(byte[] data)
        {
            using var sha = SHA256.Create();
            return sha.ComputeHash(data);
        }

        // 
        // I/O
        // 

        private static byte[]? TryHashFile(string path)
        {
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete);
                if (fs.Length > 1024 * 1024) return Array.Empty<byte>(); // far larger than any decoy: treat as rewritten
                using var sha = SHA256.Create();
                return sha.ComputeHash(fs);
            }
            catch (IOException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
        }

        private static void WriteDecoy(string path, byte[] content, bool createNew)
        {
            if (!createNew && File.Exists(path))
            {
                // Hidden/System files cannot be overwritten with FileMode.Create until the attributes are cleared.
                File.SetAttributes(path, FileAttributes.Normal);
            }
            using (var fs = new FileStream(path, createNew ? FileMode.CreateNew : FileMode.Create,
                       FileAccess.Write, FileShare.None))
            {
                fs.Write(content, 0, content.Length);
            }
            File.SetAttributes(path, FileAttributes.Hidden | FileAttributes.System);
        }

        private static string ReadMachineSecret()
        {
            try
            {
                using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
                using var key = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography");
                if (key?.GetValue("MachineGuid") is string guid && guid.Length > 0) return guid;
            }
            catch { /* fall through */ }
            return Environment.MachineName;
        }

        private IEnumerable<string> ReadProfileDirectories()
        {
            var dirs = new List<string>();
            try
            {
                using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
                using var list = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList");
                if (list == null) return dirs;
                foreach (var sid in list.GetSubKeyNames())
                {
                    if (!IsUserProfileSid(sid)) continue;
                    using var sk = list.OpenSubKey(sid);
                    if (sk?.GetValue("ProfileImagePath") is string p && p.Length > 0)
                        dirs.Add(Environment.ExpandEnvironmentVariables(p));
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[CanaryFileMonitor] ProfileList read failed");
            }
            return dirs;
        }

        /// <summary>The process's own Desktop/Documents, unless they live under the Windows directory (SYSTEM profile).</summary>
        private static IEnumerable<string> ProcessOwnFolders()
        {
            var windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            foreach (var f in new[] { Environment.SpecialFolder.DesktopDirectory, Environment.SpecialFolder.MyDocuments })
            {
                var p = Environment.GetFolderPath(f);
                if (string.IsNullOrEmpty(p)) continue;
                if (!string.IsNullOrEmpty(windir) && p.StartsWith(windir, StringComparison.OrdinalIgnoreCase)) continue;
                yield return p;
            }
        }

        /// <summary>Removes the single fixed-name canary planted by versions before 4.0.8, only if its content is unchanged.</summary>
        private void RemoveLegacyCanaries()
        {
            foreach (var f in new[] { Environment.SpecialFolder.Desktop, Environment.SpecialFolder.MyDocuments })
            {
                try
                {
                    var dir = Environment.GetFolderPath(f);
                    if (string.IsNullOrEmpty(dir)) continue;
                    var legacy = Path.Combine(dir, LegacyCanaryName);
                    if (!File.Exists(legacy) || new FileInfo(legacy).Length > 64) continue;
                    if (File.ReadAllText(legacy) != LegacyCanaryContent) continue;
                    File.SetAttributes(legacy, FileAttributes.Normal);
                    File.Delete(legacy);
                }
                catch (Exception ex) { _logger.LogDebug(ex, "[CanaryFileMonitor] Legacy cleanup failed"); }
            }
        }
    }
}
