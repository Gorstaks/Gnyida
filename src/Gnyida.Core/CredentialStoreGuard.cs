using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;
using System.Xml;
using System.Xml.Linq;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core
{
    /// <summary>Browser family that owns a credential store.</summary>
    public enum CredentialStoreFamily { Chrome, Edge, Brave, Vivaldi, Firefox, WebView2 }

    /// <summary>
    /// Browser session / token theft tripwire. Modern takeovers rarely drop a suspicious executable: they read the
    /// browser's credential stores (Cookies, Login Data, Local State, logins.json, key4.db) from a process that is
    /// not the browser and walk out with session cookies and OAuth tokens.
    /// <para>
    /// The guard plants audit SACLs (Everyone, Success, read/write/append) on the credential stores of Chrome, Edge,
    /// Brave, Vivaldi, Firefox and WebView2-based browsers (Ceprkac), self-heals them at start and periodically
    /// (browsers replace these files), enables File System auditing, and classifies the accessor of every Security
    /// 4663 event for those files. The owning browser, the search indexer, Defender and Gnyida itself are allowed.
    /// Any other process emits <c>Credential Store: Foreign Reader</c> (Tier1, TokenTheft family).
    /// </para>
    /// <para>
    /// Allow rules never trust a file name alone: each is anchored to a non-user-writable root (Program Files,
    /// System32, the Defender platform folder, the Gnyida install folder) or, for per-user browser installs, a valid
    /// Authenticode signature plus the browser's own install folder. Userland only: the OS auditing does the
    /// watching. Everything fails soft on stripped images (no Security log, no auditpol, no privilege).
    /// </para>
    /// </summary>
    public sealed class CredentialStoreGuard : BackgroundService
    {
        internal const string RuleName = "Credential Store: Foreign Reader";

        // "Audit File System" subcategory GUID (locale independent).
        private const string FileSystemAuditArgs = "/set /subcategory:\"{0CCE921D-69AE-11D9-BED3-505054503030}\" /success:enable";
        // static readonly, not const: a const of this forwarded enum makes coverlet's Mono.Cecil rewrite recurse
        // through the AccessControl type forwards until the stack overflows (CI test step dies before VSTest).
        private static readonly FileSystemRights AuditedRights =
            FileSystemRights.ReadData | FileSystemRights.WriteData | FileSystemRights.AppendData;
        private const uint ReadWriteAppendMask = 0x1 | 0x2 | 0x4;
        private const int MaxEventsPerPoll = 1000;

        private static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(15);
        private static readonly TimeSpan HealInterval = TimeSpan.FromMinutes(5);
        private static readonly TimeSpan AlertCooldown = TimeSpan.FromMinutes(5);

        // Store file names come from the compressed indicator catalog so they are not plaintext in the PE
        // (IndicatorCatalogTests.CoreAssemblyCarriesNoPlaintextIndicator).
        private const string LocalStateName = "Local State";
        private static readonly string[] ChromiumProfileStoreNames = IndicatorCatalog.List("credentialStore.chromiumProfileFiles");
        private static readonly string[] ChromiumStoreNames = ChromiumProfileStoreNames.Concat(new[] { LocalStateName }).ToArray();
        private static readonly string[] FirefoxStoreNames = IndicatorCatalog.List("credentialStore.firefoxFiles");

        // Path markers (lower-case, backslash separated) that tie a store to a family. Order matters: first hit wins.
        private static readonly (string Marker, CredentialStoreFamily Family)[] ChromiumMarkers =
        {
            ("\\google\\chrome\\user data\\", CredentialStoreFamily.Chrome),
            ("\\microsoft\\edge\\user data\\", CredentialStoreFamily.Edge),
            ("\\bravesoftware\\brave-browser\\user data\\", CredentialStoreFamily.Brave),
            ("\\vivaldi\\user data\\", CredentialStoreFamily.Vivaldi),
            ("\\ebwebview\\", CredentialStoreFamily.WebView2),
            ("\\ceprkac\\", CredentialStoreFamily.WebView2),
        };

        private static readonly Dictionary<CredentialStoreFamily, string[]> OwnerImages = new()
        {
            [CredentialStoreFamily.Chrome] = new[] { "chrome.exe" },
            [CredentialStoreFamily.Edge] = new[] { "msedge.exe" },
            [CredentialStoreFamily.Brave] = new[] { "brave.exe" },
            [CredentialStoreFamily.Vivaldi] = new[] { "vivaldi.exe" },
            [CredentialStoreFamily.Firefox] = new[] { "firefox.exe" },
            [CredentialStoreFamily.WebView2] = new[] { "msedgewebview2.exe", "ceprkac.exe" },
        };

        // Per-user install folders (lower-case). A per-user install is user-writable, so a match here also needs a
        // valid signature.
        private static readonly Dictionary<CredentialStoreFamily, string[]> PerUserInstallMarkers = new()
        {
            [CredentialStoreFamily.Chrome] = new[] { "\\appdata\\local\\google\\chrome\\application\\" },
            [CredentialStoreFamily.Edge] = new[] { "\\appdata\\local\\microsoft\\edge\\application\\" },
            [CredentialStoreFamily.Brave] = new[] { "\\appdata\\local\\bravesoftware\\brave-browser\\application\\" },
            [CredentialStoreFamily.Vivaldi] = new[] { "\\appdata\\local\\vivaldi\\application\\" },
            [CredentialStoreFamily.Firefox] = new[] { "\\appdata\\local\\mozilla firefox\\" },
            [CredentialStoreFamily.WebView2] = new[] { "\\appdata\\local\\ceprkac\\", "\\appdata\\local\\programs\\ceprkac\\" },
        };

        private static readonly string[] IndexerImages = { "searchindexer.exe", "searchprotocolhost.exe", "searchfilterhost.exe" };
        private static readonly string[] DefenderImages = { "msmpeng.exe", "nissrv.exe", "mpcmdrun.exe" };

        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<CredentialStoreGuard> _logger;
        private readonly Dictionary<string, DateTime> _alerted = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, bool> _signatureCache = new(StringComparer.OrdinalIgnoreCase);
        private DateTime _lastEventUtc = DateTime.UtcNow;

        public CredentialStoreGuard(DetectionEngine detectionEngine, ILogger<CredentialStoreGuard> logger)
        {
            _detectionEngine = detectionEngine;
            _logger = logger;
        }

        /// <summary>One decoded Security 4663 event.</summary>
        internal readonly struct AccessEvent
        {
            public AccessEvent(string objectName, string processImage, int processId, uint accessMask, string sid)
            {
                ObjectName = objectName; ProcessImage = processImage; ProcessId = processId; AccessMask = accessMask; Sid = sid;
            }
            public string ObjectName { get; }
            public string ProcessImage { get; }
            public int ProcessId { get; }
            public uint AccessMask { get; }
            public string Sid { get; }
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[CredentialStoreGuard] Started");
            try { EnableFileSystemAuditing(); }
            catch (Exception ex) { _logger.LogDebug(ex, "[CredentialStoreGuard] could not enable File System auditing"); }

            var nextHeal = DateTime.MinValue;
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    if (DateTime.UtcNow >= nextHeal)
                    {
                        int planted = PlantAuditRules(ct);
                        if (planted > 0) _logger.LogInformation("[CredentialStoreGuard] Audit SACL planted on {Count} credential store(s)", planted);
                        nextHeal = DateTime.UtcNow + HealInterval;
                    }
                    await PollAsync(ct).ConfigureAwait(false);
                    await Task.Delay(PollInterval, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex)
                {
                    _logger.LogDebug(ex, "[CredentialStoreGuard] cycle failed");
                    try { await Task.Delay(PollInterval, ct).ConfigureAwait(false); } catch (OperationCanceledException) { break; }
                }
            }
        }

        // ---- Auditing setup ----

        private void EnableFileSystemAuditing()
        {
            // Fixed, constant arguments: no untrusted value reaches the command line.
            var psi = new ProcessStartInfo(SystemTools.System32("auditpol.exe"), FileSystemAuditArgs)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            using var proc = Process.Start(psi);
            if (proc == null) return;
            if (!proc.WaitForExit(10_000))
            {
                try { proc.Kill(); } catch (Exception ex) { BestEffort.Debug(ex, "CredentialStoreGuard.auditpol.Kill"); }
            }
        }

        private int PlantAuditRules(CancellationToken ct)
        {
            int planted = 0;
            foreach (var file in EnumerateStoreFiles())
            {
                ct.ThrowIfCancellationRequested();
                try { if (EnsureAuditRule(file)) planted++; }
                catch (Exception ex) { _logger.LogDebug(ex, "[CredentialStoreGuard] SACL failed for {File}", file); }
            }
            return planted;
        }

        /// <summary>Adds the audit rule when missing. Returns true when a rule was added.</summary>
        internal static bool EnsureAuditRule(string file)
        {
            var info = new FileInfo(file);
            var security = info.GetAccessControl(AccessControlSections.Audit);
            var everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
            foreach (FileSystemAuditRule rule in security.GetAuditRules(true, false, typeof(SecurityIdentifier)))
            {
                if (rule.IdentityReference == everyone &&
                    (rule.AuditFlags & AuditFlags.Success) != 0 &&
                    (rule.FileSystemRights & AuditedRights) == AuditedRights)
                    return false;
            }
            security.AddAuditRule(new FileSystemAuditRule(everyone, AuditedRights, AuditFlags.Success));
            info.SetAccessControl(security);
            return true;
        }

        /// <summary>Existing credential store files across all local user profiles.</summary>
        internal static IEnumerable<string> EnumerateStoreFiles()
        {
            string usersRoot;
            try { usersRoot = Path.Combine(Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows)) ?? "C:\\", "Users"); }
            catch (Exception ex) { BestEffort.Debug(ex, "CredentialStoreGuard.usersRoot"); yield break; }

            string[] profiles;
            try { profiles = Directory.GetDirectories(usersRoot); }
            catch (Exception ex) { BestEffort.Debug(ex, "CredentialStoreGuard.profiles"); yield break; }

            foreach (var profile in profiles)
            {
                var local = Path.Combine(profile, "AppData", "Local");
                var roaming = Path.Combine(profile, "AppData", "Roaming");
                var userDataRoots = new List<string>
                {
                    Path.Combine(local, "Google", "Chrome", "User Data"),
                    Path.Combine(local, "Microsoft", "Edge", "User Data"),
                    Path.Combine(local, "BraveSoftware", "Brave-Browser", "User Data"),
                    Path.Combine(local, "Vivaldi", "User Data"),
                };
                userDataRoots.AddRange(FindWebView2Roots(Path.Combine(local, "Ceprkac")));

                foreach (var root in userDataRoots)
                    foreach (var file in ChromiumStoreFiles(root)) yield return file;

                foreach (var file in FirefoxStoreFiles(Path.Combine(roaming, "Mozilla", "Firefox", "Profiles")))
                    yield return file;
            }
        }

        private static IEnumerable<string> FindWebView2Roots(string appRoot)
        {
            var found = new List<string>();
            try
            {
                if (!Directory.Exists(appRoot)) return found;
                // EBWebView sits a few levels below the app folder; bounded depth, never a full-disk walk.
                var pending = new Queue<(string Path, int Depth)>();
                pending.Enqueue((appRoot, 0));
                while (pending.Count > 0 && found.Count < 8)
                {
                    var (dir, depth) = pending.Dequeue();
                    if (string.Equals(Path.GetFileName(dir), "EBWebView", StringComparison.OrdinalIgnoreCase)) { found.Add(dir); continue; }
                    if (depth >= 3) continue;
                    foreach (var child in Directory.GetDirectories(dir)) pending.Enqueue((child, depth + 1));
                }
            }
            catch (Exception ex) { BestEffort.Debug(ex, "CredentialStoreGuard.FindWebView2Roots"); }
            return found;
        }

        private static IEnumerable<string> ChromiumStoreFiles(string userDataRoot)
        {
            var result = new List<string>();
            try
            {
                if (!Directory.Exists(userDataRoot)) return result;
                AddIfExists(result, Path.Combine(userDataRoot, LocalStateName));
                foreach (var dir in Directory.GetDirectories(userDataRoot))
                {
                    var name = Path.GetFileName(dir);
                    if (!(string.Equals(name, "Default", StringComparison.OrdinalIgnoreCase) ||
                          name.StartsWith("Profile ", StringComparison.OrdinalIgnoreCase))) continue;
                    foreach (var store in ChromiumProfileStoreNames)
                    {
                        AddIfExists(result, Path.Combine(dir, store));
                        AddIfExists(result, Path.Combine(dir, "Network", store)); // newer Chromium keeps Cookies here
                    }
                }
            }
            catch (Exception ex) { BestEffort.Debug(ex, "CredentialStoreGuard.ChromiumStoreFiles"); }
            return result;
        }

        private static IEnumerable<string> FirefoxStoreFiles(string profilesRoot)
        {
            var result = new List<string>();
            try
            {
                if (!Directory.Exists(profilesRoot)) return result;
                foreach (var dir in Directory.GetDirectories(profilesRoot))
                    foreach (var name in FirefoxStoreNames) AddIfExists(result, Path.Combine(dir, name));
            }
            catch (Exception ex) { BestEffort.Debug(ex, "CredentialStoreGuard.FirefoxStoreFiles"); }
            return result;
        }

        private static void AddIfExists(List<string> list, string path)
        {
            try { if (File.Exists(path)) list.Add(path); }
            catch (Exception ex) { BestEffort.Debug(ex, "CredentialStoreGuard.AddIfExists"); }
        }

        // ---- Event processing ----

        private async Task PollAsync(CancellationToken ct)
        {
            var since = _lastEventUtc;
            _lastEventUtc = DateTime.UtcNow;
            var events = ReadAccessEvents(since, ct);
            var gnyidaDir = AppContext.BaseDirectory;
            foreach (var ev in events)
            {
                ct.ThrowIfCancellationRequested();
                var detection = Evaluate(ev, IsSigned, gnyidaDir);
                if (detection == null) continue;
                var key = ev.ProcessId.ToString(CultureInfo.InvariantCulture) + "|" + ev.ObjectName;
                if (_alerted.TryGetValue(key, out var last) && DateTime.UtcNow - last < AlertCooldown) continue;
                _alerted[key] = DateTime.UtcNow;
                await _detectionEngine.EmitAsync(detection).ConfigureAwait(false);
            }
            Prune();
        }

        private IReadOnlyList<AccessEvent> ReadAccessEvents(DateTime sinceUtc, CancellationToken ct)
        {
            var list = new List<AccessEvent>();
            try
            {
                var query = "*[System[EventID=4663 and TimeCreated[@SystemTime >= '" +
                            sinceUtc.ToString("o", CultureInfo.InvariantCulture) + "']]]";
                using var reader = new EventLogReader(new EventLogQuery("Security", PathType.LogName, query));
                while (list.Count < MaxEventsPerPoll)
                {
                    ct.ThrowIfCancellationRequested();
                    using var record = reader.ReadEvent(TimeSpan.FromSeconds(2));
                    if (record == null) break;
                    if (TryParseAccessEvent(record.ToXml(), out var ev) && ClassifyStoreFile(ev.ObjectName).HasValue)
                        list.Add(ev);
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex) { _logger.LogDebug(ex, "[CredentialStoreGuard] Security log unavailable"); }
            return list;
        }

        private bool IsSigned(string path)
        {
            if (_signatureCache.TryGetValue(path, out var cached)) return cached;
            bool ok;
            try { ok = SecurityValidation.VerifyAuthenticodeSignature(path, _logger); }
            catch (Exception ex) { BestEffort.Debug(ex, "CredentialStoreGuard.IsSigned"); ok = false; }
            if (_signatureCache.Count > 512) _signatureCache.Clear();
            _signatureCache[path] = ok;
            return ok;
        }

        private void Prune()
        {
            if (_alerted.Count < 256) return;
            var cutoff = DateTime.UtcNow - AlertCooldown - AlertCooldown;
            foreach (var key in _alerted.Where(kv => kv.Value < cutoff).Select(kv => kv.Key).ToList())
                _alerted.Remove(key);
        }

        // ---- Pure classification (unit tested) ----

        /// <summary>Family of a credential store file, or null when the path is not a recognized store.</summary>
        internal static CredentialStoreFamily? ClassifyStoreFile(string? path)
        {
            if (string.IsNullOrWhiteSpace(path)) return null;
            var text = path!;
            string name;
            try { name = Path.GetFileName(text.Trim()); }
            catch (ArgumentException) { return null; }
            if (name.Length == 0) return null;
            var lower = text.Replace('/', '\\').ToLowerInvariant();

            if (lower.Contains("\\mozilla\\firefox\\profiles\\") &&
                FirefoxStoreNames.Contains(name, StringComparer.OrdinalIgnoreCase))
                return CredentialStoreFamily.Firefox;

            if (!ChromiumStoreNames.Contains(name, StringComparer.OrdinalIgnoreCase)) return null;
            foreach (var (marker, family) in ChromiumMarkers)
                if (lower.Contains(marker)) return family;
            return null;
        }

        /// <summary>
        /// True when the accessing image is expected to read this store. Every rule combines a name with a
        /// non-attacker-controllable anchor; a file name alone never authorizes an accessor. Unparseable paths are
        /// not allowed (fail closed).
        /// </summary>
        internal static bool IsAllowedAccessor(CredentialStoreFamily family, string? imagePath, Func<string, bool> isSigned, string? gnyidaDir)
        {
            if (string.IsNullOrWhiteSpace(imagePath)) return false;
            string full;
            try
            {
                var raw = imagePath!.Trim().Trim('"');
                if (raw.StartsWith(@"\\?\", StringComparison.Ordinal) || raw.StartsWith(@"\??\", StringComparison.Ordinal)) raw = raw.Substring(4);
                full = Path.GetFullPath(raw);
            }
            catch (Exception) { return false; }

            var lower = full.ToLowerInvariant();
            var name = Path.GetFileName(lower);

            // Gnyida itself: its install folder is admin-only.
            if (!string.IsNullOrWhiteSpace(gnyidaDir) && IsUnder(lower, gnyidaDir!)) return true;

            // Owning browser.
            if (OwnerImages[family].Contains(name, StringComparer.OrdinalIgnoreCase))
            {
                if (IsUnderProgramFiles(lower)) return true;
                if (PerUserInstallMarkers[family].Any(m => lower.Contains(m)) && isSigned(full)) return true;
            }

            // Windows Search indexer: System32 plus a valid signature.
            if (IndexerImages.Contains(name, StringComparer.OrdinalIgnoreCase) &&
                IsUnder(lower, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32")) &&
                isSigned(full))
                return true;

            // Microsoft Defender: its platform folder or Program Files, plus a valid signature.
            if (DefenderImages.Contains(name, StringComparer.OrdinalIgnoreCase) &&
                (IsUnder(lower, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft", "Windows Defender", "Platform")) ||
                 IsUnder(lower, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Windows Defender"))) &&
                isSigned(full))
                return true;

            return false;
        }

        private static bool IsUnderProgramFiles(string lowerFullPath) =>
            IsUnder(lowerFullPath, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)) ||
            IsUnder(lowerFullPath, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));

        /// <summary>Directory-boundary prefix test, so "C:\Program FilesEvil" never matches "C:\Program Files".</summary>
        private static bool IsUnder(string lowerFullPath, string root)
        {
            if (string.IsNullOrWhiteSpace(root)) return false;
            var prefix = root.TrimEnd('\\').ToLowerInvariant() + "\\";
            return lowerFullPath.StartsWith(prefix, StringComparison.Ordinal);
        }

        /// <summary>Decodes a Security 4663 event. Returns false for malformed or unrelated XML.</summary>
        internal static bool TryParseAccessEvent(string? xml, out AccessEvent result)
        {
            result = default;
            if (string.IsNullOrWhiteSpace(xml)) return false;
            try
            {
                using var input = new StringReader(xml!);
                using var reader = XmlReader.Create(input, new XmlReaderSettings
                {
                    DtdProcessing = DtdProcessing.Prohibit,
                    XmlResolver = null,
                    MaxCharactersInDocument = 1024 * 1024,
                });
                var root = XDocument.Load(reader).Root;
                XNamespace ns = "http://schemas.microsoft.com/win/2004/08/events/event";
                var system = root?.Element(ns + "System");
                if (!string.Equals(system?.Element(ns + "EventID")?.Value, "4663", StringComparison.Ordinal)) return false;

                var data = root?.Element(ns + "EventData")?.Elements(ns + "Data")
                    .Where(d => d.Attribute("Name") != null)
                    .GroupBy(d => d.Attribute("Name")!.Value)
                    .ToDictionary(g => g.Key, g => g.First().Value);
                if (data == null) return false;

                if (!data.TryGetValue("ObjectName", out var objectName) || string.IsNullOrWhiteSpace(objectName)) return false;
                if (data.TryGetValue("ObjectType", out var objectType) &&
                    !string.Equals(objectType, "File", StringComparison.OrdinalIgnoreCase)) return false;
                data.TryGetValue("ProcessName", out var image);
                data.TryGetValue("SubjectUserSid", out var sid);
                int pid = ParseHex(data.TryGetValue("ProcessId", out var pidText) ? pidText : null);
                uint mask = (uint)ParseHex(data.TryGetValue("AccessMask", out var maskText) ? maskText : null);
                if ((mask & ReadWriteAppendMask) == 0) return false;

                result = new AccessEvent(objectName, image ?? string.Empty, pid, mask, sid ?? string.Empty);
                return true;
            }
            catch (XmlException) { return false; }
            catch (InvalidOperationException) { return false; }
        }

        private static int ParseHex(string? text)
        {
            if (string.IsNullOrWhiteSpace(text)) return 0;
            var t = text!.Trim();
            if (t.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) t = t.Substring(2);
            return int.TryParse(t, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var v) ? v : 0;
        }

        /// <summary>
        /// Returns the detection for a foreign accessor of a credential store, or null when the event is not a
        /// store, is not attributable to a process (kernel / PID 4), or the accessor is allowed.
        /// </summary>
        internal static DetectionEvent? Evaluate(AccessEvent ev, Func<string, bool> isSigned, string? gnyidaDir)
        {
            var family = ClassifyStoreFile(ev.ObjectName);
            if (!family.HasValue) return null;
            if (ev.ProcessId == 4) return null;
            if (IsAllowedAccessor(family.Value, ev.ProcessImage, isSigned, gnyidaDir)) return null;
            return BuildDetection(ev, family.Value);
        }

        internal static DetectionEvent BuildDetection(AccessEvent ev, CredentialStoreFamily family)
        {
            var image = string.IsNullOrWhiteSpace(ev.ProcessImage) ? "unknown" : ev.ProcessImage;
            string processName;
            try { processName = Path.GetFileNameWithoutExtension(image); }
            catch (ArgumentException) { processName = "unknown"; }
            string store = Path.GetFileName(ev.ObjectName);
            return new DetectionEvent
            {
                RuleName = RuleName,
                Evidence = $"Process '{processName}' (PID {ev.ProcessId}, image '{image}') accessed the {family} credential store '{store}' (access 0x{ev.AccessMask:X}).",
                Reasoning = "Session cookies, saved logins and browser key material are read from disk by credential-theft and token-theft tooling (T1539, T1555.003). " +
                            "The accessor is not the owning browser, the search indexer, Defender or Gnyida. Allow rules are anchored to non-user-writable locations or a valid signature, never to a file name alone.",
                Confidence = 0.85,
                Tier = DetectionTier.Tier1Behavioral,
                AuthorizedResponse = ResponseAction.KillProcessTree,
                ProcessName = processName,
                ProcessId = ev.ProcessId,
                SignalType = SignalType.CredentialTheft,
                Family = TerminalFamily.TokenTheft,
                Metadata = new Dictionary<string, string>
                {
                    ["StoreFamily"] = family.ToString(),
                    ["StoreFile"] = store,
                    ["ImagePath"] = image,
                    ["AccessMask"] = "0x" + ev.AccessMask.ToString("X", CultureInfo.InvariantCulture),
                    ["Technique"] = "T1539 / T1555.003",
                },
            };
        }
    }
}
