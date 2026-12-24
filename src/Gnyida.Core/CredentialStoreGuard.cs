using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core
{
    /// <summary>
    /// Credential Store Guard - the tripwire for browser session/token thieves.
    ///
    /// Modern account takeovers rarely drop a suspicious exe. They read the browser's
    /// credential stores (Cookies, Login Data, Local State, logins.json, key4.db) from a
    /// process that is NOT the browser - session cookies, OAuth tokens and saved logins
    /// walk out in plain sight. This guard makes that read loud and kill-grade:
    ///
    ///  1. Enables Object Access / File System auditing (success only) via auditpol.
    ///  2. Plants audit SACLs (Read+Write, Everyone, inherited) on the credential stores of
    ///     Chrome, Edge, Firefox and WebView2-based browsers (e.g. Ceprkac), re-applied at
    ///     every start so they self-heal.
    ///  3. Watches Security event 4663 and classifies each accessor: the owning browser,
    ///     the search indexer and the AV are allowed; anything else touching a store is a
    ///     Tier1 TokenTheft signal (chain-confirmed by ResponsePolicy before any action).
    ///
    /// Userland only: no driver, no hooks - the OS's own auditing does the watching.
    /// Everything fails soft on stripped images (no Event Log, no auditpol): the SACLs are
    /// harmless and the monitor idles.
    /// </summary>
    public sealed class CredentialStoreGuard : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<CredentialStoreGuard> _logger;
        private readonly Dictionary<string, DateTime> _cooldown = new(StringComparer.OrdinalIgnoreCase);
        private static readonly TimeSpan AccessorCooldown = TimeSpan.FromMinutes(10);

        public CredentialStoreGuard(DetectionEngine detectionEngine, ILogger<CredentialStoreGuard> logger)
        {
            _detectionEngine = detectionEngine;
            _logger = logger;
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[CredentialStoreGuard] started - browser credential-store tripwire");
            try { EnableFileSystemAuditing(); } catch (Exception ex) { _logger.LogDebug(ex, "[CredentialStoreGuard] auditpol failed soft"); }

            var stores = DiscoverStores();
            foreach (var dir in stores)
            {
                try { PlantSacls(dir); }
                catch (Exception ex) { _logger.LogDebug(ex, "[CredentialStoreGuard] SACL plant failed for {Dir}", dir); }
            }
            _logger.LogInformation("[CredentialStoreGuard] auditing {Count} credential store location(s)", stores.Count);

            EventLogWatcher? watcher = null;
            try
            {
                var query = new EventLogQuery("Security", PathType.LogName, "*[System[(EventID=4663)]]");
                watcher = new EventLogWatcher(query, null, true);
                watcher.EventRecordWritten += OnAuditEvent;
                watcher.Enabled = true;
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[CredentialStoreGuard] 4663 watcher unavailable on this image - idling");
            }

            try { await Task.Delay(Timeout.Infinite, ct); } catch (OperationCanceledException) { }
            try { if (watcher != null) watcher.Enabled = false; watcher?.Dispose(); } catch { }
        }

        // ---------------------------------------------------------------- auditing setup

        private static void EnableFileSystemAuditing()
        {
            var auditpol = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "auditpol.exe");
            if (!File.Exists(auditpol)) return;
            var psi = new ProcessStartInfo
            {
                FileName = auditpol,
                Arguments = "/set /subcategory:\"File System\" /success:enable /failure:disable",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using var p = Process.Start(psi);
            p?.WaitForExit(15000);
        }

        /// <summary>Credential-store directories worth auditing, if they exist on this host.</summary>
        internal static List<string> DiscoverStores()
        {
            var dirs = new List<string>();
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

            void Add(string path) { if (Directory.Exists(path)) dirs.Add(path); }

            Add(Path.Combine(localAppData, "Google", "Chrome", "User Data"));
            Add(Path.Combine(localAppData, "Microsoft", "Edge", "User Data"));
            Add(Path.Combine(localAppData, "BraveSoftware", "Brave-Browser", "User Data"));
            Add(Path.Combine(localAppData, "Vivaldi", "User Data"));
            Add(Path.Combine(roaming, "Ceprkac", "WebView2UserData", "EBWebView"));
            Add(Path.Combine(roaming, "Mozilla", "Firefox", "Profiles"));
            return dirs;
        }

        private void PlantSacls(string rootDir)
        {
            // Directory SACL with inheritance so future children (fresh cookie DBs, profiles) are covered.
            var dirSec = new DirectorySecurity();
            dirSec.AddAuditRule(new FileSystemAuditRule(
                new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                FileSystemRights.Read | FileSystemRights.Write,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AuditFlags.Success));
            Directory.SetAccessControl(rootDir, dirSec);

            // Explicit SACLs on the crown jewels that already exist (inheritance does not
            // retrofit onto files created before the directory rule).
            foreach (var file in Directory.EnumerateFiles(rootDir, "*", SearchOption.AllDirectories))
            {
                var name = Path.GetFileName(file);
                if (!IsStoreFile(name)) continue;
                try
                {
                    var fsec = File.GetAccessControl(file, AccessControlSections.Audit);
                    fsec.AddAuditRule(new FileSystemAuditRule(
                        new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                        FileSystemRights.Read | FileSystemRights.Write,
                        AuditFlags.Success));
                    File.SetAccessControl(file, fsec);
                }
                catch { }
            }
        }

        internal static bool IsStoreFile(string fileName)
        {
            return fileName.Equals("Cookies", StringComparison.OrdinalIgnoreCase)
                || fileName.Equals("Login Data", StringComparison.OrdinalIgnoreCase)
                || fileName.Equals("Local State", StringComparison.OrdinalIgnoreCase)
                || fileName.Equals("logins.json", StringComparison.OrdinalIgnoreCase)
                || fileName.Equals("key4.db", StringComparison.OrdinalIgnoreCase)
                || fileName.Equals("cookies.sqlite", StringComparison.OrdinalIgnoreCase)
                || fileName.Equals("Web Data", StringComparison.OrdinalIgnoreCase);
        }

        // ---------------------------------------------------------------- accessor policy

        /// <summary>
        /// Which browser family a store path belongs to. Pure and unit-testable.
        /// </summary>
        internal static string StoreFamily(string objectPath)
        {
            var p = (objectPath ?? "").Replace('/', '\\').ToLowerInvariant();
            if (p.Contains("\\google\\chrome\\") || p.Contains("\\chrome\\user data\\")) return "chrome";
            if (p.Contains("\\microsoft\\edge\\")) return "msedge";
            if (p.Contains("\\brave")) return "chrome";
            if (p.Contains("\\vivaldi\\")) return "chrome";
            if (p.Contains("\\mozilla\\firefox\\") || p.Contains("\\firefox\\profiles\\")) return "firefox";
            if (p.Contains("webview2userdata") || p.Contains("\\ebwebview\\")) return "webview2";
            return "other";
        }

        private static readonly Dictionary<string, HashSet<string>> AllowedByFamily = new(StringComparer.OrdinalIgnoreCase)
        {
            ["chrome"] = new(StringComparer.OrdinalIgnoreCase) { "chrome", "brave", "vivaldi" },
            ["msedge"] = new(StringComparer.OrdinalIgnoreCase) { "msedge" },
            ["firefox"] = new(StringComparer.OrdinalIgnoreCase) { "firefox" },
            ["webview2"] = new(StringComparer.OrdinalIgnoreCase) { "msedgewebview2", "ceprkac" },
            ["other"] = new(StringComparer.OrdinalIgnoreCase) { },
        };

        // OS components that legitimately touch everything on disk (search index, AV).
        private static readonly HashSet<string> SystemAllowlist = new(StringComparer.OrdinalIgnoreCase)
        {
            "searchindexer", "msmpeng", "gnyida.service", "gnyida.agent", "system"
        };

        /// <summary>
        /// The verdict for one 4663 accessor. Pure and unit-testable.
        /// True = allowed (own browser family, indexer, AV, Gnyida itself).
        /// False = a foreign process reading a credential store - the token-theft shape.
        /// </summary>
        internal static bool IsAllowedAccessor(string? processName, string objectPath)
        {
            var name = (processName ?? "").Replace(".exe", "").Trim();
            if (name.Length == 0) return false;
            if (SystemAllowlist.Contains(name)) return true;
            var family = StoreFamily(objectPath);
            return AllowedByFamily.TryGetValue(family, out var set) && set.Contains(name);
        }

        // ---------------------------------------------------------------- event consumption

        private void OnAuditEvent(object? sender, EventRecordWrittenEventArgs e)
        {
            EventRecord? rec = e.EventRecord;
            if (rec == null) return;
            try
            {
                // 4663 payload lives in <EventData><Data Name="..."> elements; parse from the record XML.
                var xml = System.Xml.Linq.XDocument.Parse(rec.ToXml());
                string GetData(string name)
                {
                    foreach (var d in xml.Descendants())
                    {
                        if (d.Name.LocalName == "Data" && (string?)d.Attribute("Name") == name)
                            return d.Value;
                    }
                    return "";
                }

                string objectName = GetData("ObjectName");
                if (!objectName.Contains('\\') || !IsStoreFile(Path.GetFileName(objectName))) return;

                string processName = GetData("ProcessName");
                int pid = 0;
                var pidText = GetData("ProcessId");
                if (!string.IsNullOrEmpty(pidText) && pidText.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                    int.TryParse(pidText.Substring(2), System.Globalization.NumberStyles.HexNumber, null, out pid);

                var simpleName = Path.GetFileNameWithoutExtension(processName);
                if (IsAllowedAccessor(simpleName, objectName)) return;

                string key = (simpleName + "|" + objectName).ToLowerInvariant();
                if (_cooldown.TryGetValue(key, out var last) && DateTime.UtcNow - last < AccessorCooldown) return;
                _cooldown[key] = DateTime.UtcNow;

                _ = _detectionEngine.EmitAsync(new DetectionEvent
                {
                    RuleName = "Credential Store: Foreign Reader",
                    SignalType = SignalType.CredentialTheft,
                    Family = TerminalFamily.TokenTheft,
                    Tier = DetectionTier.Tier1Behavioral,
                    Confidence = 0.9,
                    AuthorizedResponse = ResponseAction.LogOnly,
                    ProcessName = simpleName,
                    ProcessId = pid,
                    Evidence = "Process '" + processName + "' (PID " + pid + ") opened browser credential store '" + objectName + "'.",
                    Reasoning = "A process that is not the owning browser, the search indexer, or the AV opened a browser " +
                                "credential store. Those files hold session cookies, OAuth tokens and saved logins - the " +
                                "exact material behind modern account takeovers (cloud sessions hijacked without a password). " +
                                "Legitimate software has no business reading them. Chain confirmation decides response.",
                    Metadata = new Dictionary<string, string>
                    {
                        ["ObjectName"] = objectName,
                        ["StoreFamily"] = StoreFamily(objectName),
                        ["AccessorPid"] = pid.ToString(),
                    }
                });
                _logger.LogWarning("[CredentialStoreGuard] foreign reader {Proc} (PID {Pid}) on {Path}", processName, pid, objectName);
            }
            catch { }
        }
    }
}
