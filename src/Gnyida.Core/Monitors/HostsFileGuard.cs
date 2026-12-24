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
    // Hosts File Guard - monitors hosts file for suspicious modifications (malware indicators)
    // Users may freely edit the hosts file; only MitM-defense lines are enforced when enabled.
    // 
    public sealed class HostsFileGuard : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly GnyidaConfig _config;
        private readonly ILogger<HostsFileGuard> _logger;
        // v2.8.7: runtime-mutable blocklist. HostsFileGuard enforces the UNION of the static
        // GnyidaConfig.EnforcedDomainBlocks/EnforcedIpBlocks arrays and this service's entries,
        // and tears down any block that has since been removed from both. Optional so existing
        // tests that construct the guard without it keep working.
        private readonly RuntimeBlocklistService? _runtimeBlocklist;
        private FileSystemWatcher? _watcher;

        private static readonly string DriversEtcPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "System32", "drivers", "etc");

        private static readonly string HostsFilePath = Path.Combine(DriversEtcPath, "hosts");

        // Debounce to avoid alert storms on rapid writes
        private readonly ConcurrentDictionary<string, DateTime> _eventCooldown = new(StringComparer.OrdinalIgnoreCase);
        private static readonly TimeSpan CooldownPeriod = TimeSpan.FromSeconds(5);

        private readonly SemaphoreSlim _scanLock = new(1, 1);

        // Previous file hash - used to detect actual changes (not just watcher noise)
        private string _lastKnownHash = string.Empty;

        // Enforced hosts baseline: the standard localhost/loopback header only.
        //
        // v2.7.6: the forum.hr blackhole (apex + subdomains) was REMOVED. The generic
        // baseline-enforcement mechanism is kept - it appends any missing baseline line and
        // preserves all other user content - so a future domain block can be reintroduced by
        // adding "0.0.0.0 <host>" lines here (plus an NRPT rule via BuildDomainNrptRule). No
        // domain is blocked by default. Works because BrowserDnsPolicyGuard disables DoH,
        // making the hosts file the authoritative DNS override point.
        private static readonly string[] HostsBaselineLines = new[]
        {
            // Localhost / loopback header
            "127.0.0.1 localhost",
            "127.0.0.1 localhost.localdomain",
            "127.0.0.1 local",
            "255.255.255.255 broadcasthost",
            "::1 localhost",
            "::1 ip6-localhost",
            "::1 ip6-loopback",
            "fe80::1%lo0 localhost",
            "ff00::0 ip6-localnet",
            "ff00::0 ip6-mcastprefix",
            "ff02::1 ip6-allnodes",
            "ff02::2 ip6-allrouters",
            "ff02::3 ip6-allhosts",
            "0.0.0.0 0.0.0.0",
        };

        // Generic wildcard DNS-policy (NRPT) capability, kept for future domain blocks.
        // The hosts file can only match exact hostnames; the Name Resolution Policy Table
        // supports a leading-dot suffix match (".example.com" matches the apex + all
        // subdomains) pointed at a sinkhole. Policy-scope NRPT (the GP-managed hive) is the
        // authoritative override the DNS client honors - the same hive BrowserDnsPolicyGuard
        // uses for its DoH policy. No rule is created by default in v2.7.6.
        private const string DnsPolicyConfigKey =
            @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";

        // Test-visible accessors (InternalsVisibleTo Gnyida.Tests). These let tests assert the
        // enforced content without touching the live hosts file or registry.
        internal static IReadOnlyList<string> HostsBaselineLinesForTest => HostsBaselineLines;
        internal static string DnsPolicyConfigKeyForTest => DnsPolicyConfigKey;

        /// <summary>
        /// Whether the hosts-baseline proactive host mutation (localhost header enforcement +
        /// retired-artifact cleanup) is permitted. Follows the always-on hardening posture
        /// (<see cref="ProductPosture.AllowsProactiveHostLockdown"/>), so a null/default config
        /// still allows it. Exposed for the default-deny test.
        /// </summary>
        internal static bool MayEnforceHostsBaseline(GnyidaConfig? config) =>
            ProductPosture.AllowsProactiveHostLockdown(config);

        // MitM defense: FCM mtalk lines that must remain present when MitmDefense is active
        private readonly bool _enforceMitmLines;
        private static readonly string[] MitmRequiredLines = new[]
        {
            "0.0.0.0 mtalk.google.com",
            "0.0.0.0 mobile-gtalk.l.google.com",
            "0.0.0.0 alt1-mtalk.google.com",
            "0.0.0.0 alt2-mtalk.google.com",
            "0.0.0.0 alt3-mtalk.google.com",
            "0.0.0.0 alt4-mtalk.google.com",
            "0.0.0.0 alt5-mtalk.google.com",
            "0.0.0.0 alt6-mtalk.google.com",
            "0.0.0.0 alt7-mtalk.google.com",
            "0.0.0.0 alt8-mtalk.google.com",
        };

        // Patterns that indicate malware DNS hijacking (not legitimate user edits)
        private static readonly string[] SuspiciousRedirectTargets = new[]
        {
            // Known malware/C2 IP patterns - redirecting legitimate domains to these is suspicious
            "185.215.", "194.180.", "91.215.", "45.133.", "23.106.",
            "193.233.", "77.91.", "79.137.", "94.232.", "5.42.",
        };

        // Domains that should never be redirected away from their real IPs -
        // if someone points these at 127.0.0.1 or another IP, it's likely malware blocking security updates
        private static readonly HashSet<string> ProtectedDomains = new(StringComparer.OrdinalIgnoreCase)
        {
            // Windows Update
            "windowsupdate.com", "update.microsoft.com", "download.microsoft.com",
            "windowsupdate.microsoft.com", "ntservicepack.microsoft.com",
            // Security vendors
            "microsoft.com", "defender.microsoft.com",
            "virustotal.com", "malwarebytes.com", "kaspersky.com",
            "avast.com", "avg.com", "eset.com", "bitdefender.com",
            "norton.com", "symantec.com", "mcafee.com", "trendmicro.com",
            // Certificate revocation
            "ocsp.digicert.com", "crl.microsoft.com", "ocsp.msocsp.com",
            "mscrl.microsoft.com", "crl3.digicert.com", "crl4.digicert.com",
        };

        public HostsFileGuard(DetectionEngine de, GnyidaConfig config, ILogger<HostsFileGuard> l,
            RuntimeBlocklistService? runtimeBlocklist = null)
        {
            _detectionEngine = de;
            _config = config;
            _logger = l;
            _runtimeBlocklist = runtimeBlocklist;
            _enforceMitmLines = config.BlockFcmPushChannel
                || (config.MitmDefense?.Enabled == true && config.MitmDefense.BlockFcmPushChannel);
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation(
                "[HostsFileGuard] Started - monitoring hosts file for suspicious modifications (MitM enforce={MitM}) in {Path}",
                _enforceMitmLines, DriversEtcPath);

            if (!Directory.Exists(DriversEtcPath))
            {
                _logger.LogError("[HostsFileGuard] Directory not found: {Path}", DriversEtcPath);
                return;
            }

            // Capture initial baseline hash
            _lastKnownHash = ComputeFileHash(HostsFilePath);

            // Enforce the localhost/loopback hosts baseline on startup.
            await EnsureHostsBaselineAsync("Startup", ct);

            // v2.8.7: the automatic forum.hr cleanup (CleanupRetiredForumHrArtifacts) was REMOVED
            // from the startup path. Machines are no longer blindly un-blocked. Un-blocking is now
            // a deliberate act: a block is torn down only when it drops out of the desired set
            // (config array or RuntimeBlocklistService) via RemoveStaleDomainBlocks. forum.hr is
            // re-seeded as a default block by RuntimeBlocklistService on first run.

            // Enforce the union of operator-config + runtime blocklist (forum.hr seeded by default).
            await EnforceConfiguredBlocks("Startup", ct);

            // If MitM defense is active, ensure the FCM lines are present on startup
            if (_enforceMitmLines)
                await EnsureMitmLinesAsync("Startup", ct);

            // Set up FileSystemWatcher
            StartWatcher();

            // Periodic scan (catches offline modifications)
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(30000, ct);
                    await ScanHostsFileAsync("PeriodicCheck", ct);
                    // Re-assert operator-defined domain + IP blocks (self-heal on tamper).
                    await EnforceConfiguredBlocks("PeriodicCheck", ct);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex)
                {
                    _logger.LogDebug(ex, "[HostsFileGuard] Periodic check error");
                }
            }

            DisposeWatcher();
        }

        /// <summary>
        /// Scans hosts file for suspicious entries. Does NOT overwrite user content.
        /// Only enforces MitM-defense lines when that feature is enabled.
        /// </summary>
        private async Task ScanHostsFileAsync(string trigger, CancellationToken ct)
        {
            await _scanLock.WaitAsync(ct);
            try
            {
                if (!File.Exists(HostsFilePath)) return;

                // Check if file actually changed
                var currentHash = ComputeFileHash(HostsFilePath);
                if (string.Equals(currentHash, _lastKnownHash))
                    return;

                _lastKnownHash = currentHash;

                // Read and analyze the hosts file
                var lines = await ReadHostsFileSafe();
                if (lines == null) return;

                await AnalyzeForSuspiciousEntries(lines, trigger, ct);

                // Re-enforce the localhost/loopback baseline if any line was removed
                await EnsureHostsBaselineAsync(trigger, ct);

                // If MitM defense is active, ensure FCM lines haven't been removed
                if (_enforceMitmLines)
                    await EnsureMitmLinesAsync(trigger, ct);
            }
            finally
            {
                _scanLock.Release();
            }
        }

        private async Task AnalyzeForSuspiciousEntries(string[] lines, string trigger, CancellationToken ct)
        {
            var suspiciousEntries = new List<string>();

            foreach (var rawLine in lines)
            {
                var line = rawLine.Trim();
                if (string.IsNullOrEmpty(line) || line.StartsWith("#", StringComparison.Ordinal))
                    continue;

                // Parse: <ip> <hostname> [<hostname2> ...]
                var parts = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 2) continue;

                var ip = parts[0];

                for (int i = 1; i < parts.Length; i++)
                {
                    var hostname = parts[i];
                    if (hostname.StartsWith("#", StringComparison.Ordinal)) break; // inline comment

                    // Check 1: Is a protected domain being redirected?
                    if (IsProtectedDomain(hostname) && !IsLoopback(ip))
                    {
                        suspiciousEntries.Add($"Protected domain '{hostname}' redirected to {ip}");
                    }

                    // Check 2: Is any domain being redirected to a known malicious IP range?
                    if (IsSuspiciousIp(ip))
                    {
                        suspiciousEntries.Add($"Domain '{hostname}' redirected to suspicious IP {ip}");
                    }
                }
            }

            if (suspiciousEntries.Count > 0)
            {
                var evidence = string.Join("; ", suspiciousEntries.Take(10));
                var (pid, processName) = GetModifyingProcess(HostsFilePath);

                await _detectionEngine.EmitAsync(new DetectionEvent
                {
                    RuleName = "Hosts File: Suspicious DNS Redirect Detected",
                    Evidence = $"Hosts file contains {suspiciousEntries.Count} suspicious entries (trigger: {trigger}). " +
                               $"Examples: {evidence}. Last modifier: {processName} (PID {pid})",
                    Reasoning = "Malware modifies the hosts file to redirect security update domains, " +
                                "antivirus update servers, or legitimate sites to C2/phishing IPs. " +
                                "Gnyida monitors for known malicious patterns without overwriting user content.",
                    Confidence = suspiciousEntries.Count >= 3 ? 0.92 : 0.75,
                    Tier = DetectionTier.Tier1Behavioral,
                    AuthorizedResponse = (pid > 0 && suspiciousEntries.Count >= 3)
                        ? ResponseAction.KillProcessTree : ResponseAction.LogOnly,
                    ProcessName = processName,
                    ProcessId = pid,
                    SignalType = SignalType.AntiTamper,
                    Metadata = new Dictionary<string, string>
                    {
                        { "File", "hosts" },
                        { "Trigger", trigger },
                        { "SuspiciousCount", suspiciousEntries.Count.ToString() }
                    }
                });
            }
        }

        /// <summary>
        /// Ensures the enforced hosts baseline is present: the localhost/loopback header only.
        /// Domain blocks (e.g. forum.hr) are NOT part of this baseline - they are applied
        /// separately via EnforceConfiguredBlocks from the config + runtime blocklist union.
        /// Appends any missing baseline lines and does NOT touch other user content.
        /// </summary>
        private async Task EnsureHostsBaselineAsync(string trigger, CancellationToken ct)
        {
            // Proactive host mutation (writing the hosts file) - gated on the always-on
            // hardening posture. AllowsProactiveHostLockdown returns true unconditionally
            // (v2.5.5+), so the baseline is always enforced, but the gate makes the intent
            // explicit and gives a single seam that a future posture change would honor.
            if (!MayEnforceHostsBaseline(_config)) return;

            try
            {
                var content = await ReadHostsFileSafe();
                if (content == null) return;

                var existingLines = new HashSet<string>(
                    content.Select(l => l.Trim()),
                    StringComparer.OrdinalIgnoreCase);

                var missingLines = HostsBaselineLines
                    .Where(l => !existingLines.Contains(l))
                    .ToList();

                if (missingLines.Count == 0) return;

                _logger.LogWarning(
                    "[HostsFileGuard] Restoring {Count} missing hosts baseline line(s) (localhost header) (trigger: {Trigger})",
                    missingLines.Count, trigger);

                var appendText = "\r\n# Gnyida - enforced hosts baseline (localhost header; do not remove)\r\n" +
                                 string.Join("\r\n", missingLines) + "\r\n";

                for (int i = 0; i < 3; i++)
                {
                    try
                    {
                        File.AppendAllText(HostsFilePath, appendText, new UTF8Encoding(false));
                        break;
                    }
                    catch (IOException) when (i < 2)
                    {
                        await Task.Delay(500, ct);
                    }
                }

                // Update hash after our own write so the change isn't flagged as tampering
                _eventCooldown[HostsFilePath] = DateTime.UtcNow;
                _lastKnownHash = ComputeFileHash(HostsFilePath);

                await _detectionEngine.EmitAsync(new DetectionEvent
                {
                    RuleName = "Hosts File: Baseline Restored (localhost header)",
                    Evidence = $"{missingLines.Count} enforced hosts baseline line(s) (localhost/loopback header) " +
                               $"were missing from the hosts file and have been re-appended (trigger: {trigger}).",
                    Reasoning = "The hosts file enforces a standard localhost/loopback header. Removal of these " +
                                "lines can break local name resolution or indicate tampering, so the baseline is " +
                                "self-healed. No external domain is blocked by this baseline.",
                    Confidence = 0.85,
                    Tier = DetectionTier.Tier1Behavioral,
                    AuthorizedResponse = ResponseAction.LogOnly,
                    ProcessName = "Gnyida",
                    ProcessId = System.Net48Environment.ProcessId,
                    SignalType = SignalType.AntiTamper,
                    Metadata = new Dictionary<string, string>
                    {
                        { "File", "hosts" },
                        { "Trigger", trigger },
                        { "MissingLines", missingLines.Count.ToString() }
                    }
                });
            }
            catch (OperationCanceledException ex) { _logger.LogDebug(ex, "[HostsFileGuard] EnsureHostsBaselineAsync failed"); }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[HostsFileGuard] EnsureHostsBaseline error");
            }
        }

        // v2.8.7: CleanupRetiredForumHrArtifacts (the automatic startup un-block of forum.hr)
        // was removed. Un-blocking only tears down the NRPT rule (and firewall rules for IPs).
        // Hosts-file sinkhole entries are NEVER cleared to ensure threats cannot auto-allow themselves.
        // forum.hr is re-seeded as a default block by RuntimeBlocklistService on first run.

        /// <summary>
        /// Generic, reusable NRPT wildcard-block builder kept for FUTURE domain blocks (the
        /// forum.hr-specific caller was removed in v2.7.6). Creates/repairs an NRPT rule under
        /// the GP-managed DnsPolicyConfig hive that sinkholes <paramref name="domainSuffix"/>
        /// (leading-dot suffix, e.g. ".example.com" -> apex + all subdomains) to 0.0.0.0.
        /// No caller invokes this by default; wire it up with a concrete domain + a stable
        /// rule GUID when a new block is needed. Returns true if a change was written.
        /// </summary>
        internal bool BuildDomainNrptRule(string ruleGuid, string domainSuffix, string sinkhole = "0.0.0.0")
        {
            if (!MayEnforceHostsBaseline(_config)) return false;
            if (string.IsNullOrWhiteSpace(ruleGuid) || string.IsNullOrWhiteSpace(domainSuffix)) return false;

            try
            {
                using var policyRoot = Registry.LocalMachine.CreateSubKey(DnsPolicyConfigKey, true);
                if (policyRoot == null) return false;
                using var rule = policyRoot.CreateSubKey(ruleGuid, true);
                if (rule == null) return false;

                bool changed = false;
                var name = rule.GetValue("Name") as string[];
                if (name == null || name.Length != 1 ||
                    !string.Equals(name[0], domainSuffix, StringComparison.OrdinalIgnoreCase))
                {
                    rule.SetValue("Name", new[] { domainSuffix }, RegistryValueKind.MultiString);
                    changed = true;
                }
                if (rule.GetValue("Version") is not int v || v != 2)
                {
                    rule.SetValue("Version", 2, RegistryValueKind.DWord); changed = true;
                }
                if (rule.GetValue("ConfigOptions") is not int co || co != 0x8)
                {
                    rule.SetValue("ConfigOptions", 0x8, RegistryValueKind.DWord); changed = true;
                }
                if (rule.GetValue("GenericDNSServers") as string != sinkhole)
                {
                    rule.SetValue("GenericDNSServers", sinkhole, RegistryValueKind.String); changed = true;
                }
                if (rule.GetValue("IPSECCARestriction") == null)
                {
                    rule.SetValue("IPSECCARestriction", "", RegistryValueKind.String); changed = true;
                }

                if (changed) { ReloadDnsClientPolicyAndCache(); }
                return changed;
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[HostsFileGuard] BuildDomainNrptRule error");
                return false;
            }
        }

        // 
        // v2.7.6: Operator-defined reusable blocks (empty by default). Domain blocks reuse the
        // proven forum.hr path (hosts line + wildcard NRPT + DoH-off authority). IP blocks use
        // inbound/outbound Windows Firewall rules. Both gate on the always-on hardening posture.
        // 

        // Domains previously enforced by Gnyida that are now retired (no longer blocked by default).
        // On every startup, HostsFileGuard unconditionally strips the hosts lines and NRPT rule
        // for each of these, so existing installs are cleaned up without any user action.
        // v3.1.4: forum.hr retired (reverse shell behavioral detection covers the threat now).
        private static readonly string[] RetiredDomainBlocks = new[] { "forum.hr" };
        internal static string[] RetiredDomainBlocksForTest => RetiredDomainBlocks;

        // Track applied artifacts so we only write/log on change (idempotent self-heal) and so we
        // can tear a block down when it is later removed from the desired set (explicit unblock).
        private readonly HashSet<string> _appliedIpBlocks = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _appliedDomains = new(StringComparer.OrdinalIgnoreCase);
        private const string EnforcedIpBlockRulePrefix = "Gnyida-EnforcedIpBlock-";

        /// <summary>
        /// Test seam / posture gate for the operator-defined block enforcement. Follows the
        /// always-on hardening posture, so a null/default config still authorizes it (there is
        /// simply nothing to enforce when the lists are empty). Exposed for the default-deny test.
        /// </summary>
        internal static bool MayEnforceConfiguredBlocks(GnyidaConfig? config) =>
            ProductPosture.AllowsProactiveHostLockdown(config);

        /// <summary>
        /// Derives a stable, Gnyida-owned NRPT rule GUID from a domain so the same domain
        /// always maps to the same rule (find/repair/remove). Pure and testable.
        /// </summary>
        internal static string NrptRuleGuidForDomain(string domain)
        {
            using var md5 = System.Security.Cryptography.MD5.Create();
            var hash = md5.ComputeHash(Encoding.UTF8.GetBytes("Gnyida-EnforcedDomainBlock|" + domain.Trim().ToLowerInvariant()));
            return new Guid(hash).ToString("B"); // {xxxxxxxx-....}
        }

        /// <summary>Normalizes a config domain to a bare lowercase host (strips scheme/path/port).</summary>
        internal static string? NormalizeBlockDomain(string? raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return null;
            var d = raw!.Trim().ToLowerInvariant();
            int scheme = d.IndexOf("://", StringComparison.Ordinal);
            if (scheme >= 0) d = d.Substring(scheme + 3);
            d = d.Split('/')[0].Split(':')[0].TrimStart('.');
            return string.IsNullOrWhiteSpace(d) ? null : d;
        }

        private async Task EnforceConfiguredBlocks(string trigger, CancellationToken ct)
        {
            if (!MayEnforceConfiguredBlocks(_config)) return;

            // Desired set = UNION of the static operator config arrays and the runtime blocklist
            // service (empty when the service is not wired in, e.g. some tests). Normalized so
            // config + runtime entries dedupe identically.
            var desiredDomains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var raw in _config?.EnforcedDomainBlocks ?? Array.Empty<string>())
            {
                var d = NormalizeBlockDomain(raw);
                if (d != null) desiredDomains.Add(d);
            }
            var desiredIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var raw in _config?.EnforcedIpBlocks ?? Array.Empty<string>())
            {
                var ip = raw?.Trim();
                if (!string.IsNullOrEmpty(ip)) desiredIps.Add(ip!);
            }
            if (_runtimeBlocklist != null)
            {
                foreach (var d in _runtimeBlocklist.GetBlockedDomains()) desiredDomains.Add(d);
                foreach (var ip in _runtimeBlocklist.GetBlockedIps()) desiredIps.Add(ip);
            }

            // Tear down NRPT rule / firewall blocks for entries no longer desired.
            // Note: hosts-file entries are never cleared so threats cannot auto-allow themselves.
            RemoveStaleDomainBlocks(desiredDomains, trigger);
            RemoveStaleIpBlocks(desiredIps, trigger);

            if (desiredDomains.Count == 0 && desiredIps.Count == 0) return; // nothing to enforce

            // --- Domain blocks: hosts line (exact) + wildcard NRPT (apex + subdomains) ---
            var missingHostLines = new List<string>();
            foreach (var domain in desiredDomains)
            {
                // NRPT wildcard rule (leading-dot suffix) with a stable per-domain GUID.
                BuildDomainNrptRule(NrptRuleGuidForDomain(domain), "." + domain);
                _appliedDomains.Add(domain);

                // Hosts lines for the apex + www (exact-match layer alongside the NRPT wildcard).
                foreach (var host in new[] { domain, "www." + domain })
                    missingHostLines.Add("0.0.0.0 " + host);
            }

            if (missingHostLines.Count > 0)
            {
                try
                {
                    var content = await ReadHostsFileSafe();
                    if (content != null)
                    {
                        var existing = new HashSet<string>(content.Select(l => l.Trim()), StringComparer.OrdinalIgnoreCase);
                        var toAppend = missingHostLines.Where(l => !existing.Contains(l)).Distinct().ToList();
                        if (toAppend.Count > 0)
                        {
                            var appendText = "\r\n# Gnyida - enforced domain blocks (do not remove)\r\n" +
                                             string.Join("\r\n", toAppend) + "\r\n";
                            for (int i = 0; i < 3; i++)
                            {
                                try { File.AppendAllText(HostsFilePath, appendText, new UTF8Encoding(false)); break; }
                                catch (IOException) when (i < 2) { await Task.Delay(500, ct); }
                            }
                            _eventCooldown[HostsFilePath] = DateTime.UtcNow;
                            _lastKnownHash = ComputeFileHash(HostsFilePath);
                            _logger.LogWarning(
                                "[HostsFileGuard] Enforced {N} domain-block hosts line(s) (trigger: {Trigger})",
                                toAppend.Count, trigger);
                        }
                    }
                }
                catch (Exception ex) { _logger.LogDebug(ex, "[HostsFileGuard] EnforceConfiguredBlocks (domain hosts) error"); }
            }

            // --- IP blocks: inbound + outbound firewall block rules ---
            foreach (var ip in desiredIps)
            {
                if (_appliedIpBlocks.Contains(ip)) continue;
                if (EnsureIpFirewallBlock(ip))
                {
                    _appliedIpBlocks.Add(ip);
                    _logger.LogWarning("[HostsFileGuard] Enforced firewall IP block {IP} (trigger: {Trigger})", ip, trigger);
                    _ = _detectionEngine.EmitAsync(new DetectionEvent
                    {
                        RuleName = "Hardening: Operator IP Block Enforced",
                        Evidence = $"Inbound + outbound Windows Firewall block rules applied for IP {ip} (trigger: {trigger}).",
                        Reasoning = "A listed IP is blocked at the firewall (both directions). This is a " +
                                    "config/runtime-driven hardening block, not a detection - empty by default; only " +
                                    "IPs explicitly listed (operator config or runtime blocklist) are blocked.",
                        Confidence = 0.99,
                        Tier = DetectionTier.Tier2Indicator,
                        AuthorizedResponse = ResponseAction.LogOnly,
                        ProcessName = "SYSTEM",
                        ProcessId = 0,
                        SignalType = SignalType.AntiTamper,
                        Metadata = new Dictionary<string, string>
                        {
                            { "Action", "FirewallBlock" },
                            { "TargetIP", ip },
                            { "Trigger", trigger }
                        }
                    });
                }
            }
        }

        /// <summary>
        /// Removes the NRPT rule AND the hosts-file sinkhole lines for any domain we previously
        /// applied that is no longer in the desired set (an explicit unblock), as well as any domain
        /// in <see cref="RetiredDomainBlocks"/> (e.g. forum.hr) that is no longer desired.
        ///
        /// Previously, hosts lines were intentionally preserved on the theory that "threats cannot
        /// auto-allow themselves". That logic applies to threat-driven blocks, not operator-driven
        /// removals: when the operator explicitly unblocks a domain (or it is evicted from the
        /// retired-seed list), the hosts entry must be cleaned up too, otherwise the domain stays
        /// unreachable forever regardless of what the blocklist says.
        /// </summary>
        private void RemoveStaleDomainBlocks(HashSet<string> desired, string trigger)
        {
            var stale = _appliedDomains.Where(d => !desired.Contains(d)).ToHashSet(StringComparer.OrdinalIgnoreCase);

            // Also ensure any domain in RetiredDomainBlocks that is not desired is cleaned up
            // unconditionally so existing and upgraded installs have their NRPT rule and hosts lines removed.
            foreach (var domain in RetiredDomainBlocks)
            {
                if (!desired.Contains(domain))
                    stale.Add(domain);
            }

            if (stale.Count == 0) return;

            var removedList = new List<string>();
            foreach (var domain in stale)
            {
                // Delete the wildcard NRPT rule for this domain (both by GUID and by domain match).
                bool nrptRemoved = RemoveDomainNrptRule(NrptRuleGuidForDomain(domain), domain);

                // Strip the hosts-file sinkhole lines for this domain.
                bool hostsRemoved = CleanHostsLinesForDomain(domain, trigger);

                if (nrptRemoved || hostsRemoved || _appliedDomains.Contains(domain))
                    removedList.Add(domain);

                _appliedDomains.Remove(domain);
            }

            if (removedList.Count > 0)
            {
                _logger.LogWarning(
                    "[HostsFileGuard] Removed domain block(s) [{Domains}] — NRPT rule and hosts lines cleared (trigger: {Trigger})",
                    string.Join(", ", removedList), trigger);
            }
        }

        /// <summary>Removes any hosts-file sinkhole lines for a domain (exact and www). Idempotent.</summary>
        private bool CleanHostsLinesForDomain(string domain, string trigger)
        {
            try
            {
                if (!File.Exists(HostsFilePath)) return false;

                var lines = File.ReadAllLines(HostsFilePath);
                var hostsToRemove = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                {
                    "0.0.0.0 " + domain,
                    "0.0.0.0 www." + domain,
                    "127.0.0.1 " + domain,
                    "127.0.0.1 www." + domain,
                };
                var filtered = lines.Where(l =>
                {
                    var trimmed = l.Trim();
                    if (hostsToRemove.Contains(trimmed)) return false;
                    if (!trimmed.StartsWith("#", StringComparison.Ordinal))
                    {
                        var parts = trimmed.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                        if (parts.Length >= 2 && (parts[0] == "0.0.0.0" || parts[0] == "127.0.0.1"))
                        {
                            if (parts.Skip(1).Any(p =>
                                string.Equals(p, domain, StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(p, "www." + domain, StringComparison.OrdinalIgnoreCase)))
                            {
                                return false;
                            }
                        }
                    }
                    return true;
                }).ToArray();

                if (filtered.Length < lines.Length)
                {
                    File.WriteAllLines(HostsFilePath, filtered, new UTF8Encoding(false));
                    _lastKnownHash = ComputeFileHash(HostsFilePath);
                    _logger.LogWarning(
                        "[HostsFileGuard] Removed {N} hosts-file sinkhole line(s) for unblocked domain '{Domain}' (trigger: {Trigger})",
                        lines.Length - filtered.Length, domain, trigger);
                    return true;
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[HostsFileGuard] CleanHostsLinesForDomain error for {Domain}", domain);
            }
            return false;
        }

        /// <summary>Removes an NRPT wildcard rule by its Gnyida-owned GUID or domain suffix. Idempotent/best-effort.</summary>
        internal bool RemoveDomainNrptRule(string ruleGuid, string? domain = null)
        {
            try
            {
                using var policyRoot = Registry.LocalMachine.OpenSubKey(DnsPolicyConfigKey, true);
                if (policyRoot == null) return false;
                var subKeyNames = policyRoot.GetSubKeyNames();
                bool deleted = false;

                // 1. Direct GUID match (case-insensitive)
                var matchingKey = subKeyNames.FirstOrDefault(k => string.Equals(k, ruleGuid, StringComparison.OrdinalIgnoreCase));
                if (matchingKey != null)
                {
                    policyRoot.DeleteSubKeyTree(matchingKey, throwOnMissingSubKey: false);
                    deleted = true;
                }

                // 2. Also check if any rule matches the domain name/suffix (e.g. ".forum.hr" or "forum.hr")
                if (!string.IsNullOrWhiteSpace(domain))
                {
                    var dotDomain = "." + domain!.Trim().TrimStart('.');
                    var bareDomain = domain!.Trim().TrimStart('.');
                    foreach (var subKeyName in subKeyNames)
                    {
                        if (string.Equals(subKeyName, matchingKey, StringComparison.OrdinalIgnoreCase)) continue;
                        using var sub = policyRoot.OpenSubKey(subKeyName, false);
                        if (sub == null) continue;
                        if (sub.GetValue("Name") is string[] names && names.Any(n =>
                            string.Equals(n, dotDomain, StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(n, bareDomain, StringComparison.OrdinalIgnoreCase)))
                        {
                            policyRoot.DeleteSubKeyTree(subKeyName, throwOnMissingSubKey: false);
                            deleted = true;
                        }
                    }
                }

                if (deleted)
                {
                    ReloadDnsClientPolicyAndCache();
                    _logger.LogInformation("[HostsFileGuard] Removed NRPT wildcard rule for {Guid} / {Domain}", ruleGuid, domain ?? "");
                }
                return deleted;
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[HostsFileGuard] RemoveDomainNrptRule error");
                return false;
            }
        }

        /// <summary>
        /// Signals Dnscache to reload policy parameters (NRPT) via paramchange and flushes the resolver cache.
        /// </summary>
        private static void ReloadDnsClientPolicyAndCache()
        {
            try
            {
                using var scProc = Process.Start(new ProcessStartInfo(SystemTools.System32("sc.exe"), "control DnsCache paramchange")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true
                });
                scProc?.WaitForExit(2000);
            }
            catch (Exception ex) { BestEffort.Debug(ex, "HostsFileGuard.ReloadDnsClientPolicyAndCache #1"); }
            try { DnsFlushResolverCache(); } catch (Exception ex) { BestEffort.Debug(ex, "HostsFileGuard.ReloadDnsClientPolicyAndCache #2"); }
        }

        /// <summary>
        /// Removes firewall rules for any IP we previously applied that is no longer desired.
        /// </summary>
        private void RemoveStaleIpBlocks(HashSet<string> desired, string trigger)
        {
            var stale = _appliedIpBlocks.Where(ip => !desired.Contains(ip)).ToList();
            foreach (var ip in stale)
            {
                if (RemoveIpFirewallBlock(ip))
                {
                    _appliedIpBlocks.Remove(ip);
                    _logger.LogWarning("[HostsFileGuard] Removed firewall IP block {IP} on unblock (trigger: {Trigger})", ip, trigger);
                }
            }
        }

        /// <summary>Deletes the inbound + outbound Gnyida firewall rules for an IP. Best-effort.</summary>
        private bool RemoveIpFirewallBlock(string ip)
        {
            try
            {
                var safeLabel = ip.Replace(':', '_').Replace('.', '_');
                var ruleName = EnforcedIpBlockRulePrefix + safeLabel;
                foreach (var dir in new[] { "OUT", "IN" })
                {
                    var psi = new ProcessStartInfo(SystemTools.System32("netsh.exe"),
                        $"advfirewall firewall delete rule name=\"{ruleName}-{dir}\"")
                    {
                        UseShellExecute = false,
                        CreateNoWindow = true,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true
                    };
                    using var proc = Process.Start(psi);
                    proc?.WaitForExit(15000);
                }
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[HostsFileGuard] RemoveIpFirewallBlock failed for {IP}", ip);
                return false;
            }
        }

        /// <summary>
        /// Applies inbound + outbound Windows Firewall block rules for a single IP. Refuses
        /// loopback / broadcast / invalid addresses (never self-inflict a lockout). Modeled on
        /// CastDeviceGuard's block helper. Returns true if rules were applied.
        /// </summary>
        private bool EnsureIpFirewallBlock(string ip)
        {
            if (!System.Net.IPAddress.TryParse(ip, out var parsed) ||
                System.Net.IPAddress.IsLoopback(parsed) ||
                parsed.Equals(System.Net.IPAddress.Broadcast) ||
                parsed.Equals(System.Net.IPAddress.Any))
            {
                _logger.LogDebug("[HostsFileGuard] Refusing firewall block for invalid/reserved IP: {IP}", ip);
                return false;
            }

            try
            {
                var safeLabel = ip.Replace(':', '_').Replace('.', '_');
                var ruleName = EnforcedIpBlockRulePrefix + safeLabel;

                foreach (var dir in new[] { "out", "in" })
                {
                    var psi = new ProcessStartInfo(SystemTools.System32("netsh.exe"),
                        $"advfirewall firewall add rule name=\"{ruleName}-{dir.ToUpperInvariant()}\" dir={dir} action=block remoteip={ip} enable=yes")
                    {
                        UseShellExecute = false,
                        CreateNoWindow = true,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true
                    };
                    using var proc = Process.Start(psi);
                    proc?.WaitForExit(15000);
                }
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[HostsFileGuard] EnsureIpFirewallBlock failed for {IP}", ip);
                return false;
            }
        }

        /// <summary>
        /// When MitM defense is active, ensures the FCM mtalk blocking lines are present.
        /// Appends them if missing - does NOT touch any other user content.
        /// </summary>
        private async Task EnsureMitmLinesAsync(string trigger, CancellationToken ct)
        {
            try
            {
                var content = await ReadHostsFileSafe();
                if (content == null) return;

                var existingLines = new HashSet<string>(
                    content.Select(l => l.Trim()),
                    StringComparer.OrdinalIgnoreCase);

                var missingLines = MitmRequiredLines
                    .Where(l => !existingLines.Contains(l))
                    .ToList();

                if (missingLines.Count == 0) return;

                // Append missing MitM lines - preserve everything else
                _logger.LogWarning(
                    "[HostsFileGuard] MitM defense active - appending {Count} missing FCM block lines (trigger: {Trigger})",
                    missingLines.Count, trigger);

                var appendText = "\r\n# Gnyida MitM Defense - FCM push channel block (do not remove while MitmDefense is enabled)\r\n" +
                                 string.Join("\r\n", missingLines) + "\r\n";

                for (int i = 0; i < 3; i++)
                {
                    try
                    {
                        File.AppendAllText(HostsFilePath, appendText, new UTF8Encoding(false));
                        break;
                    }
                    catch (IOException) when (i < 2)
                    {
                        await Task.Delay(500, ct);
                    }
                }

                // Update hash after our write
                _eventCooldown[HostsFilePath] = DateTime.UtcNow;
                _lastKnownHash = ComputeFileHash(HostsFilePath);

                await _detectionEngine.EmitAsync(new DetectionEvent
                {
                    RuleName = "MitM Defense: FCM Hosts Lines Restored",
                    Evidence = $"MitM defense is active but {missingLines.Count} FCM blocking lines were missing from hosts. " +
                               $"Lines have been re-appended (trigger: {trigger}).",
                    Reasoning = "When MitmDefense is enabled, the FCM push channel (mtalk.google.com) must be " +
                                "blocked in hosts to prevent 'Send Tab to Self' attacks after Chrome token theft. " +
                                "Removal of these lines while MitmDefense is active indicates tampering.",
                    Confidence = 0.85,
                    Tier = DetectionTier.Tier1Behavioral,
                    AuthorizedResponse = ResponseAction.LogOnly,
                    ProcessName = "Gnyida",
                    ProcessId = System.Net48Environment.ProcessId,
                    SignalType = SignalType.AntiTamper,
                    Metadata = new Dictionary<string, string>
                    {
                        { "File", "hosts" },
                        { "Trigger", trigger },
                        { "MissingLines", missingLines.Count.ToString() }
                    }
                });
            }
            catch (OperationCanceledException ex) { _logger.LogDebug(ex, "[HostsFileGuard] EnsureMitmLinesAsync failed"); }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[HostsFileGuard] EnsureMitmLines error");
            }
        }

        private static bool IsProtectedDomain(string hostname)
        {
            foreach (var domain in ProtectedDomains)
            {
                if (string.Equals(hostname, domain, StringComparison.OrdinalIgnoreCase) ||
                    hostname.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        private static bool IsSuspiciousIp(string ip)
        {
            foreach (var prefix in SuspiciousRedirectTargets)
            {
                if (ip.StartsWith(prefix, StringComparison.Ordinal))
                    return true;
            }
            return false;
        }

        private static bool IsLoopback(string ip)
        {
            return ip == "127.0.0.1" || ip == "::1" || ip == "0.0.0.0";
        }

        private static async Task<string[]?> ReadHostsFileSafe()
        {
            try
            {
                // Use FileShare.ReadWrite so we don't block other editors
                using var stream = File.Open(HostsFilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(stream, Encoding.UTF8);
                var text = await reader.ReadToEndAsync();
                return text.Split(new[] { "\r\n", "\n" }, StringSplitOptions.None);
            }
            catch { return null; }
        }

        private void StartWatcher()
        {
            try
            {
                _watcher = new FileSystemWatcher(DriversEtcPath)
                {
                    NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.Size,
                    Filter = "hosts",
                    IncludeSubdirectories = false,
                    EnableRaisingEvents = true
                };

                _watcher.Changed += OnHostsChanged;

                _logger.LogInformation("[HostsFileGuard] Watcher active on {Path}", HostsFilePath);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[HostsFileGuard] Failed to start watcher");
            }
        }

        private async void OnHostsChanged(object sender, FileSystemEventArgs e)
        {
            try
            {
                // Cooldown check (avoid processing our own MitM line appends)
                if (_eventCooldown.TryGetValue(e.FullPath, out var lastAction) &&
                    DateTime.UtcNow - lastAction < CooldownPeriod)
                    return;

                await ScanHostsFileAsync(e.ChangeType.ToString(), CancellationToken.None);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[HostsFileGuard] OnHostsChanged error");
            }
        }

        private static (int pid, string name) GetModifyingProcess(string filePath)
        {
            try
            {
                if (!File.Exists(filePath)) return (0, "Unknown");
                var lastWrite = File.GetLastWriteTimeUtc(filePath);
                foreach (var proc in Process.GetProcesses())
                {
                    try
                    {
                        var name = proc.ProcessName;
                        if (string.Equals(name, "csrss") || string.Equals(name, "wininit") ||
                            string.Equals(name, "services") || string.Equals(name, "smss") ||
                            string.Equals(name, "lsass") || string.Equals(name, "svchost") ||
                            string.Equals(name, "winlogon") || string.Equals(name, "explorer") ||
                            string.Equals(name, "dwm") || string.Equals(name, "System") ||
                            string.Equals(name, "msiexec") || string.Equals(name, "TrustedInstaller") ||
                            string.Equals(name, "cmd") || string.Equals(name, "powershell") ||
                            string.Equals(name, "pwsh") || string.Equals(name, "notepad") ||
                            string.Equals(name, "code"))
                        {
                            continue;
                        }

                        if (proc.StartTime.ToUniversalTime() <= lastWrite &&
                            proc.StartTime.ToUniversalTime() > lastWrite.AddSeconds(-5) &&
                            proc.Id > 4)
                        {
                            return (proc.Id, name);
                        }
                    }
                    catch (Exception ex) { BestEffort.Debug(ex, "HostsFileGuard.GetModifyingProcess #1"); }
                }
            }
            catch (Exception ex) { BestEffort.Debug(ex, "HostsFileGuard.GetModifyingProcess #2"); }
            return (0, "Unknown");
        }

        private static string ComputeFileHash(string path)
        {
            try
            {
                using var stream = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var sha = SHA256.Create();
                return ConvertHex.ToHexString(sha.ComputeHash(stream));
            }
            catch { return string.Empty; }
        }

        private void DisposeWatcher()
        {
            if (_watcher != null)
            {
                _watcher.EnableRaisingEvents = false;
                _watcher.Dispose();
                _watcher = null;
            }
        }

        public override async Task StopAsync(CancellationToken ct)
        {
            DisposeWatcher();
            await base.StopAsync(ct);
        }

        // Documented public Win32 API - clears the DNS resolver cache (equivalent to
        // "ipconfig /flushdns") so a freshly applied NRPT rule blocks forum.hr right away.
        [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache")]
        private static extern uint DnsFlushResolverCache();
    }
}
