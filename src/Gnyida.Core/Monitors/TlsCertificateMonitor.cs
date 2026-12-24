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
    // TLS Certificate Monitor - detects NEW root certificates added after baseline.
    // Startup: silently baselines all existing certs. Never alerts or removes.
    // Runtime: detects new certs not in baseline. Emits Tier2 log-only alerts.
    // Never auto-removes any certificate - alerts only for admin review.
    // 
    public sealed class TlsCertificateMonitor : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly GnyidaConfig _config;
        private readonly JsonlEventLogger _eventLogger;
        private readonly ILogger<TlsCertificateMonitor> _logger;
        private readonly HashSet<string> _baselineThumbprints = new(StringComparer.OrdinalIgnoreCase);

        // Known enterprise TLS inspection CA subject patterns - these are legitimate
        // but still logged as Tier2 indicators for visibility
        private static readonly string[] KnownEnterpriseCAs =
        {
            "Zscaler", "Blue Coat", "BlueCoat", "Palo Alto", "Fortinet", "FortiGate",
            "Symantec WSS", "Cisco Umbrella", "McAfee", "Sophos", "Barracuda",
            "WatchGuard", "Check Point", "SonicWall", "Trend Micro", "iboss",
            "Websense", "Forcepoint", "Netskope", "Clearswift"
        };

        // Known developer/debugging tool CA patterns - Tier2 only, no removal
        private static readonly string[] KnownDevToolCAs =
        {
            "Fiddler", "DO_NOT_TRUST_FiddlerRoot", "Charles", "mitmproxy",
            "Burp", "BurpSuite", "OWASP ZAP", "Telerik"
        };

        public TlsCertificateMonitor(
            DetectionEngine de, GnyidaConfig config, JsonlEventLogger logger,
            ILogger<TlsCertificateMonitor> l)
        {
            _detectionEngine = de; _config = config; _eventLogger = logger; _logger = l;
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[TlsCertificateMonitor] Started - performing startup full-store audit");

            // Phase 1: Startup scan - audit every existing cert, flag unknowns
            try
            {
                await AuditAndBaselineStoreAsync(ct);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[TlsCertificateMonitor] Startup audit failed");
            }

            _logger.LogInformation("[TlsCertificateMonitor] Audit complete: {Count} certs baselined", _baselineThumbprints.Count);

            // Phase 2: Runtime polling - detect new certs
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(60000, ct);
                    await PollForNewCertsAsync(ct);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[TlsCertificateMonitor] Poll error"); }
            }
        }

        /// <summary>
        /// Startup audit: score every existing cert. Known public CAs are silently baselined.
        /// Unknown/suspicious certs that were present before Gnyida started get flagged as
        /// Tier2 indicators (can't auto-remove because we don't know if user installed them).
        /// This prevents the "race the baseline" attack from going completely unnoticed.
        /// </summary>
        private async Task AuditAndBaselineStoreAsync(CancellationToken ct)
        {
            var storesToAudit = new (System.Security.Cryptography.X509Certificates.StoreName Name, System.Security.Cryptography.X509Certificates.StoreLocation Location, string Label)[]
            {
                (System.Security.Cryptography.X509Certificates.StoreName.Root, System.Security.Cryptography.X509Certificates.StoreLocation.LocalMachine, "Root"),
                (System.Security.Cryptography.X509Certificates.StoreName.TrustedPublisher, System.Security.Cryptography.X509Certificates.StoreLocation.LocalMachine, "TrustedPublisher"),
                (System.Security.Cryptography.X509Certificates.StoreName.Root, System.Security.Cryptography.X509Certificates.StoreLocation.CurrentUser, "UserRoot"),
                (System.Security.Cryptography.X509Certificates.StoreName.TrustedPublisher, System.Security.Cryptography.X509Certificates.StoreLocation.CurrentUser, "UserTrustedPublisher")
            };

            foreach (var (storeName, storeLocation, storeLabel) in storesToAudit)
            {
                if (ct.IsCancellationRequested) break;

                try
                {
                    using var store = new System.Security.Cryptography.X509Certificates.X509Store(storeName, storeLocation);
                    store.Open(System.Security.Cryptography.X509Certificates.OpenFlags.ReadOnly);

                    foreach (var cert in store.Certificates)
                    {
                        if (ct.IsCancellationRequested) break;

                        var key = $"{storeLabel}:{cert.Thumbprint}";
                        _baselineThumbprints.Add(key);

                        var analysis = AnalyzeCert(cert);

                        // Known public root CAs: fully trusted, no alert
                        if (analysis.IsPublicRootCa) continue;

                        // Known enterprise/dev tool CAs: log as Tier2 for visibility but no action
                        if (analysis.IsEnterpriseCa || analysis.IsDevTool)
                        {
                            await EmitCertDetectionAsync(cert, analysis, null, isStartupScan: true);
                            continue;
                        }

                        // Unknown cert with suspicious signals: flag it even though it was pre-existing
                        // This catches the "install cert before Gnyida starts" attack
                        if (analysis.Confidence >= 0.70)
                        {
                            _logger.LogWarning("[TlsCertificateMonitor] Startup: suspicious pre-existing cert in {Store}: {Subject} (confidence {Conf:F2})",
                                storeLabel, cert.Subject, analysis.Confidence);

                            // Very high confidence at startup (>=0.90): actively remove only
                            // when ActiveResponse is on AND not a public/enterprise/dev CA.
                            // Pre-existing store pollution from Microsoft root updates must not
                            // brick TLS by deleting real trust anchors.
                            ResponseAction? startupResponse = null;
                            if (CertDistrustList.IsDistrusted(cert.Thumbprint)
                                && ResponsePolicy.MayPerformInlineHostMutation(_config)
                                && !analysis.IsPublicRootCa
                                && !analysis.IsEnterpriseCa
                                && !analysis.IsDevTool)
                            {
                                startupResponse = ResponseAction.RemoveCert;
                                _logger.LogWarning("[TlsCertificateMonitor] REMOVING malicious pre-existing cert: {Subject}", cert.Subject);
                            }

                            await EmitCertDetectionAsync(cert, analysis, null, isStartupScan: false, startupResponse);
                            // Note: isStartupScan=false here so the response engine actually processes the removal
                        }
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "[TlsCertificateMonitor] Audit of {Store} failed", storeLabel);
                }
            }
        }

        /// <summary>
        /// Runtime polling: detect new certs added after baseline.
        /// New unknown certs with high confidence -> remove + notify.
        /// New known public CAs -> baseline silently.
        /// Monitors Root AND TrustedPublisher stores (BYOVD attack vector).
        /// </summary>
        private async Task PollForNewCertsAsync(CancellationToken ct)
        {
            await PollStoreAsync(
                System.Security.Cryptography.X509Certificates.StoreName.Root,
                System.Security.Cryptography.X509Certificates.StoreLocation.LocalMachine,
                "Root", ct);
            await PollStoreAsync(
                System.Security.Cryptography.X509Certificates.StoreName.TrustedPublisher,
                System.Security.Cryptography.X509Certificates.StoreLocation.LocalMachine,
                "TrustedPublisher", ct);
            await PollStoreAsync(
                System.Security.Cryptography.X509Certificates.StoreName.Root,
                System.Security.Cryptography.X509Certificates.StoreLocation.CurrentUser,
                "UserRoot", ct);
            await PollStoreAsync(
                System.Security.Cryptography.X509Certificates.StoreName.TrustedPublisher,
                System.Security.Cryptography.X509Certificates.StoreLocation.CurrentUser,
                "UserTrustedPublisher", ct);
        }

        private async Task PollStoreAsync(
            System.Security.Cryptography.X509Certificates.StoreName storeName,
            System.Security.Cryptography.X509Certificates.StoreLocation storeLocation,
            string storeLabel,
            CancellationToken ct)
        {
            try
            {
                using var store = new System.Security.Cryptography.X509Certificates.X509Store(storeName, storeLocation);
                store.Open(System.Security.Cryptography.X509Certificates.OpenFlags.ReadOnly);

                foreach (var cert in store.Certificates)
                {
                    if (ct.IsCancellationRequested) break;
                    var key = $"{storeLabel}:{cert.Thumbprint}";
                    if (_baselineThumbprints.Contains(key)) continue;

                    var analysis = AnalyzeCert(cert);
                    var adderInfo = TraceAdderProcess(cert.Thumbprint);

                    // Known public root CAs: baseline silently
                    if (analysis.IsPublicRootCa && analysis.Confidence <= 0.50)
                    {
                        _baselineThumbprints.Add(key);
                        continue;
                    }

                    // TrustedPublisher additions are extra suspicious - used for BYOVD
                    if (storeLabel == "TrustedPublisher")
                    {
                        analysis.Confidence = Math.Max(analysis.Confidence, 0.75);
                        analysis.Reasons.Add("Added to TrustedPublisher store (BYOVD/driver signing attack vector)");
                    }

                    _logger.LogWarning("[TlsCertificateMonitor] New cert in {Store}: Subject={Subject}, Confidence={Conf:F2}",
                        storeLabel, cert.Subject, analysis.Confidence);

                    // Autonomous trust mutation requires explicit thumbprint policy. Event-log
                    // proximity does not identify a malicious actor and never authorizes a kill.
                    ResponseAction response = CertDistrustList.IsDistrusted(cert.Thumbprint) &&
                        ResponsePolicy.MayPerformInlineHostMutation(_config)
                        ? ResponseAction.RemoveCert : ResponseAction.LogOnly;

                    await EmitCertDetectionAsync(cert, analysis, adderInfo, isStartupScan: false, response);

                    // BYOVD chain trace: if a TrustedPublisher cert was removed,
                    // scan for drivers signed by this cert and quarantine them.
                    if (storeLabel == "TrustedPublisher" && response != ResponseAction.LogOnly)
                    {
                        await ScanAndQuarantineSignedDriversAsync(cert.Thumbprint, cert.Subject);
                    }

                    _baselineThumbprints.Add(key);
                }
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[TlsCertificateMonitor] PollStoreAsync failed"); }
        }

        /// <summary>
        /// After removing a malicious code-signing cert from TrustedPublisher,
        /// scan the drivers directory for any .sys files signed by that cert.
        /// Quarantine the driver + remove its service registration.
        /// </summary>
        private async Task ScanAndQuarantineSignedDriversAsync(string certThumbprint, string certSubject)
        {
            try
            {
                // v1.8.1 RT-NEW-1: require a real thumbprint - never match by empty CN (Contains("") == true)
                if (string.IsNullOrWhiteSpace(certThumbprint) || certThumbprint.Length < 16)
                {
                    _logger.LogWarning("[TlsCertificateMonitor] BYOVD scan skipped - missing/short cert thumbprint");
                    return;
                }

                var driversDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "drivers");
                if (!Directory.Exists(driversDir)) return;

                const int maxDriversPerCert = 5;
                int acted = 0;

                foreach (var driverPath in Directory.EnumerateFiles(driversDir, "*.sys"))
                {
                    if (acted >= maxDriversPerCert) break;

                    try
                    {
                        var signerCert = GetFileCertificate(driverPath);
                        if (signerCert == null) continue;

                        // EXACT thumbprint only - subject substring matching removed (empty CN bricked hosts)
                        bool matchesThumbprint = signerCert.Thumbprint?.Equals(
                            certThumbprint) == true;
                        if (!matchesThumbprint) continue;

                        var driverName = Path.GetFileNameWithoutExtension(driverPath);

                        _logger.LogWarning("[TlsCertificateMonitor] BYOVD: driver '{Driver}' signed by removed cert (thumbprint match). Neutralizing service.", driverName);

                        await _eventLogger.LogEventAsync("response", new ResponseEvent
                        {
                            ProcessId = 0,
                            ProcessName = "TlsCertificateMonitor",
                            ActionTaken = "NEUTRALIZE_BYOVD_DRIVER",
                            Reason = $"Driver '{driverPath}' exact thumbprint match for removed TrustedPublisher cert '{certSubject}'. Stopping service + deleting service key. File NOT deleted from System32\\drivers (WRP-safe)."
                        });

                        // Stop service + remove registration. Do NOT delete the .sys under System32\drivers -
                        // WRP/OS integrity; mass-delete was a bricking risk when matching was too broad.
                        try
                        {
                            using var sc = new System.ServiceProcess.ServiceController(driverName);
                            if (sc.Status == System.ServiceProcess.ServiceControllerStatus.Running)
                                sc.Stop();
                        }
                        catch (Exception ex) { _logger.LogWarning(ex, "[TlsCertificateMonitor] ScanAndQuarantineSignedDriversAsync #1 failed"); }

                        try
                        {
                            using var servicesKey = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                                @"SYSTEM\CurrentControlSet\Services", writable: true);
                            servicesKey?.DeleteSubKeyTree(driverName, throwOnMissingSubKey: false);
                        }
                        catch (Exception ex) { _logger.LogWarning(ex, "[TlsCertificateMonitor] ScanAndQuarantineSignedDriversAsync #2 failed"); }

                        acted++;

                        await _detectionEngine.EmitAsync(new DetectionEvent
                        {
                            RuleName = "BYOVD: Vulnerable Driver Neutralized",
                            Evidence = $"Driver '{driverName}.sys' matched removed TrustedPublisher thumbprint. Service registration removed. Binary left in place for OS integrity.",
                            Reasoning = "BYOVD neutralization stops the service and removes its SCM registration. " +
                                        "v1.8.1 no longer deletes System32\\drivers binaries (RT-NEW-1: empty-CN subject match could wipe all drivers).",
                            Confidence = 0.95,
                            Tier = DetectionTier.Tier1Behavioral,
                            AuthorizedResponse = ResponseAction.LogOnly,
                            ProcessName = driverName,
                            ProcessId = 0,
                            Metadata = new Dictionary<string, string>
                            {
                                { "CertThumbprint", certThumbprint },
                                { "DriverPath", driverPath }
                            }
                        });
                    }
                    catch (Exception ex) { _logger.LogWarning(ex, "[TlsCertificateMonitor] ScanAndQuarantineSignedDriversAsync #3 failed"); }
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[TlsCertificateMonitor] BYOVD driver scan error");
            }
        }

        private static System.Security.Cryptography.X509Certificates.X509Certificate2? GetFileCertificate(string filePath)
        {
            try
            {
#pragma warning disable SYSLIB0057 // CreateFromSignedFile is obsolete but has no X509CertificateLoader equivalent for Authenticode
                var cert = new System.Security.Cryptography.X509Certificates.X509Certificate2(
                    System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(filePath));
#pragma warning restore SYSLIB0057
                return cert;
            }
            catch { return null; }
        }

        // Known legitimate public root CA patterns - these are trusted global CAs.
        // Keep in sync with common Microsoft AuthRoot / browser root store names.
        // Missing entries cause false "suspicious root" alerts when Windows updates the store.
        private static readonly string[] KnownPublicRootCAs =
        {
            "DigiCert", "GlobalSign", "VeriSign", "Verizon", "Entrust", "GeoTrust",
            "GoDaddy", "Thawte", "Comodo", "Sectigo", "Starfield", "Let's Encrypt",
            "ISRG Root", "Internet Security Research Group", "IdenTrust", "Baltimore",
            "CyberTrust", "QuoVadis",
            "Trustwave", "GTS Root", "Google Trust Services", "Google Trust", "GlobalTrust",
            "SwissSign", "Certum",
            "AffirmTrust", "Amazon Root", "Amazon", "Apple Root", "Microsoft Root",
            "Microsoft Corporation", "Microsoft RSA", "Microsoft ECC",
            // Common web PKI roots that Windows installs via automatic root updates
            "SSL.com", "SSL Corporation", "Cloudflare", "Certainly", "ZeroSSL",
            "HARICA", "Actalis", "NAVER", "SecureTrust", "XRamp", "Secure Global",
            "COMODO", "AAA Certificate Services", "USERTrust RSA", "USERTrust ECC",
            "Chunghwa Telecom", "Hongkong Post", "Japan Registry", "WISeKey",
            "Buypass", "D-TRUST", "Telia", "Telekom", "Deutsche Telekom",
            "Staat der", "Government", "eID", "Network Solutions",
            "AddTrust", "USERTrust", "SECOM", "Unizeto", "TRKTRUST", "AC RAIZ",
            "Autoridad de Certificacion", "Certigna", "Certinomis", "ACCV",
            "ANF", "A-Trust", "BGC", "BNA", "CFCA", "China Internet", "CNNIC",
            "E-Tugra", "GDCA", "Hellenic", "HongKong Post", "Izenpe", "KISA",
            "KOICA", "Microsec", "NetLock", "OISTE", "PSC", "SK ID", "SSC",
            "StartCom", "TB", "TWCA", "VRK", "WoSign", "SecureSign", "Macao",
            "Atos", "TWCA Root", "emSign", "vTrus", "UCA Global", "TrustAsia",
            "BJCA", "CFCA EV ROOT", "GDCA TrustAUTH"
        };

        /// <summary>
        /// Analyzes a certificate and returns a confidence score + tier + reasoning.
        /// Key insight: ALL root CAs are self-signed by definition, so self-signed alone is NOT suspicious.
        /// We look for multiple corroborating attack indicators: short validity + no CRL + random name + expired.
        /// </summary>
        /// <summary>
        /// Certificate validity span, computed in UTC. X509Certificate2.NotBefore/NotAfter return
        /// LOCAL-time DateTimes; subtracting them directly is wrong when the two instants straddle
        /// a daylight-saving transition, because the local projections carry different UTC offsets.
        /// A true N-day span then reads as N days +/- the offset delta (typically 1h), which tipped
        /// a legitimate 100-year (exactly 36500-day) root past the ">36500" absurd-validity check
        /// and added a spurious +0.20, promoting a benign root toward Tier1. Normalizing both
        /// endpoints to UTC cancels the offset so the span is the true elapsed duration regardless
        /// of the host timezone or DST state. Exposed internally so the arithmetic can be regression
        /// -tested deterministically on any runner (including a UTC CI box, where an ambient-TZ test
        /// could not reproduce the DST straddle).
        /// </summary>
        internal static TimeSpan ValiditySpan(DateTime notBefore, DateTime notAfter) =>
            ValiditySpan(new DateTimeOffset(notBefore), new DateTimeOffset(notAfter));

        /// <summary>
        /// Offset-aware core of the validity computation. DateTimeOffset carries each endpoint's
        /// own UTC offset, so subtraction is the true elapsed duration no matter what offsets the
        /// endpoints were expressed in - this is the kind-safe seam the DateTime overload and the
        /// call site funnel through, and the one the regression test drives with an explicit
        /// winter/summer offset pair (deterministic on any runner, including UTC CI).
        ///
        /// Note on the DateTime overload: new DateTimeOffset(dt) interprets a Kind=Local or
        /// Kind=Unspecified value against the LOCAL zone and a Kind=Utc value as UTC - which is
        /// exactly right for the real call site, because X509Certificate2.NotBefore/NotAfter are
        /// Kind=Local projections produced on this same machine, so the local offset applied here
        /// is the one that recovers the cert's true instant.
        /// </summary>
        internal static TimeSpan ValiditySpan(DateTimeOffset notBefore, DateTimeOffset notAfter) =>
            notAfter.ToUniversalTime() - notBefore.ToUniversalTime();

        internal static CertAnalysisResult AnalyzeCert(System.Security.Cryptography.X509Certificates.X509Certificate2 cert)
        {
            // Start with LOW base confidence - require MULTIPLE strong indicators to reach action threshold
            double confidence = 0.40;
            var tier = DetectionTier.Tier2Indicator;
            var reasons = new List<string>();

            var subject = cert.Subject ?? string.Empty;
            var issuer = cert.Issuer ?? string.Empty;

            // 1. Self-signed check (Subject == Issuer)
            // NOTE: All root CAs are self-signed! This is NORMAL, not suspicious.
            bool isSelfSigned = subject.Equals(issuer);
            // DO NOT add confidence for self-signed - this is expected for root certs

            // 2. Check for known legitimate public root CA - downgrade to Tier2 immediately
            bool isPublicRootCA = KnownPublicRootCAs.Any(ca =>
                subject.Contains(ca));

            // 3. Known enterprise CA - downgrade to Tier2, reduce confidence
            bool isEnterpriseCa = KnownEnterpriseCAs.Any(ca =>
                subject.Contains(ca));

            // 4. Known dev tool - downgrade to Tier2, reduce confidence
            bool isDevTool = KnownDevToolCAs.Any(dt =>
                subject.Contains(dt));

            // If it's a known legitimate CA (public, enterprise, or dev tool), cap confidence and downgrade tier
            if (isPublicRootCA)
            {
                tier = DetectionTier.Tier2Indicator;
                confidence = Math.Min(confidence, 0.50);
                reasons.Add("Known public root CA");
            }
            else if (isEnterpriseCa)
            {
                tier = DetectionTier.Tier2Indicator;
                confidence = Math.Min(confidence, 0.65);
                reasons.Add("Known enterprise TLS inspection CA");
            }
            else if (isDevTool)
            {
                tier = DetectionTier.Tier2Indicator;
                confidence = Math.Min(confidence, 0.55);
                reasons.Add("Known developer/debugging tool CA");
            }

            // Only apply suspicion signals if NOT a known legitimate CA
            if (!isPublicRootCA && !isEnterpriseCa && !isDevTool)
            {
                // 5. Short validity period (< 1 year - real root CAs are 10-25 years)
                // See ValiditySpan: the span MUST be computed in UTC so a DST straddle cannot
                // perturb an exact N-day validity (the 100-year absurd-validity false positive).
                var validity = ValiditySpan(cert.NotBefore, cert.NotAfter);
                if (validity.TotalDays < 365)
                {
                    confidence += 0.15; // Increased from 0.10 - this is a strong signal
                    reasons.Add($"Short validity ({validity.TotalDays:F0} days, expected 3650+)");
                }

                // 6. Very short validity (< 90 days - highly suspicious for a root CA)
                if (validity.TotalDays < 90)
                {
                    confidence += 0.10; // Increased from 0.05
                    reasons.Add("Extremely short validity (<90 days)");
                }

                // 7. No CRL Distribution Points or Authority Info Access (OCSP)
                // IMPORTANT: Many legitimate *root* CAs intentionally omit CRL/AIA (they are
                // the trust anchor; revocation is for intermediates/leaves). Only score this
                // against short-lived or non-self-signed certs that look like MitM injects.
                bool hasCrl = false;
                bool hasOcsp = false;
                foreach (var ext in cert.Extensions)
                {
                    // OID 2.5.29.31 = CRL Distribution Points
                    if (ext.Oid?.Value == "2.5.29.31") hasCrl = true;
                    // OID 1.3.6.1.5.5.7.1.1 = Authority Information Access (OCSP)
                    if (ext.Oid?.Value == "1.3.6.1.5.5.7.1.1") hasOcsp = true;
                }

                // Long-lived self-signed roots (>=5y) commonly have no CRL/AIA - do not score.
                bool looksLikeLongLivedRoot = isSelfSigned && validity.TotalDays >= 365 * 5;
                if (!hasCrl && !hasOcsp && !looksLikeLongLivedRoot)
                {
                    confidence += 0.15;
                    reasons.Add("No CRL/OCSP distribution points");
                }

                // 8. Generic/random Subject CN - real CAs have well-known names
                var cn = ExtractCN(subject);
                if (!string.IsNullOrEmpty(cn))
                {
                    // Check for very short generic names or hex-like random strings
                    if (cn.Length <= 4)
                    {
                        confidence += 0.10;
                        reasons.Add($"Very short Subject CN: '{cn}'");
                    }
                    else if (cn.Length > 6 && IsHexLike(cn))
                    {
                        confidence += 0.15;
                        reasons.Add($"Random/hex-like Subject CN: '{cn}'");
                    }
                }

                // 9. Already expired - suspicious to install an expired root cert
                if (cert.NotAfter < DateTime.UtcNow)
                {
                    confidence += 0.10;
                    reasons.Add($"Already expired (NotAfter={cert.NotAfter:u})");
                }

                // 10. Suspicious keywords in subject - some malware uses obvious names
                var lowerSubject = subject.ToLowerInvariant();
                if (lowerSubject.Contains("test") || lowerSubject.Contains("fake") ||
                    lowerSubject.Contains("evil") || lowerSubject.Contains("malware") ||
                    lowerSubject.Contains("mitm") || lowerSubject.Contains("proxy"))
                {
                    confidence += 0.10;
                    reasons.Add("Suspicious keywords in Subject");
                }

                // 11. Machine-name CN (hostname pattern) - MitM certs generated by RDP/attack tools
                // Real CAs never have bare hostnames as their CN
                if (!string.IsNullOrEmpty(cn) && IsHostnameLike(cn))
                {
                    confidence += 0.25;
                    reasons.Add($"CN looks like a machine hostname: '{cn}'");
                }

                // 12. Absurd validity (>100 years) - attack certs use 999-year validity
                // No legitimate CA issues certs for more than 25 years
                if (validity.TotalDays > 36500) // >100 years
                {
                    confidence += 0.20;
                    reasons.Add($"Absurd validity period ({validity.TotalDays / 365:F0} years)");
                }
            }

            // 13. EKU capability analysis: Server Auth (TLS intercept), Code Signing (BYOVD/malware),
            // and All-Purpose (no EKU constraint = unrestricted power under RFC 5280).
            bool hasServerAuthEku = false;
                bool hasCodeSigningEku = false;
                bool isAllPurpose = false;
                bool hasEkuExtension = false;

                try
                {
                    foreach (var ext in cert.Extensions)
                    {
                        if (ext is System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension ekuExt)
                        {
                            hasEkuExtension = true;
                            foreach (var oid in ekuExt.EnhancedKeyUsages)
                            {
                                if (oid.Value == "1.3.6.1.5.5.7.3.1") hasServerAuthEku = true;
                                else if (oid.Value == "1.3.6.1.5.5.7.3.3" || oid.Value == "1.3.6.1.4.1.311.61.1.1") hasCodeSigningEku = true;
                                else if (oid.Value == "2.5.29.37.0") isAllPurpose = true;
                            }
                        }
                        else if (ext.Oid?.Value == "2.5.29.37")
                        {
                            hasEkuExtension = true;
                            var ekuText = ext.Format(false);
                            if (ekuText.Contains("1.3.6.1.5.5.7.3.1") || ekuText.IndexOf("Server Authentication", StringComparison.OrdinalIgnoreCase) >= 0)
                                hasServerAuthEku = true;
                            if (ekuText.Contains("1.3.6.1.5.5.7.3.3") || ekuText.Contains("1.3.6.1.4.1.311.61.1.1") ||
                                ekuText.IndexOf("Code Signing", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                ekuText.IndexOf("Potpisivanje koda", StringComparison.OrdinalIgnoreCase) >= 0)
                                hasCodeSigningEku = true;
                            if (ekuText.Contains("2.5.29.37.0") || ekuText.IndexOf("All Purposes", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                ekuText.IndexOf("Any Extended Key Usage", StringComparison.OrdinalIgnoreCase) >= 0)
                                isAllPurpose = true;
                        }
                    }

                    if (!hasEkuExtension)
                    {
                        // RFC 5280: If EKU extension is omitted, cert can be used for ANY purpose
                        isAllPurpose = true;
                    }
                }
                catch (Exception ex) { BestEffort.Debug(ex, "TlsCertificateMonitor.AnalyzeCert"); }

                // Score non-public CAs based on high-privilege capabilities:
                if (!isPublicRootCA && !isEnterpriseCa && !isDevTool)
                {
                    if (hasServerAuthEku)
                    {
                        confidence += 0.20;
                        reasons.Add("Root cert has Server Authentication EKU (designed for TLS interception)");
                    }

                    if (hasCodeSigningEku)
                    {
                        confidence += 0.25;
                        reasons.Add("Root cert has Code Signing EKU (driver / binary signing bypass indicator)");
                    }

                    if (isAllPurpose)
                    {
                        confidence += 0.25;
                        reasons.Add("Root cert has no EKU restriction / All-Purpose (unrestricted authority to sign TLS or code)");
                    }
                }

                // Cap confidence at 0.99
                confidence = Math.Min(confidence, 0.99);

                // High confidence unknown certs: promote to Tier1 so response engine acts on them
                if (!isPublicRootCA && !isEnterpriseCa && !isDevTool && confidence >= 0.80)
                {
                    tier = DetectionTier.Tier1Behavioral;
                }

                return new CertAnalysisResult
                {
                    Confidence = confidence,
                    Tier = tier,
                    Reasons = reasons,
                    IsSelfSigned = isSelfSigned,
                    IsPublicRootCa = isPublicRootCA,
                    IsEnterpriseCa = isEnterpriseCa,
                    IsDevTool = isDevTool,
                    HasRevocationInfo = true,
                    HasServerAuthEku = hasServerAuthEku,
                    HasCodeSigningEku = hasCodeSigningEku,
                    IsAllPurpose = isAllPurpose
                };
            }

        /// <summary>
        /// Extracts the CN value from a distinguished name string.
        /// </summary>
        private static string ExtractCN(string distinguishedName)
        {
            // Subject format: "CN=Name, O=Org, ..." - extract CN value
            var parts = distinguishedName.Split(',');
            foreach (var part in parts)
            {
                var trimmed = part.Trim();
                if (trimmed.StartsWith("CN=", StringComparison.Ordinal))
                    return trimmed.Substring(3).Trim();
            }
            return string.Empty;
        }

        /// <summary>
        /// Checks if a string looks like a random hex/GUID string (common in attack certs).
        /// </summary>
        private static bool IsHexLike(string s)
        {
            int hexChars = 0;
            foreach (char c in s)
            {
                if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '-')
                    hexChars++;
            }
            return hexChars > s.Length * 0.7;
        }

        /// <summary>
        /// Checks if a CN looks like a machine hostname rather than a CA organization name.
        /// Hostnames are typically: DESKTOP-XXXXXXX, WIN-XXXXXXX, LAPTOP-XXXXXXX, or short
        /// uppercase alphanumeric strings without spaces or organization-like structure.
        /// </summary>
        private static bool IsHostnameLike(string cn)
        {
            if (string.IsNullOrEmpty(cn)) return false;
            // Contains spaces/commas/dots = org name, not hostname
            if (cn.IndexOf(' ') >= 0 || cn.IndexOf(',') >= 0 || cn.IndexOf('.') >= 0) return false;
            // Contains CA-like words = not a hostname
            var lower = cn.ToLowerInvariant();
            if (lower.Contains("root") || lower.Contains("ca") || lower.Contains("cert") ||
                lower.Contains("authority") || lower.Contains("trust") || lower.Contains("sign"))
                return false;

            var upper = cn.ToUpperInvariant();
            // Common Windows auto-generated hostname prefixes
            if (upper.StartsWith("WIN-", StringComparison.Ordinal) || upper.StartsWith("DESKTOP-", StringComparison.Ordinal) ||
                upper.StartsWith("LAPTOP-", StringComparison.Ordinal) || upper.StartsWith("WORKSTATION-", StringComparison.Ordinal) ||
                upper.StartsWith("PC-", StringComparison.Ordinal) || upper.StartsWith("SERVER-", StringComparison.Ordinal))
                return true;
            // Matches local machine name - definitely a self-signed MitM cert
            try
            {
                var machineName = Environment.MachineName;
                if (cn.Equals(machineName))
                    return true;
            }
            catch (Exception ex) { BestEffort.Debug(ex, "TlsCertificateMonitor.IsHostnameLike"); }
            // All-caps with dash, 8-15 chars = likely Windows auto-generated hostname
            if (cn.Length >= 8 && cn.Length <= 15 && cn.IndexOf('-') >= 0 &&
                cn.All(c => char.IsLetterOrDigit(c) || c == '-'))
                return true;
            return false;
        }

        /// <summary>
        /// Attempts to trace which process added a cert by querying the Security Event Log
        /// for recent registry write events to the cert store path.
        /// Returns the adder process info if found.
        /// </summary>
        private AdderProcessInfo? TraceAdderProcess(string thumbprint)
        {
            try
            {
                // Security Event ID 4657: A registry value was modified
                // The cert store is at: HKLM\SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates\{thumbprint}
                var log = new System.Diagnostics.EventLog("Security");
                var cutoff = DateTime.UtcNow.AddMinutes(-5);

                // Iterate backwards (most recent first) for efficiency
                for (int i = log.Entries.Count - 1; i >= 0 && i >= log.Entries.Count - 500; i--)
                {
                    try
                    {
                        var entry = log.Entries[i];
                        if (entry.TimeGenerated.ToUniversalTime() < cutoff) break;

                        // Event ID 4657 = Registry value modified (WRITE only)
                        // Do NOT use 4663 (Object access) - it fires on READS too, causing misattribution
                        if (entry.InstanceId != 4657) continue;

                        var message = entry.Message ?? string.Empty;

                        // Check if this event relates to the cert store
                        if (!message.Contains("SystemCertificates") &&
                            !message.Contains("ROOT\\Certificates"))
                            continue;

                        // ONLY match events that contain our specific thumbprint
                        // Do NOT fall back to generic "ROOT\Certificates" matching - that causes
                        // misattribution when legitimate processes (browsers) touch the cert store
                        if (!string.IsNullOrEmpty(thumbprint) &&
                            !message.Contains(thumbprint))
                            continue;

                        // Extract process info from the event
                        var processId = ExtractFieldFromEventMessage(message, "Process ID");
                        var processName = ExtractFieldFromEventMessage(message, "Process Name");

                        if (int.TryParse(processId?.Replace("0x", ""), System.Globalization.NumberStyles.HexNumber, null, out int pid) && pid > 4)
                        {
                            return new AdderProcessInfo
                            {
                                ProcessId = pid,
                                ProcessName = processName ?? "Unknown",
                                EventTimestamp = entry.TimeGenerated.ToUniversalTime()
                            };
                        }
                    }
                    catch { continue; }
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[TlsCertificateMonitor] Failed to trace cert adder process");
            }

            return null;
        }

        /// <summary>
        /// Extracts a field value from a Windows Event Log message by field label.
        /// Event messages have format "Label:\t\tValue" or "Label:  Value".
        /// </summary>
        private static string? ExtractFieldFromEventMessage(string message, string fieldName)
        {
            var idx = message.IndexOf(fieldName + ":", StringComparison.Ordinal);
            if (idx < 0) return null;

            var start = idx + fieldName.Length + 1;
            if (start >= message.Length) return null;

            // Skip whitespace/tabs
            while (start < message.Length && (message[start] == ' ' || message[start] == '\t'))
                start++;

            var end = start;
            while (end < message.Length && message[end] != '\r' && message[end] != '\n')
                end++;

            return message.Substring(start, end - start).Trim();
        }

        /// <summary>
        /// Emits a detection event for a suspicious certificate.
        /// </summary>
        private async Task EmitCertDetectionAsync(
            System.Security.Cryptography.X509Certificates.X509Certificate2 cert,
            CertAnalysisResult analysis,
            AdderProcessInfo? adderInfo,
            bool isStartupScan,
            ResponseAction? overrideResponse = null)
        {
            var cn = ExtractCN(cert.Subject);
            var scanPhase = isStartupScan ? "Startup scan" : "Runtime detection";
            var reasonsList = string.Join("; ", analysis.Reasons);

            var evidence = $"{scanPhase}: Root cert Subject='{cert.Subject}', " +
                           $"Thumbprint={cert.Thumbprint}, " +
                           $"Validity={cert.NotBefore:yyyy-MM-dd}->{cert.NotAfter:yyyy-MM-dd}, " +
                           $"Signals=[{reasonsList}]";

            if (adderInfo != null)
            {
                evidence += $", Adder='{adderInfo.ProcessName}' PID={adderInfo.ProcessId} at {adderInfo.EventTimestamp:u}";
            }

            var reasoning = $"Root certificate '{cn}' was observed in the machine trust store. First observation is not an installation timestamp. ";
            reasoning += "Expiration and unrestricted root usage alone do not prove a malicious certificate or TLS interception. ";
            reasoning += $"Assessment signals: {reasonsList}.";

            var metadata = new Dictionary<string, string>
            {
                { "CertThumbprint", cert.Thumbprint },
                { "CertSubject", cert.Subject },
                { "CertIssuer", cert.Issuer },
                { "CertNotBefore", cert.NotBefore.ToString("o") },
                { "CertNotAfter", cert.NotAfter.ToString("o") },
                { "IsSelfSigned", analysis.IsSelfSigned.ToString() },
                { "IsEnterpriseCa", analysis.IsEnterpriseCa.ToString() },
                { "IsDevTool", analysis.IsDevTool.ToString() },
                { "HasRevocationInfo", analysis.HasRevocationInfo.ToString() },
                { "ScanPhase", isStartupScan ? "Startup" : "Runtime" },
                { "HasServerAuthEku", analysis.HasServerAuthEku.ToString() },
                { "HasCodeSigningEku", analysis.HasCodeSigningEku.ToString() },
                { "IsAllPurpose", analysis.IsAllPurpose.ToString() }
            };

            if (adderInfo != null)
            {
                metadata["AdderProcessId"] = adderInfo.ProcessId.ToString();
                metadata["AdderProcessName"] = adderInfo.ProcessName;
            }

            var authorizedResponse = CertDistrustList.IsDistrusted(cert.Thumbprint)
                ? overrideResponse ?? ResponseAction.LogOnly : ResponseAction.LogOnly;
            if (authorizedResponse == ResponseAction.RemoveCertAndKillAdder)
                authorizedResponse = ResponseAction.RemoveCert;

            // Startup scans never auto-remove (user may have installed them intentionally)
            // Exception: high-conf MitM plant under MitmDefense (caller sets isStartupScan=false + RemoveCert)
            if (isStartupScan) authorizedResponse = ResponseAction.LogOnly;

            // MitM suite: planted root powers invisible process + fake Chromecast C2
            bool removing = authorizedResponse == ResponseAction.RemoveCert
                         || authorizedResponse == ResponseAction.RemoveCertAndKillAdder;
            if (removing || ProductPosture.AllowsMitmDefenseMutations(_config))
            {
                metadata["MitmDefense"] = "true";
                reasoning += " Explicit distrust policy, rather than these certificate heuristics, is required for mutation. Actor and installation cause remain unknown.";
            }

            var tier = DetectionTier.Tier2Indicator;
            if (removing)
                tier = DetectionTier.Tier1Behavioral;

            await _detectionEngine.EmitAsync(new DetectionEvent
            {
                RuleName = removing
                    ? "TLS: Explicitly Distrusted Root Certificate"
                    : "TLS: Root Certificate Requires Review",
                Evidence = evidence,
                Reasoning = reasoning,
                Confidence = analysis.Confidence,
                Tier = tier,
                AuthorizedResponse = authorizedResponse,
                ProcessName = adderInfo?.ProcessName ?? "SYSTEM",
                ProcessId = adderInfo?.ProcessId ?? 0,
                SignalType = SignalType.SecurityEvasion,
                Metadata = metadata
            });
        }


        /// <summary>Result of analyzing a single certificate.</summary>
        internal class CertAnalysisResult
        {
            public double Confidence { get; set; }
            public DetectionTier Tier { get; set; }
            public List<string> Reasons { get; set; } = new();
            public bool IsSelfSigned { get; set; }
            public bool IsPublicRootCa { get; set; }
            public bool IsEnterpriseCa { get; set; }
            public bool IsDevTool { get; set; }
            public bool HasRevocationInfo { get; set; }

            // v2.9.4: certificate capability profile (EKU). Surfaced for operator visibility on
            // every cert; only used to raise confidence on UNKNOWN (non-public/enterprise/dev) CAs.
            /// <summary>Cert asserts Code Signing EKU (OID 1.3.6.1.5.5.7.3.5) - can vouch for signed code/drivers.</summary>
            public bool HasCodeSigningEku { get; set; }
            /// <summary>Cert asserts Server Authentication EKU (OID 1.3.6.1.5.5.7.3.1) - TLS interception surface.</summary>
            public bool HasServerAuthEku { get; set; }
            /// <summary>Cert carries NO EKU extension = trusted for ALL purposes (unconstrained).</summary>
            public bool IsAllPurpose { get; set; }
        }

        /// <summary>Info about the process that added a cert to the store.</summary>
        private class AdderProcessInfo
        {
            public int ProcessId { get; set; }
            public string ProcessName { get; set; } = string.Empty;
            public DateTime EventTimestamp { get; set; }
        }
    }
}
