using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Gnyida.Core;

namespace Gnyida.Agent
{
    /// <summary>
    /// Embedded web dashboard served via HttpListener on localhost.
    /// Provides REST API and WebSocket endpoints for the browser-based UI.
    /// The AgentDashboardForm hosts a WebBrowser control pointed at this service.
    /// </summary>
    public sealed class WebDashboardService : BackgroundService
    {
        public const int DefaultPort = 19845;
        public const string DashboardUrl = "http://localhost:19845/";

        /// <summary>
        /// The token is never embedded in an unauthenticated response. Tray opens this URL with
        /// <c>?token=</c>; JS stores the token in sessionStorage and strips it from the address bar.
        /// A bare GET / returns a secret-free bootstrap page (3.7.1).
        /// </summary>
        public static string? SessionToken { get; private set; }

        public static string DashboardLaunchUrl =>
            string.IsNullOrEmpty(SessionToken)
                ? DashboardUrl
                : DashboardUrl + "?token=" + Uri.EscapeDataString(SessionToken);

        private readonly DocumentVersions _versions;
        private readonly QuarantineManager _quarantine;
        private readonly GnyidaConfig _config;
        private readonly ILogger<WebDashboardService> _logger;
        private readonly SignerTrustService? _signerTrust;
        private readonly DllUnloadEngine? _dllUnload;
        private readonly string[] _eventLogPaths;
        private readonly DashboardSocketClients _wsClients;
        private readonly SemaphoreSlim _dnsApprovalGate = new(1, 1);
        private readonly string _csrfToken;
        private readonly string _bearerToken;
        private HttpListener? _listener;

        private static readonly string ProgramDataRoot =
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Gnyida");

        public WebDashboardService(
            QuarantineManager quarantine,
            GnyidaConfig config,
            ILogger<WebDashboardService> logger, DocumentVersions versions,
            SignerTrustService? signerTrust = null,
            DllUnloadEngine? dllUnload = null, JsonlEventLogger? eventLogger = null)
        {
            _versions = versions;
            _quarantine = quarantine;
            _config = config;
            _logger = logger;
            _wsClients = new DashboardSocketClients(logger: logger);
            _signerTrust = signerTrust;
            _dllUnload = dllUnload;
            _eventLogPaths = new[] { Path.Combine(ProgramDataRoot, "events.jsonl"), eventLogger?.LogFilePath }
                .Where(path => !string.IsNullOrEmpty(path)).Select(path => path!)
                .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

            // Generate CSRF token for POST requests
            var bytes = new byte[16];
            using (var rng = RandomNumberGenerator.Create())
                rng.GetBytes(bytes);
            _csrfToken = Convert.ToBase64String(bytes);

            // v2.1.7 RT-2026-M3: Generate bearer token for API authentication.
            // This closes the localhost-attacker vulnerability where any local process
            // could access the dashboard API without authentication.
            var bearerBytes = new byte[24];
            using (var rng2 = RandomNumberGenerator.Create())
                rng2.GetBytes(bearerBytes);
            _bearerToken = Convert.ToBase64String(bearerBytes);
            SessionToken = _bearerToken;
        }

        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            _listener = new HttpListener();
            _listener.Prefixes.Add(DashboardUrl);

            try
            {
                _listener.Start();
                _logger.LogInformation("[WebDashboard] Listening on {Url}", DashboardUrl);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "[WebDashboard] Failed to start HttpListener - dashboard disabled");
                return;
            }

            // Start the event log file watcher for WebSocket broadcast
            _ = Task.Run(() => WatchAndBroadcastEvents(stoppingToken), stoppingToken);

            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    var context = await _listener.GetContextAsync().ConfigureAwait(false);
                    _ = Task.Run(() => HandleRequestAsync(context, stoppingToken), stoppingToken);
                }
                catch (HttpListenerException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _logger.LogDebug(ex, "[WebDashboard] Request error");
                }
            }
        }

        public override Task StopAsync(CancellationToken cancellationToken)
        {
            try { _listener?.Stop(); } catch (Exception ex) { _logger.LogDebug(ex, "[WebDashboardService] StopAsync failed"); }
            try { _listener?.Close(); } catch (Exception ex) { _logger.LogDebug(ex, "[WebDashboardService] StopAsync failed"); }
            _wsClients.Dispose();
            return base.StopAsync(cancellationToken);
        }

        private async Task HandleRequestAsync(HttpListenerContext context, CancellationToken ct)
        {
            var request = context.Request;
            var response = context.Response;

            try
            {
                // v2.1.7 SECURITY: Reject non-localhost requests (defense-in-depth)
                if (!IsLocalRequest(request))
                {
                    response.StatusCode = 403;
                    response.Close();
                    return;
                }

                // 3.7.1: DNS-rebinding / cross-origin defense. The Host header must name the
                // loopback dashboard and a browser-supplied Origin must be the dashboard itself.
                if (!DashboardRequestGuard.IsAllowedHost(request.UserHostName) ||
                    !DashboardRequestGuard.IsAllowedOrigin(request.Headers["Origin"]))
                {
                    response.StatusCode = 403;
                    response.Close();
                    _logger.LogWarning("[WebDashboard] Rejected request with unexpected Host/Origin");
                    return;
                }

                var path = request.Url?.AbsolutePath ?? "/";
                var method = request.HttpMethod;

                // WebSocket upgrade - same bearer as /api (query ?token=, browsers cannot set headers).
                if (request.IsWebSocketRequest && path == "/ws/events")
                {
                    if (!ValidateBearerToken(request, response, allowQueryToken: true))
                        return;
                    try
                    {
                        await HandleWebSocket(context, ct).ConfigureAwait(false);
                    }
                    catch (Exception ex)
                    {
                        _logger.LogDebug(ex, "[WebDashboard] WebSocket upgrade failed");
                        response.StatusCode = 500;
                        response.Close();
                    }
                    return;
                }

                // WebSocket not supported - return 426 so client falls back to polling
                if (path == "/ws/events")
                {
                    response.StatusCode = 426;
                    response.Close();
                    return;
                }

                // CORS headers - localhost only (never wildcard; prevents cross-origin attacks from malicious sites)
                response.Headers.Add("Access-Control-Allow-Origin", "http://localhost:19845");
                response.Headers.Add("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
                response.Headers.Add("Access-Control-Allow-Headers", "Content-Type, X-CSRF-Token, Authorization");
                response.Headers.Add("Vary", "Origin");

                if (method == "OPTIONS")
                {
                    response.StatusCode = 204;
                    response.Close();
                    return;
                }

                // Route
                if (path == "/" || path == "/index.html")
                {
                    // The full dashboard is served only to a caller that already holds the
                    // launch token; everyone else gets the secret-free bootstrap page.
                    if (LoopbackDashboardAuth.Authenticate(null, request.QueryString["token"], _bearerToken))
                        await ServeHtml(response).ConfigureAwait(false);
                    else
                        await ServeBootstrap(response).ConfigureAwait(false);
                }
                else if (path == "/api/icon")
                {
                    // Static, secret-free asset loaded by an <img> tag (which cannot send a bearer
                    // header). Still subject to the Host/Origin checks above.
                    await ServeIcon(response).ConfigureAwait(false);
                }
                else if (path.StartsWith("/api/", StringComparison.Ordinal))
                {
                    // Bearer in the Authorization header is the only authenticator for XHR.
                    // Referer is ignored - it is client-controlled on HttpListener. The query
                    // token is accepted only for GET / and the WebSocket upgrade (3.7.1).
                    if (!ValidateBearerToken(request, response))
                        return;

                    await HandleApi(path, method, request, response, ct).ConfigureAwait(false);
                }
                else
                {
                    response.StatusCode = 404;
                    await WriteJson(response, new { error = "not_found" }).ConfigureAwait(false);
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[WebDashboard] Handler error");
                try
                {
                    response.StatusCode = 500;
                    response.Close();
                }
                catch (Exception ex2) { _logger.LogDebug(ex2, "[WebDashboardService] HandleRequestAsync failed"); }
            }
        }

        private async Task HandleApi(string path, string method, HttpListenerRequest request, HttpListenerResponse response, CancellationToken ct)
        {
            response.ContentType = "application/json";

            switch (path)
            {
                case "/api/document-versions":
                    if (method != "GET")
                    {
                        if (method != "POST") { response.StatusCode = 405; response.Close(); return; }
                        if (!ValidateCsrf(request, response)) return;
                        if (!_versions.Queue(request.QueryString["command"] ?? "", request.QueryString["id"]))
                        {
                            await WriteJson(response, new { ok = false, message = "Busy or invalid request" }).ConfigureAwait(false);
                            return;
                        }
                    }
                    await WriteJson(response, _versions.Status()).ConfigureAwait(false);
                    break;
                case "/api/summary":
                    await HandleSummary(response).ConfigureAwait(false);
                    break;
                case "/api/status":
                    await HandleStatus(response).ConfigureAwait(false);
                    break;
                case "/api/events":
                    await HandleEvents(response, request).ConfigureAwait(false);
                    break;
                case "/api/internet/unrestricted":
                case "/api/internet/balanced":
                case "/api/internet/restricted":
                case "/api/internet/emergency":
                case "/api/internet/restore":
                case "/api/internet/browser":
                    if (method != "POST") { response.StatusCode = 405; response.Close(); return; }
                    if (!ValidateCsrf(request, response)) return;
                    await HandleInternet(response, path).ConfigureAwait(false);
                    break;
                case "/api/ops":
                    await HandleOps(response).ConfigureAwait(false);
                    break;
                case "/api/health":
                    await HandleHealth(response).ConfigureAwait(false);
                    break;
                case "/api/protections":
                    await HandleProtections(response).ConfigureAwait(false);
                    break;
                case "/api/offline-scan/open":
                    if (method != "POST") { response.StatusCode = 405; response.Close(); return; }
                    if (!ValidateCsrf(request, response)) return;
                    await HandleOpenDefenderOffline(response).ConfigureAwait(false);
                    break;
                case "/api/quarantine":
                    await HandleQuarantine(response).ConfigureAwait(false);
                    break;
                case "/api/packs":
                    await HandlePacks(response).ConfigureAwait(false);
                    break;
                case "/api/scan":
                    if (method != "POST") { response.StatusCode = 405; response.Close(); return; }
                    if (!ValidateCsrf(request, response)) return;
                    await HandleScan(response).ConfigureAwait(false);
                    break;
                case "/api/scan/status":
                    await HandleScanStatus(response).ConfigureAwait(false);
                    break;
                case "/api/csrf":
                    // v2.2.0: CSRF is only issued to already-authenticated callers (bearer).
                    await WriteJson(response, new { token = _csrfToken }).ConfigureAwait(false);
                    break;
                case "/api/report/prefs":
                    await HandleReportPrefs(response).ConfigureAwait(false);
                    break;
                case "/api/report/save":
                    if (method != "POST") { response.StatusCode = 405; response.Close(); return; }
                    if (!ValidateCsrf(request, response)) return;
                    await HandleReportSave(request, response).ConfigureAwait(false);
                    break;
                case "/api/report/verify":
                    await HandleReportVerify(response).ConfigureAwait(false);
                    break;
                case "/api/hardened":
                    await HandleHardenedStatus(response).ConfigureAwait(false);
                    break;
                case "/api/hardened/toggle":
                    if (method != "POST") { response.StatusCode = 405; response.Close(); return; }
                    if (!ValidateCsrf(request, response)) return;
                    await HandleHardenedToggle(response).ConfigureAwait(false);
                    break;
                case "/api/diagnostics":
                    await HandleDiagnostics(response).ConfigureAwait(false);
                    break;
                case "/api/modules/processes":
                    await HandleModuleProcesses(response).ConfigureAwait(false);
                    break;
                case "/api/modules/audit":
                    await HandleModuleAudit(request, response).ConfigureAwait(false);
                    break;
                case "/api/modules/remediate":
                    if (method != "POST") { response.StatusCode = 405; response.Close(); return; }
                    if (!ValidateCsrf(request, response)) return;
                    await HandleModuleRemediate(request, response).ConfigureAwait(false);
                    break;
                case "/api/dns":
                    if (method != "GET") { response.StatusCode = 405; response.Close(); return; }
                    await HandleDnsInspect(response).ConfigureAwait(false);
                    break;
                case "/api/dns/repair":
                case "/api/dns/restore":
                case "/api/dns/recover":
                    if (method != "POST") { response.StatusCode = 405; response.Close(); return; }
                    if (!ValidateCsrf(request, response)) return;
                    await HandleDnsApproval(request, response, path.EndsWith("/restore", StringComparison.Ordinal), path.EndsWith("/recover", StringComparison.Ordinal)).ConfigureAwait(false);
                    break;
                case "/api/cert/distrust":
                    if (method != "POST") { response.StatusCode = 405; response.Close(); return; }
                    if (!ValidateCsrf(request, response)) return;
                    await HandleCertDistrust(request, response).ConfigureAwait(false);
                    break;
                default:
                    response.StatusCode = 404;
                    await WriteJson(response, new { error = "unknown_endpoint" }).ConfigureAwait(false);
                    break;
            }
        }

        #region API Handlers

        private async Task HandleModuleProcesses(HttpListenerResponse response)
        {
            try
            {
                var processes = ProcessModuleAuditor.GetActiveProcesses();
                await WriteJson(response, new { ok = true, processes }).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "[WebDashboard] Failed to enumerate processes for module auditor");
                response.StatusCode = 500;
                _logger.LogDebug(ex, "[WebDashboard] Request failed"); await WriteJson(response, new { ok = false, error = "operation_failed" }).ConfigureAwait(false);
            }
        }

        private async Task HandleModuleAudit(HttpListenerRequest request, HttpListenerResponse response)
        {
            try
            {
                var pidStr = request.QueryString["pid"];
                if (!int.TryParse(pidStr, out int pid) || pid <= 0)
                {
                    response.StatusCode = 400;
                    await WriteJson(response, new { ok = false, error = "valid_pid_required" }).ConfigureAwait(false);
                    return;
                }

                var audit = ProcessModuleAuditor.AuditProcess(pid, _signerTrust);
                await WriteJson(response, new { ok = true, audit }).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "[WebDashboard] Module audit failed");
                response.StatusCode = 500;
                _logger.LogDebug(ex, "[WebDashboard] Request failed"); await WriteJson(response, new { ok = false, error = "operation_failed" }).ConfigureAwait(false);
            }
        }

        private async Task HandleModuleRemediate(HttpListenerRequest request, HttpListenerResponse response)
        {
            try
            {
                var json = await ReadBoundedBodyAsync(request).ConfigureAwait(false) ?? throw new ArgumentException("Request body too large.");
                using var doc = JsonDocument.Parse(json);
                var root = doc.RootElement;

                int pid = root.TryGetProperty("pid", out var pElem) && pElem.TryGetInt32(out int pVal) ? pVal : 0;
                string path = root.TryGetProperty("path", out var pathElem) ? (pathElem.GetString() ?? "") : "";

                if (string.IsNullOrEmpty(path))
                {
                    response.StatusCode = 400;
                    await WriteJson(response, new { ok = false, error = "missing_path" }).ConfigureAwait(false);
                    return;
                }

                // The interactive process never quarantines an arbitrary browser-supplied path.
                // Ask the privileged service to inspect using its own sensors and response policy.
                var result = await ServiceAgentIpcClient.RequestAsync("scan", "", 8000).ConfigureAwait(false);
                if (string.IsNullOrEmpty(result))
                {
                    response.StatusCode = 503;
                    await WriteJson(response, new { ok = false, error = "service_unreachable", message = "Administrator service is unavailable; no remediation was performed." }).ConfigureAwait(false);
                    return;
                }
                using var serviceResult = JsonDocument.Parse(result!);
                bool accepted = serviceResult.RootElement.TryGetProperty("ok", out var ok) && ok.ValueKind == JsonValueKind.True;
                await WriteJson(response, new
                {
                    ok = accepted,
                    status = accepted ? "inspection_requested" : "inspection_refused",
                    message = "Service inspection requested. Remediation requires the service's own detection policy."
                }).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "[WebDashboard] Module remediation failed");
                response.StatusCode = 500;
                _logger.LogDebug(ex, "[WebDashboard] Request failed"); await WriteJson(response, new { ok = false, error = "operation_failed" }).ConfigureAwait(false);
            }
        }

        private async Task HandleDnsInspect(HttpListenerResponse response)
        {
            string? result = await ServiceAgentIpcClient.RequestAsync("dns_inspect", "", 8000).ConfigureAwait(false);
            if (result == null)
            {
                response.StatusCode = 502;
                await WriteJson(response, new { ok = false, error = "Service unavailable; no DNS inspection performed." }).ConfigureAwait(false);
                return;
            }
            using var document = JsonDocument.Parse(result);
            await WriteJson(response, document.RootElement.Clone()).ConfigureAwait(false);
        }

        private async Task HandleDnsApproval(HttpListenerRequest request, HttpListenerResponse response, bool restore, bool recover)
        {
            if (request.ContentLength64 <= 0 || request.ContentLength64 > 4096)
            {
                response.StatusCode = 400;
                await WriteJson(response, new { ok = false, error = "A bounded DNS approval request is required." }).ConfigureAwait(false);
                return;
            }
            if (!await _dnsApprovalGate.WaitAsync(0).ConfigureAwait(false))
            {
                response.StatusCode = 409;
                await WriteJson(response, new { ok = false, error = "A DNS administrator approval is already in progress." }).ConfigureAwait(false);
                return;
            }
            try
            {
                var submitted = JsonSerializer.Deserialize<DnsRepairRequest>(await ReadBoundedBodyAsync(request, 4096).ConfigureAwait(false) ?? throw new ArgumentException("Request body too large."))
                    ?? throw new ArgumentException("Invalid DNS approval request.");
                if (!Guid.TryParse(submitted.AdapterId, out _) || submitted.ExpectedFingerprint.Length != 64)
                    throw new ArgumentException("Inspect the adapter before requesting repair.");
                // No arbitrary command, binary path or resolver address is accepted from HTTP.
                string encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(submitted)));
                string executable = Path.Combine(AppContext.BaseDirectory, "Gnyida.Service.exe");
                using var helper = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                {
                    FileName = executable,
                    Arguments = (recover ? "--recover-dns " : restore ? "--restore-dns " : "--repair-dns ") + encoded,
                    UseShellExecute = true, Verb = "runas"
                }) ?? throw new InvalidOperationException("Administrator approval helper could not start.");
                bool exited = await Task.Run(() => helper.WaitForExit(55000)).ConfigureAwait(false);
                if (!exited)
                {
                    await WriteJson(response, new { ok = false, error = "Approval result is pending. Refresh DNS status; no success is assumed." }).ConfigureAwait(false);
                    return;
                }
                await WriteJson(response, new { ok = helper.ExitCode == 0,
                    error = helper.ExitCode == 0 ? "" : "Repair was refused or failed. Refresh DNS status for the recorded outcome." }).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[WebDashboard] Request failed"); await WriteJson(response, new { ok = false, error = "operation_failed" }).ConfigureAwait(false);
            }
            finally { _dnsApprovalGate.Release(); }
        }

        /// <summary>
        /// Forwards a distrusted-certificate remediation request to the SYSTEM service over IPC.
        /// The service (running as SYSTEM) removes the cert from the trusted stores and pins it
        /// to the Disallowed store. LocalMachine store mutation requires SYSTEM, which is why
        /// this is proxied rather than performed in the user-session agent.
        /// </summary>
        private async Task HandleCertDistrust(HttpListenerRequest request, HttpListenerResponse response)
        {
            try
            {
                var json = await ReadBoundedBodyAsync(request).ConfigureAwait(false) ?? throw new ArgumentException("Request body too large.");
                using var doc = JsonDocument.Parse(json);
                var root = doc.RootElement;

                string thumbprint = root.TryGetProperty("thumbprint", out var tEl) ? (tEl.GetString() ?? "") : "";
                if (string.IsNullOrWhiteSpace(thumbprint))
                {
                    response.StatusCode = 400;
                    await WriteJson(response, new { ok = false, error = "missing_thumbprint" }).ConfigureAwait(false);
                    return;
                }

                var body = JsonSerializer.Serialize(new { thumbprint });
                var ipcResult = ServiceAgentIpcClient.Request("cert_distrust", body, 8000);

                if (string.IsNullOrEmpty(ipcResult))
                {
                    response.StatusCode = 502;
                    await WriteJson(response, new { ok = false, error = "service_unreachable" }).ConfigureAwait(false);
                    return;
                }

                // Pass the service's JSON result straight through to the browser.
                response.ContentType = "application/json";
                var bytes = Encoding.UTF8.GetBytes(ipcResult);
                response.ContentLength64 = bytes.Length;
                await response.OutputStream.WriteAsync(bytes, 0, bytes.Length).ConfigureAwait(false);
                response.Close();
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "[WebDashboard] Cert distrust remediation failed");
                response.StatusCode = 500;
                _logger.LogDebug(ex, "[WebDashboard] Request failed"); await WriteJson(response, new { ok = false, error = "operation_failed" }).ConfigureAwait(false);
            }
        }

        private readonly SemaphoreSlim _internetGate = new(1, 1);

        private async Task HandleInternet(HttpListenerResponse response, string path)
        {
            string mode = path switch
            {
                "/api/internet/unrestricted" => "Unrestricted",
                "/api/internet/balanced" => "Balanced",
                "/api/internet/restricted" => "Restricted",
                "/api/internet/emergency" => "Emergency",
                "/api/internet/restore" => "Restore",
                "/api/internet/browser" => "Browser",
                _ => throw new ArgumentException("Unsupported Internet operation")
            };
            if (!await _internetGate.WaitAsync(0).ConfigureAwait(false))
            {
                await WriteJson(response, new { ok = false, error = "Another change is in progress." }).ConfigureAwait(false);
                return;
            }
            try
            {
                var executable = Path.Combine(AppContext.BaseDirectory, "Gnyida.PolicyHost.exe");
                if ((File.GetAttributes(executable) & FileAttributes.ReparsePoint) != 0)
                    throw new InvalidOperationException("Invalid policy host.");
                bool browser = mode == "Browser";
                using var process = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                {
                    FileName = executable, WorkingDirectory = AppContext.BaseDirectory,
                    Arguments = browser ? "--emergency-browser" : "--internet " + mode,
                    UseShellExecute = true, Verb = browser ? "open" : "runas",
                    WindowStyle = browser || mode == "Emergency" ? System.Diagnostics.ProcessWindowStyle.Normal : System.Diagnostics.ProcessWindowStyle.Hidden
                }) ?? throw new InvalidOperationException("Internet settings could not start.");
                bool ok = browser || (await Task.Run(() => process.WaitForExit(mode == "Emergency" ? -1 : 150000)).ConfigureAwait(false) && process.ExitCode == 0);
                await WriteJson(response, new { ok, error = ok ? "" : "Change unverified. Check firewall status or use Restore." }).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Internet policy change cancelled or unavailable");
                await WriteJson(response, new { ok = false, error = "Administrator approval cancelled or helper unavailable." }).ConfigureAwait(false);
            }
            finally { _internetGate.Release(); }
        }

        /// <summary>Validate the CSRF token before any state-changing POST.</summary>
        private bool ValidateCsrf(HttpListenerRequest request, HttpListenerResponse response)
        {
            var token = request.Headers["X-CSRF-Token"];
            if (string.IsNullOrEmpty(token) || !string.Equals(token, _csrfToken, StringComparison.Ordinal))
            {
                response.StatusCode = 403;
                response.ContentType = "application/json";
                var msg = Encoding.UTF8.GetBytes("{\"error\":\"csrf_validation_failed\"}");
                response.ContentLength64 = msg.Length;
                response.OutputStream.Write(msg, 0, msg.Length);
                response.Close();
                _logger.LogWarning("[WebDashboard] CSRF validation failed - possible cross-origin attack");
                return false;
            }
            return true;
        }

        /// <summary>
        /// v2.2.0: Bearer token authentication. Referer is never accepted as proof of origin.
        /// Token comes from Authorization: Bearer or ?token= (WebSocket / tray launch URL).
        /// </summary>
        private bool ValidateBearerToken(HttpListenerRequest request, HttpListenerResponse response, bool allowQueryToken = false)
        {
            var authHeader = request.Headers["Authorization"];
            var queryToken = allowQueryToken ? request.QueryString["token"] : null;

            if (LoopbackDashboardAuth.Authenticate(authHeader, queryToken, _bearerToken))
                return true;

            response.StatusCode = 401;
            response.ContentType = "application/json";
            var msg = Encoding.UTF8.GetBytes("{\"error\":\"unauthorized\",\"hint\":\"Bearer token required. Open the dashboard from the Gnyida tray icon.\"}");
            response.ContentLength64 = msg.Length;
            response.OutputStream.Write(msg, 0, msg.Length);
            response.Close();
            _logger.LogWarning("[WebDashboard] Bearer token auth failed - unauthorized API access attempt");
            return false;
        }

        /// <summary>
        /// v2.1.7 SECURITY: Validates that the request originates from localhost.
        /// Rejects requests from remote IPs (shouldn't happen with HttpListener on localhost,
        /// but defense-in-depth against misconfigured proxies).
        /// </summary>
        private static bool IsLocalRequest(HttpListenerRequest request)
        {
            var remote = request.RemoteEndPoint?.Address;
            if (remote == null) return false;
            return IPAddress.IsLoopback(remote);
        }

        /// <summary>Constant-time string comparison to prevent timing attacks on bearer token.</summary>
        private static bool ConstantTimeEquals(string a, string b)
        {
            if (a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++)
                diff |= a[i] ^ b[i];
            return diff == 0;
        }

        /// <summary>Overview figures: verified threats stopped in the last 7 days (see ProtectionSummary).</summary>
        private async Task HandleSummary(HttpListenerResponse response)
        {
            ProtectionSummary summary;
            try { summary = ProtectionSummary.Read(_eventLogPaths); }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[WebDashboard] Summary unavailable");
                await WriteJson(response, new { ok = false, error = "summary_unavailable" }).ConfigureAwait(false);
                return;
            }
            await WriteJson(response, new
            {
                ok = true,
                threatsStopped = summary.ThreatsStopped,
                responsesFailed = summary.ResponsesFailed,
                lastThreatStoppedUtc = summary.LastThreatStoppedUtc?.ToString("o", System.Globalization.CultureInfo.InvariantCulture),
                windowDays = (int)ProtectionSummary.Window.TotalDays,
                windowComplete = summary.WindowComplete,
            }).ConfigureAwait(false);
        }
        private async Task HandleStatus(HttpListenerResponse response)
        {
            bool serviceRunning = false;
            bool networkIsolationVerified = false;
            bool firewallPolicyCompliant = false;
            string serviceControllerState = "Unknown";
            try
            {
                using var controller = new System.ServiceProcess.ServiceController(InstallBootstrap.ServiceName);
                serviceControllerState = controller.Status.ToString();
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[WebDashboard] Service controller status unavailable"); }
            try
            {
                var health = await ServiceAgentIpcClient.RequestAsync("health", "", 3000).ConfigureAwait(false);
                if (!string.IsNullOrEmpty(health))
                {
                    using var document = JsonDocument.Parse(health!);
                    var root = document.RootElement;
                    serviceRunning = root.TryGetProperty("ok", out var ok) && ok.ValueKind == JsonValueKind.True;
                    if (root.TryGetProperty("firewallPolicy", out var policy) && policy.ValueKind == JsonValueKind.String
                        && !string.IsNullOrEmpty(policy.GetString()))
                    {
                        using var posture = JsonDocument.Parse(policy.GetString()!);
                        networkIsolationVerified = posture.RootElement.TryGetProperty("SelfBlocksEffective", out var isolated) && isolated.ValueKind == JsonValueKind.True;
                        firewallPolicyCompliant = posture.RootElement.TryGetProperty("PolicyCompliant", out var compliant) && compliant.ValueKind == JsonValueKind.True;
                    }
                }
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[WebDashboard] Service firewall posture unavailable"); }

            var version = typeof(WebDashboardService).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
            await WriteJson(response, new
            {
                ok = true,
                version,
                serviceRunning,
                ipcReachable = serviceRunning,
                serviceControllerState,
                serviceState = ServiceAvailability.State(serviceRunning, serviceControllerState),
                protectionActive = serviceRunning,
                networkIsolationVerified,
                firewallPolicyCompliant,
                privilegeMode = "standard-user",
                uptime = Environment.TickCount / 1000,
            }).ConfigureAwait(false);
        }

        private async Task HandleEvents(HttpListenerResponse response, HttpListenerRequest request)
        {
            int count = 50;
            var countParam = request.QueryString["count"];
            if (!string.IsNullOrEmpty(countParam) && int.TryParse(countParam, out int c))
                count = Math.Min(c, 500);

            count = Math.Max(1, count);
            var records = new List<(string Type, string Timestamp, string Data)>();
            var generation = int.TryParse(request.QueryString["generation"], out var n) && n >= 1 && n <= 5 ? n : 0;
            foreach (var current in _eventLogPaths)
            {
                var path = generation == 0 ? current : current + "." + generation;
                if (!File.Exists(path)) continue;
                try
                {
                    foreach (var line in ReadLastLines(path, count))
                    {
                        try
                        {
                            using var doc = JsonDocument.Parse(line);
                            var root = doc.RootElement;
                            records.Add((root.TryGetProperty("type", out var t) ? t.GetString() ?? "unknown" : "unknown",
                                root.TryGetProperty("timestamp", out var ts) ? ts.GetString() ?? "" : "", line));
                        }
                        catch (JsonException ex) { _logger.LogDebug(ex, "[WebDashboardService] HandleEvents failed"); }
                    }
                }
                catch (IOException ex) { _logger.LogDebug(ex, "[WebDashboardService] HandleEvents failed"); }
                catch (UnauthorizedAccessException ex) { _logger.LogDebug(ex, "[WebDashboardService] HandleEvents failed"); }
            }
            var events = records.OrderByDescending(record => record.Timestamp, StringComparer.Ordinal)
                .Take(count).Select(record => new { type = record.Type, timestamp = record.Timestamp, data = record.Data }).ToList();
            await WriteJson(response, new { ok = true, events, total = events.Count }).ConfigureAwait(false);
        }

        private async Task HandleOps(HttpListenerResponse response)
        {
            var result = ServiceAgentIpcClient.Request("ops", "", 3000);
            if (!string.IsNullOrEmpty(result))
            {
                response.ContentType = "application/json";
                var buffer = Encoding.UTF8.GetBytes(result);
                response.ContentLength64 = buffer.Length;
                await response.OutputStream.WriteAsync(buffer, 0, buffer.Length).ConfigureAwait(false);
                response.Close();
            }
            else
            {
                // Fallback: read ops_metrics.json
                var metricsFile = Path.Combine(ProgramDataRoot, "ops_metrics.json");
                if (File.Exists(metricsFile))
                {
                    try
                    {
                        var json = File.ReadAllText(metricsFile);
                        // v3.6.4: Parse and reserialize ops_metrics.json via System.Text.Json (no string interpolation)
                        // to prevent injection if metrics file is corrupted or contains JSON control characters.
                        using var doc = System.Text.Json.JsonDocument.Parse(json);
                        var wrapped = new { ok = true, ops = doc.RootElement };
                        await WriteJson(response, wrapped).ConfigureAwait(false);
                    }
                    catch (Exception ex)
                    {
                        _logger.LogWarning(ex, "[WebDashboard] Failed to read or parse ops_metrics.json");
                        await WriteJson(response, new { ok = false, error = "metrics_unavailable" }).ConfigureAwait(false);
                    }
                }
                else
                {
                    await WriteJson(response, new { ok = false, error = "service_unreachable" }).ConfigureAwait(false);
                }
            }
        }

        private async Task HandleHealth(HttpListenerResponse response)
        {
            var result = ServiceAgentIpcClient.Request("health", "", 3000);
            if (!string.IsNullOrEmpty(result))
            {
                var buffer = Encoding.UTF8.GetBytes(result);
                response.ContentLength64 = buffer.Length;
                await response.OutputStream.WriteAsync(buffer, 0, buffer.Length).ConfigureAwait(false);
                response.Close();
            }
            else
            {
                await WriteJson(response, new { ok = false, error = "service_unreachable" }).ConfigureAwait(false);
            }
        }

        /// <summary>
        /// Opens Windows Security at Virus &amp; threat protection so the user can start a Microsoft Defender Offline scan.
        /// Windows performs the scan and asks for administrator approval itself; Gnyida starts nothing privileged and
        /// does not reboot the PC. The URI is a fixed literal: nothing from the request reaches the shell.
        /// </summary>
        private async Task HandleOpenDefenderOffline(HttpListenerResponse response)
        {
            try
            {
                using (System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("windowsdefender://threat/") { UseShellExecute = true })) { }
                await WriteJson(response, new { ok = true }).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception || ex is InvalidOperationException)
            {
                _logger.LogInformation(ex, "[WebDashboard] Windows Security could not be opened");
                await WriteJson(response, new { ok = false, error = "windows_security_unavailable" }).ConfigureAwait(false);
            }
        }
        /// <summary>Static plain-language catalogue of protections; live state comes from /api/health.</summary>
        private async Task HandleProtections(HttpListenerResponse response)
        {
            byte[] buffer;
            try { buffer = ProtectionCatalog.GetJsonBytes(); }
            catch (InvalidOperationException ex)
            {
                _logger.LogWarning(ex, "[WebDashboard] Protection catalogue unavailable");
                await WriteJson(response, new { ok = false, error = "catalog_unavailable" }).ConfigureAwait(false);
                return;
            }
            response.ContentLength64 = buffer.Length;
            await response.OutputStream.WriteAsync(buffer, 0, buffer.Length).ConfigureAwait(false);
            response.Close();
        }
        private async Task HandleQuarantine(HttpListenerResponse response)
        {
            try
            {
                var raw = _quarantine.ListQuarantined();
                var items = raw.Select(t => new
                {
                    OriginalName = t.DisplayName,
                    OriginalPath = t.OriginalPath ?? "",
                    QuarantineFile = t.QuarantineFile,
                    QuarantinedAt = File.Exists(t.QuarantineFile)
                        ? File.GetCreationTimeUtc(t.QuarantineFile).ToString("o")
                        : ""
                }).ToList();
                await WriteJson(response, new { ok = true, items }).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[WebDashboard] Request failed"); await WriteJson(response, new { ok = false, error = "operation_failed" }).ConfigureAwait(false);
            }
        }

        private async Task HandlePacks(HttpListenerResponse response)
        {
            var packsDir = Path.Combine(ProgramDataRoot, "IncidentReports");
            var packs = new List<object>();

            if (Directory.Exists(packsDir))
            {
                try
                {
                    foreach (var dir in Directory.GetDirectories(packsDir, "AUTO_*"))
                    {
                        var dirInfo = new DirectoryInfo(dir);
                        var manifestFile = Path.Combine(dir, "manifest.sha256");
                        bool hasManifest = File.Exists(manifestFile);
                        packs.Add(new
                        {
                            name = dirInfo.Name,
                            path = dir,
                            created = dirInfo.CreationTimeUtc,
                            hasManifest,
                            fileCount = Directory.GetFiles(dir).Length
                        });
                    }
                }
                catch (Exception ex) { _logger.LogDebug(ex, "[WebDashboardService] HandlePacks failed"); }
            }

            await WriteJson(response, new { ok = true, packs }).ConfigureAwait(false);
        }

        private async Task HandleScan(HttpListenerResponse response)
        {
            var result = ServiceAgentIpcClient.Request("scan", "", 5000);
            if (!string.IsNullOrEmpty(result))
            {
                var buffer = Encoding.UTF8.GetBytes(result);
                response.ContentLength64 = buffer.Length;
                await response.OutputStream.WriteAsync(buffer, 0, buffer.Length).ConfigureAwait(false);
                response.Close();
            }
            else
            {
                await WriteJson(response, new { ok = false, error = "service_unreachable" }).ConfigureAwait(false);
            }
        }

        private async Task HandleScanStatus(HttpListenerResponse response)
        {
            var result = ServiceAgentIpcClient.Request("scan_status", "", 5000);
            if (!string.IsNullOrEmpty(result))
            {
                var buffer = Encoding.UTF8.GetBytes(result);
                response.ContentLength64 = buffer.Length;
                await response.OutputStream.WriteAsync(buffer, 0, buffer.Length).ConfigureAwait(false);
                response.Close();
            }
            else
            {
                await WriteJson(response, new { ok = false, error = "service_unreachable" }).ConfigureAwait(false);
            }
        }

        private async Task HandleReportPrefs(HttpListenerResponse response)
        {
            try
            {
                var prefs = UserReportPrefs.Load();
                await WriteJson(response, new { ok = true, prefs }).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[WebDashboard] Request failed"); await WriteJson(response, new { ok = false, error = "operation_failed" }).ConfigureAwait(false);
            }
        }

        private async Task HandleReportSave(HttpListenerRequest request, HttpListenerResponse response)
        {
            try
            {
                var body = await ReadBoundedBodyAsync(request).ConfigureAwait(false) ?? throw new ArgumentException("Request body too large.");
                var prefs = JsonSerializer.Deserialize<UserReportPrefs>(body, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
                if (prefs != null)
                {
                    prefs.Save();
                    await WriteJson(response, new { ok = true }).ConfigureAwait(false);
                }
                else
                {
                    await WriteJson(response, new { ok = false, error = "invalid_body" }).ConfigureAwait(false);
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[WebDashboard] Request failed"); await WriteJson(response, new { ok = false, error = "operation_failed" }).ConfigureAwait(false);
            }
        }

        private async Task HandleReportVerify(HttpListenerResponse response)
        {
            try
            {
                var packsDir = Path.Combine(ProgramDataRoot, "IncidentReports");
                if (!Directory.Exists(packsDir))
                {
                    await WriteJson(response, new { ok = true, message = "No evidence packs to verify" }).ConfigureAwait(false);
                    return;
                }

                int verified = 0, failed = 0;
                foreach (var dir in Directory.GetDirectories(packsDir, "AUTO_*"))
                {
                    var manifest = Path.Combine(dir, "manifest.sha256");
                    if (File.Exists(manifest))
                        verified++;
                    else
                        failed++;
                }

                var msg = failed == 0
                    ? $"All {verified} pack(s) have integrity manifests"
                    : $"{verified} verified, {failed} missing manifest";

                await WriteJson(response, new { ok = true, message = msg, verified, failed }).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[WebDashboard] Request failed"); await WriteJson(response, new { ok = false, error = "operation_failed" }).ConfigureAwait(false);
            }
        }

        private async Task HandleHardenedStatus(HttpListenerResponse response)
        {
            // v2.5.5: Hardening is always-on.
            await WriteJson(response, new { ok = true, enabled = true, alwaysOn = true }).ConfigureAwait(false);
        }

        private async Task HandleHardenedToggle(HttpListenerResponse response)
        {
            // v2.5.5: Hardening is always-on and cannot be disabled.
            response.StatusCode = 400;
            await WriteJson(response, new
            {
                ok = false,
                error = "Hardening is always-on as of v2.5.5 and cannot be disabled.",
                enabled = true,
                alwaysOn = true
            }).ConfigureAwait(false);
        }

        private async Task HandleDiagnostics(HttpListenerResponse response)
        {
            try
            {
                var sb = new System.Text.StringBuilder();
                var version = typeof(WebDashboardService).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
                sb.AppendLine($"Gnyida diagnostics - {DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz}");
                sb.AppendLine($"Agent version: {version}");

                bool agentRunning = false, serviceRunning = false;
                try
                {
                    agentRunning = System.Diagnostics.Process.GetProcessesByName("Gnyida.Agent").Length > 0;
                    serviceRunning = System.Diagnostics.Process.GetProcessesByName("Gnyida.Service").Length > 0;
                }
                catch (Exception ex) { _logger.LogDebug(ex, "[WebDashboardService] HandleDiagnostics failed"); }

                sb.AppendLine($"Agent process: {(agentRunning ? "running" : "not found")}");
                sb.AppendLine($"Service process: {(serviceRunning ? "running" : "not found")}");
                sb.AppendLine($"Machine: {Environment.MachineName}");
                sb.AppendLine($"User: {Environment.UserDomainName}\\{Environment.UserName}");
                sb.AppendLine($"OS: {Gnyida.Core.OsVersionInfo.Describe()}");
                sb.AppendLine($"Hardened Mode: ENABLED (always-on)");                sb.AppendLine();
                sb.AppendLine("Paths:");
                sb.AppendLine($"  Install:     {AppContext.BaseDirectory}");
                sb.AppendLine($"  ProgramData: {ProgramDataRoot}");

                var eventsPath = Path.Combine(ProgramDataRoot, "events.jsonl");
                var eventsSize = File.Exists(eventsPath) ? new FileInfo(eventsPath).Length : 0;
                sb.AppendLine($"  Events:      {eventsPath}  ({eventsSize / 1024} KB)");
                foreach (var path in _eventLogPaths.Where(path => !string.Equals(path, eventsPath, StringComparison.OrdinalIgnoreCase)))
                    sb.AppendLine($"  Agent events: {path}");
                sb.AppendLine($"  Quarantine:  {Path.Combine(ProgramDataRoot, "Quarantine")}");

                var packsDir = Path.Combine(ProgramDataRoot, "IncidentReports");
                var packCount = Directory.Exists(packsDir) ? Directory.GetDirectories(packsDir, "AUTO_*").Length : 0;
                sb.AppendLine($"  Evidence:    {packsDir}  ({packCount} packs)");
                sb.AppendLine();
                sb.AppendLine("IPC status:");
                var pingResult = ServiceAgentIpcClient.Request("ping", "", 2000);
                sb.AppendLine($"  Ping: {(string.IsNullOrEmpty(pingResult) ? "FAILED (service unreachable)" : "OK")}");

                await WriteJson(response, new { ok = true, text = sb.ToString() }).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[WebDashboard] Request failed"); await WriteJson(response, new { ok = false, error = "operation_failed" }).ConfigureAwait(false);
            }
        }

        #endregion

        #region WebSocket

        private async Task HandleWebSocket(HttpListenerContext context, CancellationToken ct)
        {
            WebSocketContext wsContext;
            try
            {
                wsContext = await context.AcceptWebSocketAsync(null).ConfigureAwait(false);
            }
            catch
            {
                context.Response.StatusCode = 500;
                context.Response.Close();
                return;
            }

            var ws = wsContext.WebSocket;
            if (!_wsClients.TryAdd(ws)) { ws.Dispose(); return; }

            try
            {
                var buffer = new byte[1024];
                while (ws.State == WebSocketState.Open && !ct.IsCancellationRequested)
                {
                    var result = await ws.ReceiveAsync(new ArraySegment<byte>(buffer), ct).ConfigureAwait(false);
                    if (result.MessageType == WebSocketMessageType.Close)
                        break;
                    // We don't process incoming messages - this is a push-only stream
                }
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[WebDashboardService] HandleWebSocket failed"); }
            finally
            {
                _wsClients.Remove(ws);
            }
        }

        private Task BroadcastEvent(string json, CancellationToken ct)
            => _wsClients.BroadcastAsync(Encoding.UTF8.GetBytes(json), ct);

        private async Task WatchAndBroadcastEvents(CancellationToken ct)
        {
            var offsets = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            foreach (var path in _eventLogPaths)
            {
                try { offsets[path] = File.Exists(path) ? new FileInfo(path).Length : 0; }
                catch (IOException) { offsets[path] = 0; }
                catch (UnauthorizedAccessException) { offsets[path] = 0; }
            }

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    foreach (var logFile in _eventLogPaths)
                    {
                        long lastOffset = offsets[logFile];
                        if (File.Exists(logFile))
                        {
                            using var fs = new FileStream(logFile, FileMode.Open, FileAccess.Read,
                                FileShare.ReadWrite | FileShare.Delete);

                            if (fs.Length < lastOffset)
                                lastOffset = 0;

                            if (fs.Length > lastOffset)
                            {
                                fs.Seek(lastOffset, SeekOrigin.Begin);
                                using var reader = new StreamReader(fs, Encoding.UTF8, false, 4096, true);
                                string? line;
                                while ((line = reader.ReadLine()) != null)
                                {
                                    if (!string.IsNullOrWhiteSpace(line))
                                        await BroadcastEvent(line, ct).ConfigureAwait(false);
                                }
                                offsets[logFile] = fs.Position;
                            }
                        }
                    }
                }
                catch (Exception ex) { _logger.LogDebug(ex, "[WebDashboardService] WatchAndBroadcastEvents failed"); }

                await Task.Delay(1000, ct).ConfigureAwait(false);
            }
        }

        #endregion

        #region Helpers

        private static async Task WriteJson(HttpListenerResponse response, object data)
        {
            response.ContentType = "application/json";
            var json = JsonSerializer.Serialize(data);
            var buffer = Encoding.UTF8.GetBytes(json);
            response.ContentLength64 = buffer.Length;
            await response.OutputStream.WriteAsync(buffer, 0, buffer.Length).ConfigureAwait(false);
            response.Close();
        }

        private async Task ServeHtml(HttpListenerResponse response)
        {
            response.ContentType = "text/html; charset=utf-8";
            response.Headers.Add("X-Content-Type-Options", "nosniff");
            response.Headers.Add("X-Frame-Options", "DENY");
            response.Headers.Add("Cache-Control", "no-store");
            response.Headers.Add("Referrer-Policy", "no-referrer");
            response.Headers.Add("Content-Security-Policy", DashboardRequestGuard.ContentSecurityPolicy);
            var html = DashboardHtml.GetHtml();
            var buffer = Encoding.UTF8.GetBytes(html);
            response.ContentLength64 = buffer.Length;
            await response.OutputStream.WriteAsync(buffer, 0, buffer.Length).ConfigureAwait(false);
            response.Close();
        }

        /// <summary>
        /// Secret-free page for a bare GET /. It re-enters with the per-tab sessionStorage token
        /// (set earlier by the tray launch) or tells the user to reopen from the tray icon.
        /// </summary>
        private async Task ServeBootstrap(HttpListenerResponse response)
        {
            response.ContentType = "text/html; charset=utf-8";
            response.Headers.Add("X-Content-Type-Options", "nosniff");
            response.Headers.Add("X-Frame-Options", "DENY");
            response.Headers.Add("Cache-Control", "no-store");
            response.Headers.Add("Referrer-Policy", "no-referrer");
            response.Headers.Add("Content-Security-Policy", DashboardRequestGuard.ContentSecurityPolicy);
            var buffer = Encoding.UTF8.GetBytes(DashboardRequestGuard.BootstrapHtml);
            response.ContentLength64 = buffer.Length;
            await response.OutputStream.WriteAsync(buffer, 0, buffer.Length).ConfigureAwait(false);
            response.Close();
        }

        /// <summary>Reads a request body with a hard size cap. Returns null when over the cap.</summary>
        private static async Task<string?> ReadBoundedBodyAsync(HttpListenerRequest request, int maxChars = 16384)
        {
            if (request.ContentLength64 > maxChars * 4L) return null;
            using var reader = new StreamReader(request.InputStream, Encoding.UTF8);
            var buffer = new char[maxChars + 1];
            int total = 0, read;
            while (total < buffer.Length &&
                   (read = await reader.ReadAsync(buffer, total, buffer.Length - total).ConfigureAwait(false)) > 0)
                total += read;
            return total > maxChars ? null : new string(buffer, 0, total);
        }

        private async Task ServeIcon(HttpListenerResponse response)
        {
            try
            {
                var icoPath = Path.Combine(AppContext.BaseDirectory, "Gnyida.ico");
                if (File.Exists(icoPath))
                {
                    response.ContentType = "image/x-icon";
                    var bytes = File.ReadAllBytes(icoPath);
                    response.ContentLength64 = bytes.Length;
                    await response.OutputStream.WriteAsync(bytes, 0, bytes.Length).ConfigureAwait(false);
                    response.Close();
                }
                else
                {
                    response.StatusCode = 404;
                    response.Close();
                }
            }
            catch
            {
                response.StatusCode = 500;
                response.Close();
            }
        }

        private static List<string> ReadLastLines(string filePath, int lineCount)
        {
            var lines = new List<string>();
            try
            {
                using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete);
                // Bound dashboard reads even when the log is near rotation.
                const int tailLimit = 4 * 1024 * 1024;
                bool truncated = fs.Length > tailLimit;
                if (truncated) fs.Seek(-tailLimit, SeekOrigin.End);
                using var reader = new StreamReader(fs, Encoding.UTF8);
                if (truncated) reader.ReadLine();
                string? line;
                var buffer = new Queue<string>(lineCount + 1);
                while ((line = reader.ReadLine()) != null)
                {
                    buffer.Enqueue(line);
                    if (buffer.Count > lineCount)
                        buffer.Dequeue();
                }
                lines.AddRange(buffer);
            }
            catch (Exception ex) { BestEffort.Debug(ex, "WebDashboardService.ReadLastLines()"); }
            return lines;
        }

        #endregion
    }
}
