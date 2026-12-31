using System;
using System.IO;
using System.Net;
using System.Security.Principal;
using System.Linq;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Text;

namespace Gnyida.PolicyHost
{
    /// <summary>
    /// Runs Invoke-GnyidaFirewallPolicy from the script embedded in this executable, in a FullLanguage
    /// runspace. Contract with WindowsFirewallPolicyBridge:
    ///   command line  --firewall-policy or --outbound-audit (read-only, no request)
    ///   local administrator operations use --internet with a fixed mode.
    ///   --emergency-browser is a separate unprivileged loopback entry point.
    ///   environment   GNYIDA_FIREWALL_REQUEST = request JSON (data only; removed before the script runs)
    ///   stdout        result JSON (UTF-8, no BOM)
    ///   stderr/exit   error message and exit code 1 on failure; 2 on wrong usage
    /// <para>
    /// Security: the script text is a compile-time resource, so this host is not a general FullLanguage
    /// PowerShell. It never reads script text from stdin, files or arguments, and the request is passed to
    /// the script as a parsed object, never as code. A caller gets nothing beyond the firewall operations
    /// its own token already permits.
    /// </para>
    /// </summary>
    internal static class Program
    {
        internal const string RequestVariable = "GNYIDA_FIREWALL_REQUEST";
        private const string ScriptResource = "Gnyida.PolicyHost.LocalFirewallPolicy.ps1";

        [STAThread]
        private static int Main(string[] args)
        {
            var stderr = new StreamWriter(Console.OpenStandardError(), new UTF8Encoding(false)) { AutoFlush = true };
            bool audit = args.Length == 1 && args[0] == "--outbound-audit";
            string? mode = args.Length == 2 && args[0] == "--internet" ? args[1] : null;
            bool emergency = args.Length == 1 && args[0] == "--emergency-browser";
            if (mode != null && !new[] { "Install", "Uninstall", "Restore", "Unrestricted", "Balanced", "Restricted", "Emergency", "Inspect" }.Contains(mode)) return 2;
            if (!emergency && mode == null && !audit && (args.Length != 1 || args[0] != "--firewall-policy"))
            {
                stderr.WriteLine("Gnyida.PolicyHost is started only by the Gnyida service.");
                return 2;
            }
            try
            {
                if (emergency) return EmergencyGateway.Run(EmergencyDirectory.Active());
                if (mode != null && mode != "Inspect" &&
                    !new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
                    throw new UnauthorizedAccessException("Internet policy changes require local administrator approval.");
                var request = Environment.GetEnvironmentVariable(RequestVariable);
                Environment.SetEnvironmentVariable(RequestVariable, null);
                if (mode == null && !audit && string.IsNullOrEmpty(request)) throw new InvalidOperationException("Missing firewall request");
                if (Environment.Is64BitOperatingSystem && !Environment.Is64BitProcess)
                    throw new PlatformNotSupportedException("Firewall policy management must run as a 64-bit process");

                var output = Run(audit || mode != null ? null : request, ReadScript(audit || mode != null), mode);
                var stdout = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false)) { AutoFlush = true };
                stdout.Write(output);
                return 0;
            }
            catch (Exception ex)
            {
                stderr.WriteLine(ex is RuntimeException rt && rt.ErrorRecord?.Exception != null ? rt.ErrorRecord.Exception.Message : ex.Message);
                return 1;
            }
        }

        private static string ReadScript(bool audit) => Resource(audit ? "Gnyida.PolicyHost.OutboundAudit.ps1" : ScriptResource);

        private static string Resource(string resource)
        {
            using var stream = typeof(Program).Assembly.GetManifestResourceStream(resource)
                ?? throw new InvalidOperationException("Embedded firewall policy script is missing");
            using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            return reader.ReadToEnd().TrimStart('\uFEFF');
        }

        private static string Run(string? requestJson, string script, string? mode)
        {
            var iss = InitialSessionState.CreateDefault2();
            // Explicit: under a machine-wide __PSLockdownPolicy the default would be ConstrainedLanguage,
            // which cannot run the journal hashing and atomic file replacement in the fixed script.
            iss.LanguageMode = PSLanguageMode.FullLanguage;
            using var runspace = RunspaceFactory.CreateRunspace(iss);
            runspace.Open();
            runspace.SessionStateProxy.SetVariable("ErrorActionPreference", ActionPreference.Stop);
            runspace.SessionStateProxy.SetVariable("ProgressPreference", ActionPreference.SilentlyContinue);

            using var ps = PowerShell.Create();
            ps.Runspace = runspace;

            // NetSecurity by absolute System32 path, never resolved through PSModulePath.
            var module = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "Modules", "NetSecurity", "NetSecurity.psd1");
            ps.AddCommand("Import-Module").AddParameter("Name", module).AddParameter("ErrorAction", ActionPreference.Stop);
            Invoke(ps);

            // Both entry points use only their own embedded code.
            ps.AddScript(script, useLocalScope: false);
            Invoke(ps);

            if (mode != null)
            {
                runspace.SessionStateProxy.SetVariable("GatewayPath", typeof(Program).Assembly.Location);
                runspace.SessionStateProxy.SetVariable("InternetChoice", mode);
                if (mode == "Emergency")
                {
                    var sites = EmergencyDirectory.Pick();
                    runspace.SessionStateProxy.SetVariable("EmergencySites", sites);
                    var addresses = sites.AsParallel().WithDegreeOfParallelism(4).SelectMany(host => {
                        try { return Dns.GetHostAddresses(host).Where(EmergencyGateway.PublicV4); }
                        catch (System.Net.Sockets.SocketException) { return Enumerable.Empty<IPAddress>(); }
                    }).Select(ip => ip.ToString()).Distinct().ToArray();
                    if (addresses.Length == 0) throw new InvalidOperationException("No public IPv4 destinations resolved.");
                    runspace.SessionStateProxy.SetVariable("EmergencyAddresses", addresses);
                }
                ps.AddScript(Resource("Gnyida.PolicyHost.InternetPolicy.ps1"), useLocalScope: false);
                Invoke(ps);
                if (mode == "Inspect")
                {
                    ps.AddScript("Get-InternetPlan 'Unrestricted' | ConvertTo-Json -Compress -Depth 10");
                    return string.Concat(Invoke(ps).Select(r => r?.BaseObject?.ToString() ?? ""));
                }
                ps.AddScript(Resource("Gnyida.PolicyHost.OutboundTransaction.ps1"), useLocalScope: false);
                Invoke(ps);
                ps.AddScript("Invoke-InternetMode $InternetChoice");
                Invoke(ps);
                return "";
            }

            if (requestJson == null)
            {
                ps.AddScript("Get-GnyidaOutboundSummary | ConvertTo-Json -Compress -Depth 10");
                return string.Concat(Invoke(ps).Select(r => r?.BaseObject?.ToString() ?? ""));
            }

            ps.AddScript("param([string]$RequestJson) $request = $RequestJson | ConvertFrom-Json; Invoke-GnyidaFirewallPolicy $request | ConvertTo-Json -Compress -Depth 8")
              .AddParameter("RequestJson", requestJson);
            var results = Invoke(ps);
            return string.Concat(results.Select(r => r?.BaseObject?.ToString() ?? ""));
        }

        private static System.Collections.ObjectModel.Collection<PSObject> Invoke(PowerShell ps)
        {
            var results = ps.Invoke();
            if (ps.HadErrors && ps.Streams.Error.Count > 0)
                throw new InvalidOperationException(ps.Streams.Error[0].Exception?.Message ?? ps.Streams.Error[0].ToString());
            ps.Commands.Clear();
            ps.Streams.ClearStreams();
            return results;
        }
    }
}
