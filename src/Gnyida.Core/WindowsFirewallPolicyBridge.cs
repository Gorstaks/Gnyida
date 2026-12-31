using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Gnyida.Core
{
    public interface IWindowsFirewallPolicyBridge
    {
        Task<string> RunAsync(string operation, CancellationToken ct, string? store = null, string? ruleName = null);
    }

    /// <summary>Fixed, embedded NetSecurity management code; no caller-supplied script or domain store.</summary>
    public sealed class WindowsFirewallPolicyBridge : IWindowsFirewallPolicyBridge
    {
        internal const string FirewallScriptResource = "Gnyida.Core.PolicyResources.LocalFirewallPolicy.bin";
        private readonly string _installDirectory;
        private readonly ManagementChildRegistry? _managementChildren;
        public WindowsFirewallPolicyBridge(string? installDirectory = null, ManagementChildRegistry? managementChildren = null)
        {
            _installDirectory = Path.GetFullPath(installDirectory ?? AppDomain.CurrentDomain.BaseDirectory);
            _managementChildren = managementChildren;
        }

        public async Task<string> RunAsync(string operation, CancellationToken ct, string? store = null, string? ruleName = null)
        {
            // No journal creation, ACL changes or policy request in the outbound audit path.
            if (operation == "OutboundAudit" && store == null && ruleName == null)
                return await RunHostAsync(null, ct).ConfigureAwait(false);
            if (operation == "RefreshManagedProjects" && store == null && ruleName == null)
                return await RunHostAsync(null, ct, refresh: true).ConfigureAwait(false);
            if (operation != "Apply" && operation != "Restore" && operation != "Approve" && operation != "Revoke")
                throw new ArgumentException("Unsupported firewall operation", nameof(operation));
            if ((operation == "Approve" || operation == "Revoke") && (store != "PersistentStore" && store != "localhost"))
                throw new ArgumentException("Only local firewall stores can be changed", nameof(store));
            var semaphoreAcl = new SemaphoreSecurity();
            foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
                semaphoreAcl.AddAccessRule(new SemaphoreAccessRule(new SecurityIdentifier(sid, null), SemaphoreRights.FullControl, AccessControlType.Allow));
            using var gate = new Semaphore(1, 1, @"Global\Gnyida.FirewallPolicy", out _, semaphoreAcl);
            var acquired = await Task.Run(() => WaitHandle.WaitAny(new WaitHandle[] { gate, ct.WaitHandle }, TimeSpan.FromSeconds(30))).ConfigureAwait(false);
            if (acquired == 1) throw new OperationCanceledException(ct);
            if (acquired != 0) throw new TimeoutException("Another firewall policy operation is still running");
            try
            {
                if (ruleName != null && ruleName.Length > 1024) throw new ArgumentException("Firewall rule name is too long", nameof(ruleName));
                var stateDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Gnyida", "FirewallPolicy");
                for (var ancestor = new DirectoryInfo(stateDirectory); ancestor != null; ancestor = ancestor.Parent)
                    if (ancestor.Exists && (ancestor.Attributes & FileAttributes.ReparsePoint) != 0)
                        throw new IOException("Firewall journal path must not traverse a reparse point");
                var rootDirectory = Path.GetDirectoryName(stateDirectory)!;
                if (Directory.Exists(rootDirectory)) RequirePrivilegedOwner(new DirectoryInfo(rootDirectory).GetAccessControl(AccessControlSections.Owner));
                Directory.CreateDirectory(stateDirectory);
                RequirePrivilegedOwner(new DirectoryInfo(stateDirectory).GetAccessControl(AccessControlSections.Owner));
                if ((File.GetAttributes(stateDirectory) & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Firewall journal directory must not be a reparse point");
                var acl = new DirectorySecurity();
                acl.SetAccessRuleProtection(true, false);
                foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
                    acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid, null), FileSystemRights.FullControl,
                        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
                new DirectoryInfo(stateDirectory).SetAccessControl(acl);
                var journal = Path.Combine(stateDirectory, "rollback.json");
                if (File.Exists(journal) && (File.GetAttributes(journal) & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Firewall journal must not be a reparse point");
                if (File.Exists(journal)) RequirePrivilegedOwner(File.GetAccessControl(journal, AccessControlSections.Owner));
                if (operation == "Restore" && !File.Exists(journal))
                {
                    using var gpoRules = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules");
                    bool ownedGpoRules = gpoRules?.GetValueNames().Any(n => n.StartsWith("Gnyida-Offline-", StringComparison.Ordinal)) ?? false;
                    if (!ownedGpoRules) return JsonSerializer.Serialize(new { Restored = true, Changed = 0, Notes = new[] { "No baseline journal or owned GPO rules; no policy state to restore" } });
                    throw new InvalidOperationException("Owned GPO rules exist but the rollback journal is missing; retain Gnyida files for recovery");
                }
                var isolation = new SelfNetworkIsolation(new WindowsSelfNetworkFirewall(), _installDirectory);
                var windowsDirectory = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                var nativeSystemDirectory = Path.Combine(windowsDirectory, "System32");
                var request = JsonSerializer.Serialize(new
                {
                    Operation = operation, Store = store, RuleName = ruleName,
                    StatePath = journal, SystemDirectory = nativeSystemDirectory,
                    SelfRules = isolation.Rules.ToArray(), RetiredSelfRules = SelfNetworkIsolation.RetiredRuleNames.ToArray(), RemoteAddresses = SelfNetworkBlockRule.RemoteAddresses
                });
                // The fixed management script runs inside Gnyida.PolicyHost.exe (embedded there, never sent
                // over a pipe), in a FullLanguage runspace. A powershell.exe child would inherit machine-wide
                // Constrained Language Mode (__PSLockdownPolicy, e.g. from Script Kiddie Shield), which
                // cannot run the journal hashing/atomic replace, and would be stopped by script blockers.
                // User/rule names remain JSON data in the child environment only.
                return await RunHostAsync(request, ct).ConfigureAwait(false);
            }
            finally { gate.Release(); }
        }

        private async Task<string> RunHostAsync(string? request, CancellationToken ct, bool refresh = false)
        {
                var start = CreateHostStartInfo(_installDirectory, request ?? string.Empty);
                if (request == null)
                {
                    start.Arguments = refresh ? "--internet RefreshManagedProjects" : "--outbound-audit";
                    start.EnvironmentVariables.Remove(RequestVariable);
                }
                using var child = Process.Start(start) ?? throw new InvalidOperationException("Could not start Windows firewall management");
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                // Initial Windows inventories can contain hundreds of rules and CIM filter reads.
                // Keep cancellation effective while allowing journaled baseline creation to finish.
                timeout.CancelAfter(request == null ? TimeSpan.FromSeconds(90) : TimeSpan.FromMinutes(10));
                // Bound both streams and drain concurrently to avoid pipe deadlocks.
                var stdout = ReadBoundedAsync(child.StandardOutput, 1024 * 1024, timeout.Token);
                var stderr = ReadBoundedAsync(child.StandardError, 64 * 1024, timeout.Token);
                try
                {
                    _managementChildren?.Register(child, start.FileName);
                    var combined = Task.WhenAll(stdout, stderr, child.WaitForExitAsync(timeout.Token));
                    if (await Task.WhenAny(combined, Task.Delay(Timeout.Infinite, timeout.Token)).ConfigureAwait(false) != combined)
                        throw new OperationCanceledException("Firewall policy management timed out", timeout.Token);
                    await combined.ConfigureAwait(false);
                    if (child.ExitCode != 0) throw new InvalidOperationException("Windows firewall policy management failed: " + await stderr.ConfigureAwait(false));
                    var output = await stdout.ConfigureAwait(false);
                    if (refresh) return output;
                    using var document = JsonDocument.Parse(output); // Validate before callers inspect it.
                    return output;
                }
                finally
                {
                    _managementChildren?.Remove(child.Id);
                    if (!child.HasExited) child.Kill();
                }
        }

        internal const string PolicyHostExe = "Gnyida.PolicyHost.exe"; // launched only by absolute path, see below
        internal const string RequestVariable = "GNYIDA_FIREWALL_REQUEST";

        /// <summary>
        /// Start info for the policy host next to the Gnyida binaries. Fixed argument, no shell, no window;
        /// the request travels only in the child environment. The host must be a plain file (no reparse point).
        /// </summary>
        internal static ProcessStartInfo CreateHostStartInfo(string installDirectory, string request)
        {
            var host = Path.Combine(Path.GetFullPath(installDirectory), PolicyHostExe);
            if (!File.Exists(host))
                throw new FileNotFoundException("Firewall policy host is missing; reinstall Gnyida", host);
            if ((File.GetAttributes(host) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Firewall policy host must not be a reparse point");
            var start = new ProcessStartInfo
            {
                FileName = host,
                Arguments = "--firewall-policy",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8,
            };
            start.EnvironmentVariables[RequestVariable] = request;
            return start;
        }

        private static void RequirePrivilegedOwner(FileSystemSecurity security)
        {
            var owner = (SecurityIdentifier)security.GetOwner(typeof(SecurityIdentifier));
            if (!owner.IsWellKnown(WellKnownSidType.LocalSystemSid) && !owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid))
                throw new UnauthorizedAccessException("Firewall journal path must be owned by SYSTEM or Administrators; refusing untrusted policy state");
        }

        private static async Task<string> ReadBoundedAsync(TextReader reader, int maximum, CancellationToken ct)
        {
            var text = new StringBuilder();
            var buffer = new char[4096];
            while (true)
            {
                ct.ThrowIfCancellationRequested();
                var count = await reader.ReadAsync(buffer, 0, buffer.Length).ConfigureAwait(false);
                if (count == 0) return text.ToString();
                if (text.Length + count > maximum) throw new InvalidDataException("Firewall management output exceeded its size limit");
                text.Append(buffer, 0, count);
            }
        }
    }
}
