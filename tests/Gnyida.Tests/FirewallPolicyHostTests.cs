using System;
using System.IO;
using Gnyida.Core;
using Xunit;

namespace Gnyida.Tests
{
    /// <summary>
    /// The firewall bridge launches Gnyida.PolicyHost.exe (FullLanguage runspace, embedded script) instead of
    /// powershell.exe, so machine-wide Constrained Language Mode and script blockers do not break it.
    /// </summary>
    public class FirewallPolicyHostTests : IDisposable
    {
        private readonly string _dir = Path.Combine(Path.GetTempPath(), "gnyida_host_" + Guid.NewGuid().ToString("N"));

        public FirewallPolicyHostTests() => Directory.CreateDirectory(_dir);

        public void Dispose()
        {
            try { Directory.Delete(_dir, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }

        [Fact]
        public void StartInfo_TargetsHostInInstallFolder_WithFixedArgumentAndEnvRequest()
        {
            var host = Path.Combine(_dir, WindowsFirewallPolicyBridge.PolicyHostExe);
            File.WriteAllText(host, "");
            const string request = "{\"Operation\":\"Apply\",\"RuleName\":\"x'; Remove-Item C:\\\\ -Recurse\"}";

            var psi = WindowsFirewallPolicyBridge.CreateHostStartInfo(_dir, request);

            Assert.Equal(Path.GetFullPath(host), psi.FileName, StringComparer.OrdinalIgnoreCase);
            Assert.Equal("--firewall-policy", psi.Arguments);
            Assert.False(psi.UseShellExecute);
            Assert.True(psi.CreateNoWindow);
            Assert.False(psi.RedirectStandardInput); // no script is ever sent to the host
            Assert.Equal(request, psi.EnvironmentVariables[WindowsFirewallPolicyBridge.RequestVariable]);
            Assert.DoesNotContain("powershell", psi.FileName, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("Remove-Item", psi.Arguments);
        }

        [Fact]
        public void StartInfo_MissingHost_FailsClosed()
        {
            Assert.Throws<FileNotFoundException>(() => WindowsFirewallPolicyBridge.CreateHostStartInfo(_dir, "{}"));
        }
    }
}
