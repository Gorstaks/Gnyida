using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32;
using Gnyida.Core;
using Xunit;

namespace Gnyida.Tests
{
    public sealed class EndpointWindowsAdminFactAttribute : FactAttribute
    {
        public EndpointWindowsAdminFactAttribute()
        {
            if (!System.Runtime.InteropServices.RuntimeInformation.IsOSPlatform(System.Runtime.InteropServices.OSPlatform.Windows))
            { Skip = "Requires a disposable elevated Windows integration runner."; return; }
            using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            if (!new System.Security.Principal.WindowsPrincipal(identity).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator))
                Skip = "Requires an elevated disposable Windows runner; never elevates the test host.";
        }
    }

    [Collection("ResponsePolicy")]
    public class EndpointProtectionWindowsTests
    {
        // Reading Process.MainModule right after Start races the loader: the module list may not be
        // populated yet and FileName throws NullReferenceException. Retry briefly until it is.
        // The real image path must be used (its casing differs from GetFolderPath(System)).
        private static string WaitForImagePath(Process process)
        {
            var deadline = DateTime.UtcNow.AddSeconds(5);
            while (true)
            {
                try
                {
                    process.Refresh();
                    var fileName = process.MainModule?.FileName;
                    if (!string.IsNullOrEmpty(fileName)) return fileName!;
                }
                catch (Exception ex) when (ex is NullReferenceException || ex is System.ComponentModel.Win32Exception)
                {
                    if (DateTime.UtcNow >= deadline) throw;
                }
                if (DateTime.UtcNow >= deadline)
                    throw new InvalidOperationException("Sleeper image path was not available within 5 seconds.");
                System.Threading.Thread.Sleep(25);
            }
        }

        private static Process StartOwnedSleeper() => Process.Start(new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),
                "PING.EXE"),
            // Plain sleeper: hidden encoded PowerShell is blocked by AV behavior shields.
            Arguments = "-n 120 127.0.0.1",
            UseShellExecute = false, CreateNoWindow = true
        })!;

        [LoaderWindowsFact]
        public async Task CorrelatedVictimResponseVerifiesRealExitAndPreservesUnrelatedProcess()
        {
            ResponsePolicy.ResetForTests();
            using var victim = StartOwnedSleeper();
            using var unrelated = StartOwnedSleeper();
            var directory = Path.Combine(Path.GetTempPath(), "GnyidaEndpointTest_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            var logger = new JsonlEventLogger(Path.Combine(directory, "events.jsonl"));
            try
            {
                long created = WindowsProcessTreeOperations.GetCreationTime(victim.Id);
                Assert.True(created > 0);
                // Windows creation timestamps can lead the framework's coarse UTC clock by one tick.
                // Wait for that clock before generating synthetic evidence.
                Assert.True(System.Threading.SpinWait.SpinUntil(() => DateTime.UtcNow.ToFileTimeUtc() >= created, 1000));
                // Synthetic inert evidence tests correlation -> policy -> native response.
                // No credentials are accessed and no payload is injected/executed.
                var payload = EtwThreatIntelMonitor.CreatePayloadObservation(victim.Id, "owned-sleeper", WaitForImagePath(victim),
                    created, new[] { new UnbackedPeScanner.Payload(0x10000, 0x11000, 0x20) }, DateTime.UtcNow);
                var read = new DetectionEvent
                {
                    ProcessId = victim.Id, RuleName = "Sensitive File Access: ETW Credential Store Read",
                    Confidence = 0.60, Tier = DetectionTier.Tier2Indicator,
                    SignalType = SignalType.Generic, AuthorizedResponse = ResponseAction.LogOnly,
                    Metadata = new Dictionary<string, string>
                    {
                        ["SensitiveFileAccess"] = "true", ["AccessSource"] = "KernelFileRead",
                        ["ProcessCreationTime"] = created.ToString()
                    }
                };
                var response = new AdvancedResponseEngine(new GnyidaConfig { ActiveResponse = true },
                    new GnyidaMetrics(), logger, new QuarantineManager(directory));
                Assert.False(ResponsePolicy.IsWeakObserveSeed(payload), payload.RuleName);
                Assert.False(ResponsePolicy.IsWeakObserveSeed(read), read.RuleName);
                Assert.False(ResponsePolicy.IsNonCorrelatingObserveNoise(payload), payload.RuleName);
                Assert.False(ResponsePolicy.IsNonCorrelatingObserveNoise(read), read.RuleName);
                Assert.Equal(created, long.Parse(payload.Metadata!["ProcessCreationTime"]));
                Assert.Equal(created, WindowsProcessTreeOperations.GetCreationTime(victim.Id));
                Assert.Equal("PrivateExecutableAllocation", payload.Metadata["PayloadEvidenceSource"]);
                Assert.Equal("true", payload.Metadata["UnbackedPePayload"]);
                Assert.True(payload.Confidence >= 0.95);
                Assert.True(created <= payload.Timestamp.ToFileTimeUtc());
                Assert.Equal("true", read.Metadata!["SensitiveFileAccess"]);
                Assert.Equal("KernelFileRead", read.Metadata["AccessSource"]);
                Assert.True(created <= read.Timestamp.ToFileTimeUtc());
                Assert.True(Math.Abs((read.Timestamp - payload.Timestamp).TotalSeconds) <= 15);
                Assert.True(BehavioralCorrelationEngine.HasInjectedCredentialRead(new[] { payload, read }),
                    "Fresh lifetime-matched payload plus credential-store evidence should complete the chain.");
                var correlation = new BehavioralCorrelationEngine();
                ResponseExecutionResult? receipt = null;
                correlation.Initialize(async detection =>
                {
                    Assert.Equal(ResponseAction.KillProcessTree, detection.AuthorizedResponse);
                    receipt = await response.HandleAsync(detection);
                });
                await correlation.RegisterSignalAsync(payload);
                Assert.Null(receipt);
                await correlation.RegisterSignalAsync(read);
                Assert.NotNull(receipt);
                Assert.True(receipt!.HasVerifiedProcessExit(victim.Id), receipt.Reason);
                Assert.True(receipt.VerifiesRequestedAction, receipt.Status.ToString());
                Assert.DoesNotContain(receipt.Effects, effect => effect.Action == "Quarantine");
                Assert.True(victim.WaitForExit(5000));
                Assert.False(unrelated.HasExited);
            }
            finally
            {
                foreach (var owned in new[] { victim, unrelated })
                    if (!owned.HasExited) { owned.Kill(); owned.WaitForExit(5000); }
                await logger.DisposeAsync();
                Directory.Delete(directory, true);
            }
        }

        [LoaderWindowsFact]
        public void NativeRegistryCleanupPreservesChangedAndUnrelatedValues()
        {
            string path = @"Software\Gnyida.Tests\" + Guid.NewGuid().ToString("N");
            using var key = Registry.CurrentUser.CreateSubKey(path);
            try
            {
                const string payload = @"C:\GnyidaFixture\payload.exe";
                const string launch = "\"C:\\GnyidaFixture\\payload.exe\" --startup";
                key.SetValue("owned", launch, RegistryValueKind.String);
                key.SetValue("unrelated", "\"C:\\Windows\\System32\\notepad.exe\" " + payload, RegistryValueKind.String);
                var store = new RegistryRunValueStore(key);
                var expected = store.Read("owned")!;
                key.SetValue("owned", @"C:\Windows\System32\notepad.exe", RegistryValueKind.String);
                Assert.Equal(ResponseExecutionStatus.Refused, RunKeyCleanup.Remove(store, "owned", expected, new[] { payload }, path).Status);
                Assert.NotNull(store.Read("unrelated"));
                key.SetValue("owned", launch, RegistryValueKind.String);
                Assert.Equal(ResponseExecutionStatus.Verified, RunKeyCleanup.Remove(store, "owned", expected, new[] { payload }, path).Status);
                Assert.Null(store.Read("owned"));
                Assert.NotNull(store.Read("unrelated"));
            }
            finally { Registry.CurrentUser.DeleteSubKeyTree(path, false); }
        }

        [EndpointWindowsAdminFact]
        public void NativePortBlockPolicyCreatesReadsAndPreservesOwnedRule()
        {
            var spec = new PortBlockSpec(65001, 6, 1);
            var obsolete = new PortBlockSpec(65002, 6, 2);
            try
            {
                HardeningModule.RemoveFirewallRuleByName(spec.Name); // exercise genuine first-install absence
                var applied = WindowsPortBlockPolicy.Inspect(new[] { spec }, apply: true);
                Assert.True(applied.Detail.Contains("Owned port-rule mismatches=0;"), applied.Detail);
                var reapplied = WindowsPortBlockPolicy.Inspect(new[] { spec }, apply: true);
                Assert.True(reapplied.Detail.Contains("Owned port-rule mismatches=0;"), reapplied.Detail);
                var read = WindowsPortBlockPolicy.Inspect(new[] { spec }, apply: false);
                Assert.True(read.Detail.Contains("Owned port-rule mismatches=0;"), read.Detail);
                var seeded = WindowsPortBlockPolicy.Inspect(new[] { obsolete }, apply: true);
                Assert.Contains("Owned port-rule mismatches=0;", seeded.Detail);
                var migrated = WindowsPortBlockPolicy.Inspect(new[] { spec }, apply: true, retired: new[] { obsolete });
                Assert.Contains("Owned port-rule mismatches=0;", migrated.Detail);
                var absent = WindowsPortBlockPolicy.Inspect(new[] { spec }, apply: false, retired: new[] { obsolete });
                Assert.Contains("Owned port-rule mismatches=0;", absent.Detail);
                // Firewall profile/GPO state is disclosed; this is not a packet-drop test.
            }
            finally { HardeningModule.RemoveFirewallRuleByName(spec.Name); HardeningModule.RemoveFirewallRuleByName(obsolete.Name); }
        }

        [EndpointWindowsAdminFact]
        public async Task NativeEtwFiltersRetainProcessStartsAndDiscloseProviderAccess()
        {
            using var session = new UnifiedEtwSession(NullLogger<UnifiedEtwSession>.Instance);
            int starts = 0;
            session.RegisterHandler(UnifiedEtwSession.Providers.KernelProcess, evt =>
            { if (evt.EventId == 1) Interlocked.Increment(ref starts); });
            try
            {
                await session.StartAsync(CancellationToken.None);
                Assert.True(session.IsActive);
                using var child = Process.Start(new ProcessStartInfo
                {
                    FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "whoami.exe"),
                    UseShellExecute = false, CreateNoWindow = true
                })!;
                Assert.True(child.WaitForExit(5000));
                for (int i = 0; i < 20 && Volatile.Read(ref starts) == 0; i++) await Task.Delay(250);
                Assert.True(Volatile.Read(ref starts) > 0, "Filtered process-start delivery was not observed.");
                var health = session.QueryHealth();
                Assert.True(health.QuerySucceeded);
                foreach (var provider in new[] { UnifiedEtwSession.Providers.KernelProcess, UnifiedEtwSession.Providers.KernelFile })
                {
                    Assert.Equal(0U, health.ProviderStatus[provider.ToString()]);
                    Assert.Equal(0U, health.ProviderFilterStatus[provider.ToString()]);
                }
                Assert.True(health.ProviderStatus.ContainsKey(UnifiedEtwSession.Providers.ThreatIntelligence.ToString()));
            }
            finally { await session.StopAsync(); }
        }

        [LoaderWindowsFact]
        public void NativeRuntimeProvidersReturnExplicitStatesWithoutRequiringEnabledFeatures()
        {
            var source = new WindowsSecurityAuditSource(NullLogger<WindowsSecurityAuditSource>.Instance);
            var checks = source.ReadRuntimeChecks(CancellationToken.None).ToArray();
            foreach (var name in new[] { ProtectionPosture.CredentialGuard, ProtectionPosture.MemoryIntegrity, ProtectionPosture.LsassProtection })
            {
                var check = Assert.Single(checks, c => c.Name == name);
                Assert.Contains(check.State, new[] { "Unknown", "Unsupported", "ObservedActive", "NeedsReview", "ConfiguredNotRunning", "ContextDependent" });
                Assert.False(string.IsNullOrWhiteSpace(check.Detail));
            }
            Assert.Contains("browser cookies", checks.Single(c => c.Name == ProtectionPosture.CredentialGuard).Detail);
        }
    }
}
