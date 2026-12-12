using System;
using Gnyida.Core;
using Xunit;

namespace Gnyida.Tests
{
    public class Release346RegressionTests
    {
        [Fact]
        public void RegistryFloodIsCoalescedBeforePayloadQueueWithoutSuppressingOtherPidsOrRecovery()
        {
            var admission = new RegistryHintAdmission();
            long now = DateTime.UtcNow.ToFileTimeUtc();
            Assert.True(admission.Admit(123, now));
            for (int i = 0; i < 10000; i++) Assert.False(admission.Admit(123, now + i));
            Assert.True(admission.Admit(456, now));
            Assert.True(admission.Admit(123, now + TimeSpan.TicksPerSecond));
            Assert.True(admission.Admit(123, now - 1));
        }
        [Fact]
        public void UnknownExternalPluginIsReviewOnlyWithoutBecomingTrustedAndPlantsStayActionable()
        {
            var external = ModuleIdentity.Evaluate(@"D:\OSHost\taskhostw.exe", @"D:\InstalledTools\overlay.dll", _ => false);
            Assert.False(external.Allowed);
            Assert.True(DllUnloadEngine.IsReviewOnlyIdentity(external));
            var plant = ModuleIdentity.Evaluate(@"D:\InstalledTools\host.exe", @"C:\Windows\Temp\version.dll", _ => false);
            Assert.False(plant.Allowed);
            Assert.False(DllUnloadEngine.IsReviewOnlyIdentity(plant));
            var drop = ModuleIdentity.Evaluate(@"D:\OSHost\taskhostw.exe", @"C:\Users\Alice\AppData\Local\Temp\overlay.dll", _ => false);
            Assert.False(DllUnloadEngine.IsReviewOnlyIdentity(drop));
        }
    }
}
