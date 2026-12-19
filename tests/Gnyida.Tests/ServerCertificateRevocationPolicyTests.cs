using Xunit;

namespace Gnyida.Tests
{
    public class ServerCertificateRevocationPolicyTests
    {
        [Fact]
        public void UsesMachineScopedWinInetPolicy()
        {
            var policy = Gnyida.Core.HardeningModule.ServerCertificateRevocationPolicy;
            Assert.Equal(@"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings", policy.Key);
            Assert.Equal("CertificateRevocation", policy.Name);
            Assert.Equal(1, policy.Value);
        }
    }
}
