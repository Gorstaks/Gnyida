using Xunit;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Gnyida.Tests
{
    public class WindowsDisallowedCertificatePolicyTests
    {
        [Fact]
        public void IdentityDependsOnCompleteEncodedCertificate()
        {
            byte[] first = { 1, 2, 3, 4 };
            byte[] same = { 1, 2, 3, 4 };
            byte[] different = { 1, 2, 3, 5 };
            Assert.Equal(Gnyida.Core.WindowsDisallowedCertificatePolicy.Identity(first),
                Gnyida.Core.WindowsDisallowedCertificatePolicy.Identity(same));
            Assert.NotEqual(Gnyida.Core.WindowsDisallowedCertificatePolicy.Identity(first),
                Gnyida.Core.WindowsDisallowedCertificatePolicy.Identity(different));
        }

        [Fact]
        public void InMemoryPrivateRootHasNoWindowsProgramMarkers()
        {
            using var rsa = RSA.Create(2048);
            var request = new CertificateRequest("CN=Gnyida test private root", rsa,
                HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using var certificate = request.CreateSelfSigned(System.DateTimeOffset.UtcNow.AddMinutes(-1),
                System.DateTimeOffset.UtcNow.AddDays(1));
            Assert.True(Gnyida.Core.CertSuspicionAnalyzer.HasConfirmedMissingRootMarkers(certificate));
        }
    }
}
