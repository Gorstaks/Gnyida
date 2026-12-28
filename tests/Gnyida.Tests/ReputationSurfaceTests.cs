using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using Gnyida.Core;
using Xunit;
namespace Gnyida.Tests
{
    /// <summary>
    /// Keeps the Gnyida.Core.dll import table free of the native functions that reputation engines weigh most heavily as
    /// credential-stealer features, where a framework call does the same job, and checks that the framework replacement
    /// behaves like the code it replaced.
    /// </summary>
    public class ReputationSurfaceTests
    {
        private static string CoreSourceRoot()
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            while (dir != null && !File.Exists(Path.Combine(dir.FullName, "version.txt"))) dir = dir.Parent;
            Assert.NotNull(dir);
            return Path.Combine(dir!.FullName, "src", "Gnyida.Core");
        }
        [Fact]
        public void Core_DoesNotImportDpapiDirectly()
        {
            var offenders = Directory.EnumerateFiles(CoreSourceRoot(), "*.cs", SearchOption.AllDirectories)
                .Where(f => !f.Contains(Path.DirectorySeparatorChar + "obj" + Path.DirectorySeparatorChar) &&
                            !f.Contains(Path.DirectorySeparatorChar + "bin" + Path.DirectorySeparatorChar))
                .Where(f => File.ReadAllText(f).Contains("CryptUnprotectData(") || File.ReadAllText(f).Contains("CryptProtectData("))
                .Select(Path.GetFileName)
                .ToList();
            Assert.True(offenders.Count == 0, "Use Dpapi (framework ProtectedData) instead of importing crypt32 directly: " + string.Join(", ", offenders));
        }
        [Theory]
        [InlineData(DataProtectionScope.CurrentUser)]
        [InlineData(DataProtectionScope.LocalMachine)]
        public void Dpapi_RoundTrips(DataProtectionScope scope)
        {
            var secret = Enumerable.Range(0, 200).Select(i => (byte)i).ToArray();
            var blob = Dpapi.TryProtect(secret, scope);
            Assert.NotNull(blob);
            Assert.NotEqual(secret, blob);
            Assert.Equal(secret, Dpapi.TryUnprotect(blob!, scope));
        }
        [Fact]
        public void Dpapi_MachineBlob_IsReadableWithEitherScopeOrderUsedByTheCache()
        {
            // SecureCacheStore reads machine scope first and falls back to user scope for pre-1.6.0 blobs.
            var user = Dpapi.TryProtect(new byte[] { 1, 2, 3 }, DataProtectionScope.CurrentUser)!;
            Assert.Equal(new byte[] { 1, 2, 3 }, Dpapi.TryUnprotect(user, DataProtectionScope.LocalMachine) ?? Dpapi.TryUnprotect(user, DataProtectionScope.CurrentUser));
        }
        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(64)]
        public void Dpapi_InvalidBlob_ReturnsNullAndDoesNotThrow(int length)
        {
            var junk = Enumerable.Repeat((byte)0xAB, length).ToArray();
            Assert.Null(Dpapi.TryUnprotect(junk, DataProtectionScope.LocalMachine));
            Assert.Null(Dpapi.TryUnprotect(junk, DataProtectionScope.CurrentUser));
        }
    }
}
