using System;
using System.IO;
using System.Linq;
using System.Threading;
using Gnyida.Agent;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Gnyida.Tests
{
    public sealed class DocumentVersionsTests : IDisposable
    {
        private readonly string _root = Path.Combine(Path.GetTempPath(), "Gnyida-" + Guid.NewGuid().ToString("N"));
        private string Source => Path.Combine(_root, "input");
        private string Vault => Path.Combine(_root, "vault");
        private DocumentVersions Worker() => new(NullLogger<DocumentVersions>.Instance, Source, Vault);
        public DocumentVersionsTests()
        {
            Directory.CreateDirectory(Source);
            File.WriteAllText(Path.Combine(Source, "test.txt"), "private test document");
            File.WriteAllText(Path.Combine(Source, "skip.exe"), "ignored");
        }

        [Fact]
        public void DailyCopiesRespectConsentAndRestart()
        {
            using var worker = Worker();
            var now = DateTime.UtcNow;
            worker.RunDue(now, CancellationToken.None);
            Assert.False(Directory.Exists(Vault));
            Assert.True(worker.Queue("enable", null));
            Assert.False(worker.Queue("copy", null));
            worker.RunDue(now, CancellationToken.None);
            using var second = Worker();
            second.RunDue(now.AddHours(1), CancellationToken.None);
            Assert.Single(Directory.GetFiles(Vault, "*.gdoc"));
            second.RunDue(now.AddHours(25), CancellationToken.None);
            Assert.Equal(2, Directory.GetFiles(Vault, "*.gdoc").Length);
            Assert.True(second.Queue("disable", null));
            second.RunDue(now.AddDays(3), CancellationToken.None);
            Assert.Equal(2, Directory.GetFiles(Vault, "*.gdoc").Length);
        }

        [Fact]
        public void RestoresOnlyToNewFolderAndRefusesTruncation()
        {
            using var worker = Worker();
            Assert.False(worker.Queue("recover", @"..\outside"));
            Assert.True(worker.Queue("copy", null));
            worker.RunDue(DateTime.UtcNow, CancellationToken.None);
            var file = Directory.GetFiles(Vault, "*.gdoc").Single();
            var id = Path.GetFileNameWithoutExtension(file);
            File.WriteAllText(Path.Combine(Source, "test.txt"), "changed");
            Assert.True(worker.Queue("recover", id));
            worker.RunDue(DateTime.UtcNow, CancellationToken.None);
            var folder = Directory.GetDirectories(Vault).Single();
            Assert.Equal("private test document", File.ReadAllText(Directory.GetFiles(folder).Single()));
            Assert.Equal("changed", File.ReadAllText(Path.Combine(Source, "test.txt")));
            using (var stream = File.OpenWrite(file)) stream.SetLength(stream.Length - 10);
            Assert.True(worker.Queue("recover", id));
            Assert.ThrowsAny<Exception>(() => worker.RunDue(DateTime.UtcNow, CancellationToken.None));
            Assert.Single(Directory.GetDirectories(Vault));
        }

        [Fact]
        public void FullVaultRetainsEveryPriorVersion()
        {
            using var worker = Worker();
            for (int i = 0; i < 7; i++)
            {
                Assert.True(worker.Queue("copy", null));
                worker.RunDue(DateTime.UtcNow, CancellationToken.None);
            }
            var before = Directory.GetFiles(Vault, "*.gdoc").OrderBy(p => p).ToArray();
            Assert.Equal(7, before.Length);
            Assert.True(worker.Queue("copy", null));
            worker.RunDue(DateTime.UtcNow, CancellationToken.None);
            Assert.Equal(before, Directory.GetFiles(Vault, "*.gdoc").OrderBy(p => p).ToArray());
        }

        public void Dispose() => Directory.Delete(_root, true);
    }
}
