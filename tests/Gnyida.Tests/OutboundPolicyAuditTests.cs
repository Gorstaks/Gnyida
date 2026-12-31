using System;
using System.IO;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Gnyida.Core;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Gnyida.Tests
{
    public sealed class OutboundPolicyAuditTests
    {
        private sealed class Fixture : IWindowsFirewallPolicyBridge
        {
            public bool Unavailable;
            public string? Operation;
            public Task<string> RunAsync(string operation, CancellationToken ct, string? store = null, string? ruleName = null)
            {
                Operation = operation;
                if (Unavailable) throw new IOException("Fixture unavailable");
                return Task.FromResult(Summary(false, Array.Empty<string>()));
            }
        }

        private static string Summary(bool enforcement, string[] blockers) =>
            JsonSerializer.Serialize(new
            {
                Mode = "Audit", Enforcement = enforcement, ReviewId = new string('A', 64),
                Profiles = new[] { "Domain", "Private", "Public" }, Proposed = Array.Empty<string>(), Blockers = blockers
            });

        [Fact]
        public void AWriteClaimIsNeverAcceptedAsAnAudit()
        {
            Assert.Throws<JsonException>(() => OutboundPolicyAudit.Parse(Summary(true, Array.Empty<string>())));
            var result = OutboundPolicyAudit.Parse(Summary(false, new[] { "Unknown peer" }));
            Assert.Equal("NeedsReview", result.Status);
            Assert.False(result.Enforcement);
        }

        [Fact]
        public async Task SilentAuditDeduplicatesAndClearsObsoleteEvidence()
        {
            var dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "OutboundAudit-" + Guid.NewGuid().ToString("N")));
            try
            {
                var file = Path.Combine(dir.FullName, "events.jsonl");
                await using (var journal = new JsonlEventLogger(file))
                {
                    var host = new Fixture();
                    var audit = new OutboundPolicyAudit(host, NullLogger<OutboundPolicyAudit>.Instance, journal);
                    Assert.Equal("Pending", audit.Snapshot.Status);
                    await audit.RefreshAsync(CancellationToken.None);
                    await audit.RefreshAsync(CancellationToken.None);
                    Assert.Equal("OutboundAudit", host.Operation);
                    Assert.Equal("Preview", audit.Snapshot.Status);
                    Assert.NotNull(audit.Snapshot.Report);
                    host.Unavailable = true;
                    await audit.RefreshAsync(CancellationToken.None);
                    Assert.Equal("Unavailable", audit.Snapshot.Status);
                    Assert.Null(audit.Snapshot.Report);
                    await Assert.ThrowsAnyAsync<OperationCanceledException>(() => audit.RefreshAsync(new CancellationToken(true)));
                }
                var lines = File.ReadAllLines(file);
                Assert.Equal(2, lines.Length);
                Assert.All(lines, line => Assert.Contains("outbound_policy_audit", line));
            }
            finally { dir.Delete(true); }
        }
    }
}
