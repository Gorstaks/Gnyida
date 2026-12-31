using Gnyida.Core;
using Gnyida.PolicyHost;
using System.Text;
using System.Text.Json;
using Xunit;

namespace Gnyida.Tests;

public sealed class InternetFilterAuditTests
{
    [Fact]
    public void TcpEvidenceRequiresARealVerifiedRule()
    {
        var filter = new InternetFilterAudit();
        var report = OutboundPolicyAudit.Parse(JsonSerializer.Serialize(new
        {
            Mode = "Audit", Enforcement = false, ReviewId = new string('A', 64),
            Profiles = new[] { "Domain", "Public", "Private" }, Proposed = Array.Empty<string>(),
            Blockers = Array.Empty<string>(), InternetPolicy = new { Active = true,
                Rules = new[] { new { Program = "svchost.exe", Service = "Dnscache", Ports = new[] { 53 }, Peers = new[] { "9.9.9.9" } } } }
        }));
        string Check(int pid, string? service, int port, string ip = "9.9.9.9") =>
            filter.Observe(report, pid, "svchost.exe", true, service, ip, port);
        Assert.Equal("Unknown", Check(0, "Dnscache", 53));
        Assert.Equal("Unknown", Check(99, null, 53));
        Assert.Equal("NoOwnedMatch", Check(99, "Other", 53));
        Assert.Equal("NoOwnedMatch", Check(99, "Dnscache", 443));
        Assert.Equal("NoOwnedMatch", Check(99, "Dnscache", 53, "8.8.8.8"));
        Assert.Equal("OwnedMatch", Check(99, "Dnscache", 53));
        Assert.Equal(1, filter.Snapshot().Matched);
        Assert.Equal(2, filter.Snapshot().Unknown);
        Assert.Equal(3, filter.Snapshot().Unmatched);
    }

    [Theory]
    [InlineData("CONNECT gov.hr.evil.example:443 HTTP/1.1")]
    [InlineData("CONNECT 192.0.2.1:443 HTTP/1.1")]
    [InlineData("CONNECT gov.hr:444 HTTP/1.1")]
    [InlineData("CONNECT gov.hr@evil.example:443 HTTP/1.1")]
    [InlineData("GET https://gov.hr/ HTTP/1.1")]
    public void OnlyExactEmergencyDestinations(string line) => Assert.Null(EmergencyGateway.Destination(line));

    [Fact]
    public void EmergencyChecksRequestedHostAgainstTlsName()
    {
        Assert.Equal("gov.hr", EmergencyGateway.Destination("CONNECT GOV.HR:443 HTTP/1.1"));
        var body = new List<byte>(new byte[34]);
        body.AddRange(new byte[] { 0, 0, 2, 19, 1, 1, 0, 0, 15, 0, 0, 0, 11, 0, 9, 0, 0, 6 });
        body.AddRange(Encoding.ASCII.GetBytes("gov.hr"));
        var greeting = new byte[] { 1, 0, 0, (byte)body.Count }.Concat(body).ToArray();
        Assert.True(EmergencyGateway.Matches(greeting, "gov.hr"));
        Assert.False(EmergencyGateway.Matches(greeting, "www.pbz.hr"));
        for (int i = 0; i < greeting.Length; i++)
            Assert.False(EmergencyGateway.Matches(greeting.Take(i).ToArray(), "gov.hr"));
        greeting[3]++;
        Assert.False(EmergencyGateway.Matches(greeting, "gov.hr"));
    }
}
