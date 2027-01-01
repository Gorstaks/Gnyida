using Gnyida.Core;
using Xunit;

namespace Gnyida.Tests;

// GC.GetTotalMemory measures the entire process, so this test cannot share its window.
[CollectionDefinition("Isolated heap checks", DisableParallelization = true)]
public sealed class IsolatedHeapChecks { }

[Collection("Isolated heap checks")]
public sealed class ProtectionMemoryTests
{
    [Fact]
    public void SustainedAdmissionAndParentEvaluationRemainBounded()
        => CredentialReadTelemetryTests.MeasureAdmissionAndParentEvaluation();
}

public sealed class Protection462Tests
{
    [Theory]
    [InlineData("w3wp.exe", true)]
    [InlineData(@"C:\Apache\httpd.exe", true)]
    [InlineData("NGINX", true)]
    [InlineData("tomcat10.exe", true)]
    [InlineData("node.exe", false)]
    [InlineData("java.exe", false)]
    [InlineData("python.exe", false)]
    [InlineData("w3wp.exe.old", false)]
    public void ServerContextCannotAuthorizeResponse(string parent, bool expected)
    {
        var result = new NetworkFacingParentShellRule().Evaluate(new FusedTelemetryContext
        {
            TriggeringEvent = new ProcessTelemetry { ParentProcessName = parent, ProcessName = "cmd.exe", ProcessId = 987 }
        });
        Assert.Equal(expected, result != null);
        if (result == null) return;
        Assert.Equal(DetectionTier.Tier2Indicator, result.Tier);
        result.AuthorizedResponse = ResponseAction.KillProcessTree;
        ResponsePolicy.EnforceDispatchPolicy(result);
        Assert.Equal(ResponseAction.LogOnly, result.AuthorizedResponse);
    }

    [Fact]
    public void RecoveryOnlyMarksInterruptedChainsAndNeverReplays()
    {
        string dir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
        try
        {
            using var journal = new IncidentJournal(dir);
            var d = new DetectionEvent { RuleName = "test", ProcessId = 456, Tier = DetectionTier.Tier2Indicator,
                AuthorizedResponse = ResponseAction.KillProcess, Metadata = new() { [ResponsePolicy.ChainConfirmedKey] = "true" } };
            Assert.Null(journal.BeginResponse(d));
            d.Tier = DetectionTier.Tier1Behavioral;
            var completed = journal.BeginResponse(d);
            Assert.NotNull(completed);
            journal.SealExecuted(completed!, d.AuthorizedResponse);
            Assert.NotNull(journal.BeginResponse(d));
            Assert.True(Assert.Single(IncidentJournal.RecoverOpenJournals(dir)).WasInterrupted);
            Assert.Empty(IncidentJournal.RecoverOpenJournals(dir));
            Assert.Equal(2, IncidentJournal.LoadSealed(dir).Count);
            Assert.Throws<ArgumentException>(() => journal.Open(new IncidentRecord { IncidentId = @"..\untrusted" }));
        }
        finally { if (Directory.Exists(dir)) Directory.Delete(dir, true); }
    }
}
