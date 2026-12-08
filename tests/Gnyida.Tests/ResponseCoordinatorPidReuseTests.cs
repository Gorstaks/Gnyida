using System;
using System.IO;
using System.Threading.Tasks;
using Gnyida.Core;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Gnyida.Tests;

/// <summary>
/// The 30-second deduplication window must suppress a repeated action on the SAME process only.
/// Windows reuses PIDs: a new process that inherits a responded-to PID gets its own response.
/// </summary>
[Collection("ResponsePolicy")] // drives the response pipeline, which shares static ResponsePolicy state
public sealed class ResponseCoordinatorPidReuseTests : IDisposable
{
    private const int Pid = 4242;
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "gnyida_pidreuse_" + Guid.NewGuid().ToString("N"));
    private long _currentCreation = 1000;
    private int _executions;

    public ResponseCoordinatorPidReuseTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private ResponseCoordinator Create()
    {
        var eventLogger = new JsonlEventLogger(Path.Combine(_dir, "events.jsonl"));
        var incidents = new IncidentManager(new ProcessAncestryCache(_ => null, refresh: false), eventLogger, NullLogger<IncidentManager>.Instance);
        return new ResponseCoordinator(
            detection =>
            {
                _executions++;
                var r = new ResponseExecutionResult
                {
                    ProcessId = detection.ProcessId,
                    ProcessName = detection.ProcessName,
                    RequestedAction = detection.AuthorizedResponse.ToString(),
                    EffectiveAction = detection.AuthorizedResponse.ToString(),
                    CompletedAt = DateTimeOffset.UtcNow,
                    Reason = "fixture",
                };
                r.Add("ProcessTree", detection.ProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture), ResponseExecutionStatus.Verified, "exited");
                return Task.FromResult(r);
            },
            incidents,
            new ContextBus(NullLogger<ContextBus>.Instance),
            eventLogger,
            NullLogger<ResponseCoordinator>.Instance,
            _ => _currentCreation);
    }

    private static DetectionEvent Kill() => new()
    {
        RuleName = "fixture",
        ProcessId = Pid,
        ProcessName = "payload.exe",
        Tier = DetectionTier.Tier1Behavioral,
        AuthorizedResponse = ResponseAction.KillProcessTree,
        Confidence = 0.99,
    };

    [Fact]
    public async Task SameProcessIsDeduplicated()
    {
        using var c = Create();
        var first = await c.ExecuteResponseAsync(Kill());
        Assert.Equal(ResponseOutcome.Verified, first.Outcome);
        var second = await c.ExecuteResponseAsync(Kill());
        Assert.Equal(ResponseOutcome.Deduplicated, second.Outcome);
        Assert.Equal(1, _executions);
    }

    [Fact]
    public async Task ReusedPidIsNotDeduplicated()
    {
        using var c = Create();
        Assert.Equal(ResponseOutcome.Verified, (await c.ExecuteResponseAsync(Kill())).Outcome);
        _currentCreation = 2000; // process A exited; Windows gave its PID to process B
        var second = await c.ExecuteResponseAsync(Kill());
        Assert.NotEqual(ResponseOutcome.Deduplicated, second.Outcome);
        Assert.Equal(2, _executions);
    }

    [Fact]
    public async Task ExitedTargetStaysDeduplicated()
    {
        using var c = Create();
        Assert.Equal(ResponseOutcome.Verified, (await c.ExecuteResponseAsync(Kill())).Outcome);
        _currentCreation = 0; // PID no longer names a readable process
        Assert.Equal(ResponseOutcome.Deduplicated, (await c.ExecuteResponseAsync(Kill())).Outcome);
        Assert.Equal(1, _executions);
    }

    [Fact]
    public async Task UnknownTargetIdentityStillDetectsProcessCreatedAfterResponse()
    {
        _currentCreation = 0; // identity unreadable when the first response ran
        using var c = Create();
        Assert.Equal(ResponseOutcome.Verified, (await c.ExecuteResponseAsync(Kill())).Outcome);
        _currentCreation = DateTime.UtcNow.AddSeconds(5).ToFileTimeUtc(); // new process created afterwards
        Assert.NotEqual(ResponseOutcome.Deduplicated, (await c.ExecuteResponseAsync(Kill())).Outcome);
        Assert.Equal(2, _executions);
    }
}
