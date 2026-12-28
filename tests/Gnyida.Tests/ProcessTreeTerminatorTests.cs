using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using Xunit;
using Gnyida.Core;

namespace Gnyida.Tests
{
    public class ProcessTreeTerminatorTests
    {
        private sealed class Target : IProcessTreeTarget
        {
            public int ProcessId { get; set; }
            public long CreationTime { get; set; }
            public bool CanTerminate { get; set; } = true;
            public bool HasExited { get; set; }
            public bool Fails { get; set; }
            public bool Disposed { get; private set; }
            public int Attempts { get; private set; }
            public Action? OnTerminate { get; set; }
            public bool TerminateAndWait(int timeoutMilliseconds)
            {
                Attempts++;
                OnTerminate?.Invoke();
                return HasExited = !Fails;
            }
            public void Dispose() => Disposed = true;
        }

        private sealed class Operations : IProcessTreeOperations
        {
            public readonly Dictionary<int, Target> Targets = new();
            public readonly List<ProcessTreeEntry> Entries = new();
            public readonly Dictionary<int, Exception> OpenThrows = new();
            public readonly Dictionary<int, long> QueryTimes = new();
            public readonly Dictionary<int, Exception> QueryThrows = new();
            public long QueryCreationTime(int pid)
            {
                if (QueryThrows.TryGetValue(pid, out var error)) throw error;
                if (QueryTimes.TryGetValue(pid, out long created)) return created;
                if (Targets.TryGetValue(pid, out var target)) return target.CreationTime;
                throw new InvalidOperationException("Creation time unavailable");
            }
            public Action? OnSnapshot { get; set; }
            public IReadOnlyList<ProcessTreeEntry> Snapshot() { OnSnapshot?.Invoke(); return Entries.ToArray(); }
            public IProcessTreeTarget? Open(int pid)
            {
                if (OpenThrows.TryGetValue(pid, out var ex)) throw ex;
                return Targets.TryGetValue(pid, out var t) ? t : null;
            }
            public Target Add(int pid, int parent, long created)
            {
                var t = new Target { ProcessId = pid, CreationTime = created };
                Targets.Add(pid, t);
                Entries.Add(new ProcessTreeEntry(pid, parent));
                return t;
            }
        }

        [Fact]
        public async System.Threading.Tasks.Task SimulatedInjectorAndHostWithRealInertDllQuarantine()
        {
            var ops = new Operations();
            var injector = ops.Add(500001, 0, 100);
            var host = ops.Add(500002, injector.ProcessId, 120);
            var detection = new DetectionEvent { ProcessId = injector.ProcessId, Timestamp = DateTime.UtcNow };
            var root = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "GnyidaFixture_" + Guid.NewGuid());
            System.IO.Directory.CreateDirectory(root);
            try
            {
                var manager = new QuarantineManager(System.IO.Path.Combine(root, "vault"));
                var path = System.IO.Path.Combine(root, "fixture.dll");
                var bytes = Guid.NewGuid().ToByteArray();
                System.IO.File.WriteAllBytes(path, bytes);
                var vault = await manager.QuarantineFileAtomicAsync(path, forceQuarantineSigned: true);
                Assert.True(System.IO.File.Exists(vault));
                Assert.False(System.IO.File.Exists(path));
                var result = AdvancedResponseEngine.ContainInjector(detection, host.ProcessId, ops);
                Assert.Contains(injector.ProcessId, result.ExitedProcessIds);
                Assert.False(host.HasExited);
                Assert.Equal(0, host.Attempts);
                var recovered = System.IO.Path.Combine(root, "recovered.bin");
                await manager.RestoreAsync(vault!, recovered);
                Assert.Equal(bytes, System.IO.File.ReadAllBytes(recovered));
            }
            finally { System.IO.Directory.Delete(root, true); }
        }

        [Fact]
        public void InjectorResponseRejectsReusedPidAndProtectsHost()
        {
            var ops = new Operations();
            var injector = ops.Add(500001, 0, 100);
            var host = ops.Add(500002, injector.ProcessId, 120);
            var ev = new DetectionEvent { ProcessId = injector.ProcessId, Timestamp = DateTime.FromFileTimeUtc(90) };
            AdvancedResponseEngine.ContainInjector(ev, host.ProcessId, ops);
            Assert.Equal(0, injector.Attempts);
            ev.Timestamp = DateTime.FromFileTimeUtc(150);
            AdvancedResponseEngine.ContainInjector(ev, injector.ProcessId, ops);
            Assert.Equal(0, injector.Attempts);
            AdvancedResponseEngine.ContainInjector(ev, host.ProcessId, ops);
            Assert.Equal(1, injector.Attempts);
            Assert.Equal(0, host.Attempts);
        }

        [Fact]
        public void PreservesDllHostAndItsChildren()
        {
            var ops = new Operations();
            var root = ops.Add(500001, 0, 10);
            var host = ops.Add(500002, root.ProcessId, 20);
            var child = ops.Add(500003, host.ProcessId, 30);
            var tree = new ProcessTreeTerminator(ops);
            tree.Terminate(root.ProcessId, preservePid: host.ProcessId);
            tree.Terminate(host.ProcessId, preservePid: host.ProcessId);
            Assert.Equal(0, host.Attempts);
            Assert.Equal(0, child.Attempts);
            Assert.Equal(1, root.Attempts);
        }

        [Fact]
        public void TerminatesChildrenAndGrandchildren_LeavesUnrelatedProcessAlone()
        {
            var ops = new Operations();
            var root = ops.Add(500001, 0, 10);
            var child = ops.Add(500002, root.ProcessId, 20);
            var grandchild = ops.Add(500003, child.ProcessId, 30);
            var unrelated = ops.Add(500004, 0, 5);
            var result = new ProcessTreeTerminator(ops).Terminate(root.ProcessId);
            Assert.True(result.Success);
            Assert.Equal(new[] { root.ProcessId, child.ProcessId, grandchild.ProcessId }.OrderBy(p => p),
                result.ExitedProcessIds.OrderBy(p => p));
            Assert.Equal(0, unrelated.Attempts);
            Assert.All(new[] { root, child, grandchild }, t => Assert.True(t.Disposed));
        }

        [Fact]
        public void RefusesProtectedDescendant_ReportsIncompleteContainment()
        {
            var ops = new Operations();
            ops.Add(500001, 0, 10);
            var child = ops.Add(500002, 500001, 20);
            child.CanTerminate = false;
            var result = new ProcessTreeTerminator(ops).Terminate(500001);
            Assert.True(result.RootExited);
            Assert.False(result.Success);
            Assert.Contains(child.ProcessId, result.RefusedProcessIds);
            Assert.Equal(0, child.Attempts);
        }

        [Fact]
        public void DoesNotAttachOlderProcessToReusedParentPid()
        {
            var ops = new Operations();
            ops.Add(500001, 0, 100);
            var older = ops.Add(500002, 500001, 50);
            var result = new ProcessTreeTerminator(ops).Terminate(500001);
            Assert.True(result.Success);
            Assert.Equal(0, older.Attempts);
            Assert.True(older.Disposed);
        }

        [Fact]
        public void UnopenableDescendantDoesNotPreventRootKillButTreeRemainsIncomplete()
        {
            // An incidental descendant (e.g. a PID-reused slot now held by a protected process,
            // or a child racing its own exit) can make OpenProcess report ERROR_ACCESS_DENIED.
            // That must skip the descendant, not abort the whole containment: the authorized root
            // and every openable descendant are still terminated, while the unknown child is reported.
            var ops = new Operations();
            var root = ops.Add(500001, 0, 10);
            var child = ops.Add(500002, root.ProcessId, 20);
            // A snapshot entry whose Open throws access-denied; it is never added to Targets.
            ops.Entries.Add(new ProcessTreeEntry(500003, child.ProcessId));
            ops.OpenThrows[500003] = new System.ComponentModel.Win32Exception(5, "Access is denied");
            var result = new ProcessTreeTerminator(ops).Terminate(root.ProcessId);
            Assert.False(result.Success,
                $"{result.Error}; rootExited={result.RootExited}; discoveryComplete={result.DiscoveryComplete}");
            Assert.False(result.DiscoveryComplete);
            Assert.True(result.RootExited);
            Assert.Equal(new[] { root.ProcessId, child.ProcessId }.OrderBy(p => p),
                result.ExitedProcessIds.OrderBy(p => p));
            Assert.DoesNotContain(500003, result.FailedProcessIds);
            Assert.Contains(500003, result.RefusedProcessIds);
        }

        [Fact]
        public void DeniedOlderProcessWithStaleParentPidIsNotADescendant()
        {
            var ops = new Operations();
            var root = ops.Add(500001, 0, 100);
            var child = ops.Add(500002, root.ProcessId, 110);
            ops.Entries.Add(new ProcessTreeEntry(500003, root.ProcessId));
            ops.OpenThrows[500003] = new System.ComponentModel.Win32Exception(5);
            ops.QueryTimes[500003] = 50;
            var result = new ProcessTreeTerminator(ops).Terminate(root.ProcessId);
            Assert.True(result.Success, result.Error);
            Assert.Contains(child.ProcessId, result.ExitedProcessIds);
            Assert.DoesNotContain(500003, result.ExitedProcessIds);
            Assert.DoesNotContain(500003, result.RefusedProcessIds);
        }

        [Theory]
        [InlineData(0)]
        [InlineData(100)]
        [InlineData(110)]
        public void DeniedPossibleDescendantCannotBecomeVerifiedContainment(long created)
        {
            var ops = new Operations();
            var root = ops.Add(500001, 0, 100);
            ops.Entries.Add(new ProcessTreeEntry(500002, root.ProcessId));
            ops.OpenThrows[500002] = new System.ComponentModel.Win32Exception(5);
            ops.QueryTimes[500002] = created;
            var result = new ProcessTreeTerminator(ops).Terminate(root.ProcessId);
            Assert.True(result.RootExited);
            Assert.False(result.Success);
            Assert.False(result.DiscoveryComplete);
            Assert.Contains(500002, result.RefusedProcessIds);
        }

        [Fact]
        public void DeniedIdentityQueryCannotHideUnknownDescendant()
        {
            var ops = new Operations();
            var root = ops.Add(500001, 0, 100);
            ops.Entries.Add(new ProcessTreeEntry(500002, root.ProcessId));
            ops.OpenThrows[500002] = new System.ComponentModel.Win32Exception(5);
            ops.QueryThrows[500002] = new System.ComponentModel.Win32Exception(5);
            var result = new ProcessTreeTerminator(ops).Terminate(root.ProcessId);
            Assert.True(result.RootExited);
            Assert.False(result.Success);
            Assert.Contains(500002, result.RefusedProcessIds);
        }

        [Fact]
        public void RefusesRootWhenExpectedProcessGenerationDiffers()
        {
            var ops = new Operations();
            var root = ops.Add(500001, 0, 100);
            var result = new ProcessTreeTerminator(ops).Terminate(root.ProcessId, expectedCreationTime: 50);
            Assert.False(result.Success);
            Assert.Equal(0, root.Attempts);
            Assert.Contains(root.ProcessId, result.RefusedProcessIds);
        }

        [Fact]
        public void FailedChildTerminationCannotReportSuccessfulTreeContainment()
        {
            var ops = new Operations();
            ops.Add(500001, 0, 10);
            var child = ops.Add(500002, 500001, 20);
            child.Fails = true;
            var result = new ProcessTreeTerminator(ops).Terminate(500001);
            Assert.False(result.Success);
            Assert.Contains(child.ProcessId, result.FailedProcessIds);
        }

        [Fact]
        public void RescansForDescendantSpawnedDuringTermination()
        {
            var ops = new Operations();
            var root = ops.Add(500001, 0, 10);
            root.OnTerminate = () => ops.Add(500002, root.ProcessId, 20);
            var result = new ProcessTreeTerminator(ops).Terminate(root.ProcessId);
            Assert.True(result.Success);
            Assert.Contains(500002, result.ExitedProcessIds);
        }

        [Fact]
        public void SnapshotFailureDoesNotBecomeSuccess_AndDisposesHandles()
        {
            var ops = new Operations();
            var root = ops.Add(500001, 0, 10);
            ops.OnSnapshot = () => throw new InvalidOperationException("snapshot unavailable");
            var result = new ProcessTreeTerminator(ops).Terminate(root.ProcessId);
            Assert.False(result.Success);
            Assert.False(result.DiscoveryComplete);
            Assert.Equal("snapshot unavailable", result.Error);
            Assert.True(root.Disposed);
        }

        [Fact]
        public void RepeatedSpawningIsBounded_AndReportedAsIncomplete()
        {
            var ops = new Operations();
            var root = ops.Add(500001, 0, 10);
            int nextPid = 500002;
            ops.OnSnapshot = () => ops.Add(nextPid++, root.ProcessId, 20);
            var result = new ProcessTreeTerminator(ops).Terminate(root.ProcessId);
            Assert.False(result.Success);
            Assert.False(result.DiscoveryComplete);
            Assert.Equal(500006, nextPid);
        }

        [Fact]
        public void MissingRootCannotVerifyFormerDescendants()
        {
            var result = new ProcessTreeTerminator(new Operations()).Terminate(500001);
            Assert.True(result.RootExited);
            Assert.False(result.Success);
        }

        [Fact]
        public void CancellationReleasesOpenedProcessHandles()
        {
            var ops = new Operations();
            var root = ops.Add(500001, 0, 10);
            using var cancellation = new CancellationTokenSource();
            ops.OnSnapshot = cancellation.Cancel;
            Assert.Throws<OperationCanceledException>(() =>
                new ProcessTreeTerminator(ops).Terminate(root.ProcessId, cancellationToken: cancellation.Token));
            Assert.True(root.Disposed);
            Assert.Equal(0, root.Attempts);
        }
    }
}
