using System;
using System.Threading;
using System.Threading.Tasks;
using System.Collections.Concurrent;
using Gnyida.Core;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Gnyida.Tests
{
    public sealed class UacPolicyGuardTests
    {
        private sealed class Store : IUacPolicyStore
        {
            public readonly ConcurrentDictionary<string, int> Values = new();
            public int Writes;
            public int CompletedReads;
            public EventWaitHandle? Signal;
            public bool Unavailable;
            public IDisposable Watch(EventWaitHandle signal)
            {
                if (Unavailable) throw new UnauthorizedAccessException();
                Signal = signal;
                return new System.IO.MemoryStream();
            }
            public string? Deny;
            public string? Ignore;
            public int? Read(string name)
            {
                if (!Values.TryGetValue(name, out int v)) return null;
                if (name == "EnableLUA" && v == 1) Interlocked.Increment(ref CompletedReads);
                return v;
            }
            public void Write(string name, int value)
            {
                if (name == Deny) throw new UnauthorizedAccessException();
                if (name != Ignore) Values[name] = value;
                Interlocked.Increment(ref Writes);
            }
        }

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(2)]
        [InlineData(3)]
        [InlineData(4)]
        [InlineData(5)]
        [InlineData(99)]
        public void EnforcesAlwaysNotifyRegardlessOfPreviousPolicy(int original)
        {
            var s = new Store();
            s.Values["ConsentPromptBehaviorAdmin"] = original;
            s.Values["EnableLUA"] = 0;
            s.Values["ConsentPromptBehaviorUser"] = 3;
            using var guard = new UacPolicyGuard(s, NullLogger<UacPolicyGuard>.Instance);
            Assert.Equal(0, guard.Reconcile());
            Assert.Equal(2, s.Values["ConsentPromptBehaviorAdmin"]);
            Assert.Equal(1, s.Values["ConsentPromptBehaviorUser"]);
            Assert.Equal(1, s.Values["EnableLUA"]);
            Assert.Equal(1, s.Values["PromptOnSecureDesktop"]);
            Assert.Equal(4, s.Values.Count);
            int writes = s.Writes;
            Assert.Equal(0, guard.Reconcile());
            Assert.Equal(writes, s.Writes);
        }

        [Fact]
        public void EnforcesStandardUserPromptAndRetriesFailedSettingsIndependently()
        {
            var s = new Store { Deny = "EnableLUA", Ignore = "PromptOnSecureDesktop" };
            s.Values["ConsentPromptBehaviorUser"] = 0;
            using var guard = new UacPolicyGuard(s, NullLogger<UacPolicyGuard>.Instance);
            Assert.Equal(2, guard.Reconcile());
            Assert.Equal(2, s.Values["ConsentPromptBehaviorAdmin"]);
            Assert.Equal(1, s.Values["ConsentPromptBehaviorUser"]);
            s.Deny = s.Ignore = null;
            Assert.Equal(0, guard.Reconcile());
            Assert.Equal(1, s.Values["EnableLUA"]);
            Assert.Equal(1, s.Values["PromptOnSecureDesktop"]);
        }

        [Fact]
        public async Task RechecksEachNotificationAndStopsWithoutWaitingForTimeout()
        {
            var s = new Store();
            using var guard = new UacPolicyGuard(s, NullLogger<UacPolicyGuard>.Instance);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await guard.StartAsync(timeout.Token);
            try
            {
                Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref s.CompletedReads) == 1, 3000));
                for (int i = 0; i < 2; i++)
                {
                    var previous = Volatile.Read(ref s.Signal);
                    Assert.NotNull(previous);
                    s.Values["EnableLUA"] = 0;
                    previous!.Set();
                    Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref s.CompletedReads) == 2 + i, 3000));
                    Assert.Equal(1, s.Values["EnableLUA"]);
                    Assert.NotSame(previous, Volatile.Read(ref s.Signal));
                }
            }
            finally { await guard.StopAsync(timeout.Token); }
            Assert.False(timeout.IsCancellationRequested);
        }

        [Fact]
        public async Task WatchFailureDoesNotSkipInitialEnforcement()
        {
            var s = new Store { Unavailable = true };
            using var guard = new UacPolicyGuard(s, NullLogger<UacPolicyGuard>.Instance);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await guard.StartAsync(timeout.Token);
            try { Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref s.CompletedReads) == 1, 3000)); }
            finally { await guard.StopAsync(timeout.Token); }
            Assert.False(timeout.IsCancellationRequested);
        }
    }
}
