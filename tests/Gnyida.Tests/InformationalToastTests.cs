using System;
using System.Threading;
using System.Threading.Tasks;
using Gnyida.Core;
using Xunit;

namespace Gnyida.Tests
{
    public sealed class InformationalToastTests
    {
        [Fact]
        public void RepeatedCategoryAndBurstsHaveRollingExpiry()
        {
            var gate = new InformationalToastGate();
            Assert.True(gate.Admit("Registry", TimeSpan.Zero));
            Assert.False(gate.Admit("REGISTRY", TimeSpan.FromMinutes(1)));
            Assert.True(gate.Admit("Service", TimeSpan.FromMinutes(2)));
            Assert.True(gate.Admit("Update", TimeSpan.FromMinutes(3)));
            Assert.False(gate.Admit("Other", TimeSpan.FromMinutes(9)));
            Assert.True(gate.Admit("Other", TimeSpan.FromMinutes(10)));
            Assert.False(gate.Admit("Registry", TimeSpan.FromMinutes(11)));
            Assert.True(gate.Admit("Registry", TimeSpan.FromMinutes(12)));
        }

        [Fact]
        public void ConcurrentArrivalsCannotExceedLimit()
        {
            var gate = new InformationalToastGate();
            int admitted = 0;
            Parallel.For(0, 100, i =>
            {
                if (gate.Admit(i.ToString(), TimeSpan.Zero)) Interlocked.Increment(ref admitted);
            });
            Assert.Equal(3, admitted);
        }
    }
}
