using System;
using System.Collections.Generic;
using Gnyida.Core;
using Xunit;

namespace Gnyida.Tests.Monitors
{
    /// <summary>
    /// RemoteInputSourceMonitor reads live registry and session state, so the unit test covers the
    /// enumeration contract: it never throws and only reports ROOT\ or SWD\ device paths.
    /// </summary>
    public class RemoteInputSourceMonitorTests
    {
        [Fact]
        public void EnumerateVirtualInputDevices_DoesNotThrow_AndReturnsOnlySoftwareEnumeratedPaths()
        {
            List<string> devices = RemoteInputSourceMonitor.EnumerateVirtualInputDevices();

            Assert.NotNull(devices);
            foreach (var dev in devices)
                Assert.True(dev.StartsWith("ROOT\\", StringComparison.Ordinal) || dev.StartsWith("SWD\\", StringComparison.Ordinal), dev);
        }
    }
}
