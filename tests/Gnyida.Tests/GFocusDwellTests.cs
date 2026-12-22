using System;
using Gnyida.Core;
using Xunit;

namespace Gnyida.Tests;

public class GFocusDwellTests
{
    private readonly GFocusDwell _dwell = new();
    private bool Ready(int ms, int hwnd = 42, int pid = 123, long born = 100, string image = "app",
        long generation = 1, bool exposed = true) =>
        _dwell.Ready(new IntPtr(hwnd), pid, born, image, generation, exposed, TimeSpan.FromMilliseconds(ms));

    [Fact]
    public void FlashCannotAuthorizeAndThresholdIsInclusive()
    {
        Assert.False(Ready(0));
        Assert.False(Ready(1));
        Assert.False(Ready(1500));
        Assert.False(Ready(2999));
        Assert.True(Ready(3000));
    }

    [Theory]
    [InlineData(0, 123, 100, "app", 1, true)]
    [InlineData(99, 123, 100, "app", 1, true)]
    [InlineData(42, 456, 100, "app", 1, true)]
    [InlineData(42, 123, 101, "app", 1, true)]
    [InlineData(42, 123, 100, "different", 1, true)]
    [InlineData(42, 123, 100, "app", 1, false)]
    [InlineData(42, 123, 100, "app", 3, true)]
    public void WindowChangesAndMissedFocusTransitionsResetDwell(int hwnd, int pid, long born,
        string image, long generation, bool exposed)
    {
        Assert.False(Ready(0));
        Assert.False(Ready(1500));
        Assert.False(Ready(3000, hwnd, pid, born, image, generation, exposed));
        Assert.False(Ready(3100));
        Assert.False(Ready(4600));
        Assert.True(Ready(6100));
    }

    [Fact]
    public void LongPauseOrMonitorErrorDoesNotCountAsVisibility()
    {
        Assert.False(Ready(0));
        Assert.False(Ready(30000));
        Assert.False(Ready(31500));
        _dwell.Reset();
        Assert.False(Ready(33000));
        Assert.False(Ready(34500));
        Assert.True(Ready(36000));
        Assert.False(Ready(500));
    }

    [Fact]
    public void VisibleReportsRenewLearningAndExpireAfterLastSample()
    {
        var learning = new FocusLearning();
        for (int ms = 0; ms <= 40000; ms += 500)
        {
            if (Ready(ms, exposed: ms < 15000 || ms >= 20000))
                learning.See(123, 100, "app", TimeSpan.FromMilliseconds(ms));
            Assert.Equal(ms >= 3000, learning.Eligible(123, 100, "app", TimeSpan.FromMilliseconds(ms)));
        }
        Assert.False(learning.Eligible(123, 100, "app", TimeSpan.FromSeconds(70)));
        Assert.False(learning.Seen(123, 101, "app"));
    }

    [Fact]
    public void AdjacentWindowsQualifyIndependently()
    {
        var other = new GFocusDwell();
        for (int ms = 0; ms <= 4500; ms += 750)
        {
            Assert.Equal(ms >= 3000, Ready(ms));
            Assert.Equal(ms >= 4500, other.Ready(new IntPtr(43), 124, 101, "other", 0,
                ms >= 1500, TimeSpan.FromMilliseconds(ms)));
        }
    }
}
