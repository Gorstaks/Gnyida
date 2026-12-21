using Gnyida.Core;
using Xunit;

namespace Gnyida.Tests;

public class GFocusTests
{
    [Theory]
    [InlineData("TCP", "ESTABLISHED", 2, "Chrome", true, true)]
    [InlineData("TCP", "ESTABLISHED", 2, "msedgewebview2", true, true)]
    [InlineData("TCP", "ESTABLISHED", 2, "chrome-helper", true, false)]
    [InlineData("TCP", "ESTABLISHED", 2, "backup", false, true)]
    [InlineData("TCP", "ESTABLISHED", 1, "chrome", false, false)]
    [InlineData("TCP", "ESTABLISHED", -1, "", false, false)]
    [InlineData("TCP", "LISTENING", 2, "chrome", false, false)]
    [InlineData("UDP", "ESTABLISHED", 2, "chrome", true, false)]
    public void Filter(string protocol, string state, int session, string name, bool browsers, bool expected)
    {
        var row = new ConnectionRow(protocol, 11, "[::1]", 3000, "[::2]", 443, state);
        Assert.Equal(expected, GFocusSnapshot.Include(row, 2, session, name, browsers));
    }
}
