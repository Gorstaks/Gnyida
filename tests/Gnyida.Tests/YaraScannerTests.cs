using Gnyida.Core;
using Microsoft.Extensions.Logging.Abstractions;
using System.Text.Json;
using Xunit;

namespace Gnyida.Tests;

public sealed class YaraScannerTests
{
    [Fact]
    public void MatchIsOnlyAnIndicator()
    {
        const string path = @"C:\sample.exe";
        var record = JsonSerializer.Serialize(new { path, rules = new[] { new { identifier = "Sample" } } });
        Assert.Equal("Sample", Assert.Single(YaraScanner.Parse(record, path)));
        Assert.Equal(DetectionTier.Tier2Indicator, YaraScanner.Tier);
        Assert.Equal(ResponseAction.LogOnly, YaraScanner.Action);
        Assert.Empty(YaraScanner.Parse("", path));
        Assert.Throws<InvalidDataException>(() => YaraScanner.Parse(record, path + ".other"));
        Assert.Throws<InvalidDataException>(() => YaraScanner.Parse(record.Replace("Sample", "Bad name"), path));
        Assert.ThrowsAny<JsonException>(() => YaraScanner.Parse("!", path));
    }

    [Theory]
    [InlineData(@"\\server\share\a.exe")]
    [InlineData(@"C:\a.exe:other")]
    [InlineData(@"C:\a"" --help")]
    [InlineData(@"C:\*.exe")]
    [InlineData(@"C:\")]
    public void RejectsNonFileArguments(string path) => Assert.False(YaraScanner.Eligible(path));

    [Fact]
    public async Task SelectionRequiresProbeAndFallsBackWithoutChangingAction()
    {
        var scanner = new YaraScanner(NullLogger<YaraScanner>.Instance);
        var dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N")));
        try
        {
            var old = new string('A', 64);
            var forge = new string('B', 64);
            File.WriteAllText(Path.Combine(dir.FullName, "Elastic.current"), new string('C', 64));
            File.WriteAllText(Path.Combine(dir.FullName, "Elastic.previous"), old);
            File.WriteAllText(Path.Combine(dir.FullName, "Forge.current"), forge);
            Task<string[]> Verify(string id, string path, CancellationToken ct) =>
                Task.FromResult(new[] { id == old || id == forge ? "GnyidaCompatibilityProbe" : "Lookalike" });
            Assert.Equal(old, await scanner.SelectAsync(dir.FullName, false, Verify, default));
            Assert.Equal(forge, await scanner.SelectAsync(dir.FullName, true, Verify, default));
            Assert.Null(await scanner.SelectAsync(dir.FullName, true, (_, _, _) => throw new InvalidDataException(), default));
            Assert.Equal(ResponseAction.LogOnly, YaraScanner.Action);
        }
        finally { dir.Delete(true); scanner.Dispose(); }
    }
}
