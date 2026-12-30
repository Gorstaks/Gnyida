using Gnyida.Core;
using Microsoft.Extensions.Logging.Abstractions;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Text;
using Xunit;

namespace Gnyida.Tests;

public sealed class YaraUpdatesTests : IDisposable
{
    private readonly DirectoryInfo _root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N")));
    private readonly FakeHttp _http = new();
    private readonly YaraUpdates _updates;

    public YaraUpdatesTests() => _updates = new YaraUpdates(NullLogger<YaraUpdates>.Instance,
        new HttpClient(_http), _root.FullName);

    public void Dispose()
    {
        _updates.Dispose();
        _root.Delete(true);
    }

    private sealed class FakeHttp : HttpMessageHandler
    {
        public int Requests;
        public bool Redirect;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Requests++;
            if (Redirect)
            {
                var response = new HttpResponseMessage(HttpStatusCode.Redirect);
                response.Headers.Location = new Uri("https://example.invalid/engine.zip");
                return Task.FromResult(response);
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("wrong download") });
        }
    }

    [Fact]
    public void RefreshIsDueDailyAndRecoversFromClockRollback()
    {
        var now = DateTime.UtcNow;
        Assert.False(YaraUpdates.Due(now.AddHours(-23), now));
        Assert.True(YaraUpdates.Due(now.AddHours(-24), now));
        Assert.True(YaraUpdates.Due(now.AddMinutes(1), now));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RejectedDownloadPreservesPointersAndDoesNotInstallEngine(bool redirect)
    {
        _http.Redirect = redirect;
        _updates.Publish("Elastic.current", Encoding.ASCII.GetBytes("prior"));
        Assert.False(await _updates.UpdateAsync(true, default));
        Assert.Equal(1, _http.Requests);
        Assert.Equal("prior", File.ReadAllText(Path.Combine(_root.FullName, "Elastic.current")));
        Assert.False(File.Exists(Path.Combine(_root.FullName, "yr.exe")));
        Assert.Equal(ResponseAction.LogOnly, YaraScanner.Action);
        Assert.Equal(DetectionTier.Tier2Indicator, YaraScanner.Tier);
    }

    [Fact]
    public void RepeatedPublicationRetainsDistinctRollbackBundle()
    {
        var first = Encoding.ASCII.GetBytes(new string('A', 64));
        var second = Encoding.ASCII.GetBytes(new string('B', 64));
        _updates.Publish("Forge.current", first);
        _updates.Publish("Forge.current", second);
        _updates.Publish("Forge.current", second);
        Assert.Equal(first, File.ReadAllBytes(Path.Combine(_root.FullName, "Forge.previous")));
        Assert.Equal(second, File.ReadAllBytes(Path.Combine(_root.FullName, "Forge.current")));
        Assert.Empty(_root.GetFiles("*.new"));
    }

    [Fact]
    public void ArchiveExpansionIsBounded()
    {
        using var buffer = new MemoryStream();
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, true))
        using (var file = zip.CreateEntry("sample.yar").Open()) file.Write(new byte[8], 0, 8);
        buffer.Position = 0;
        using var archive = new ZipArchive(buffer);
        var entry = Assert.Single(archive.Entries);
        Assert.Throws<InvalidDataException>(() => YaraUpdates.ReadEntry(entry, 7));
        Assert.Equal(8, YaraUpdates.ReadEntry(entry, 8).Length);
    }

    [Fact]
    public async Task CancelledRefreshDoesNotDownload()
    {
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => _updates.UpdateAsync(false, new CancellationToken(true)));
        Assert.Equal(0, _http.Requests);
    }
}
