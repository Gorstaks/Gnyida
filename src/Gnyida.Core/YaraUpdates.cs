using System.Diagnostics;
using System.IO.Compression;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core;

// Setup and the service use the same validation and publication path. No scripts or user session.
public sealed class YaraUpdates : BackgroundService
{
    internal static string Root => Path.Combine(AppContext.BaseDirectory, "Yara");
    internal static bool Installed => File.Exists(Path.Combine(Root, "YARA.md"));
    private const string EngineUrl = "https://github.com/VirusTotal/yara-x/releases/download/v1.25.0/yara-x-v1.25.0-x86_64-pc-windows-msvc.zip";
    private const string ArchiveHash = "9798C3BCB81652DF005F00B9B72E92732C998E925A2973DBD2558AD6F5CCC0EA";
    private const string ElasticApi = "https://api.github.com/repos/elastic/protections-artifacts";
    private const int MiB = 1024 * 1024;
    private readonly ILogger<YaraUpdates> _log;
    private readonly HttpClient _client;
    private readonly string _root;

    public YaraUpdates(ILogger<YaraUpdates> log, HttpClient client) : this(log, client, Root) { }

    internal YaraUpdates(ILogger<YaraUpdates> log, HttpClient client, string root)
    {
        _log = log;
        _client = client;
        _root = root;
    }

    public override void Dispose()
    {
        base.Dispose();
        _client.Dispose();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!Installed) return;
        _log.LogInformation("YARA-X daily updates enabled for Elastic and Forge");
        await Task.Delay(TimeSpan.FromMinutes(1), stoppingToken).ConfigureAwait(false);
        while (!stoppingToken.IsCancellationRequested)
        {
            bool complete = await UpdateAsync(false, stoppingToken).ConfigureAwait(false);
            await Task.Delay(TimeSpan.FromHours(complete ? 1 : 0.5), stoppingToken).ConfigureAwait(false);
        }
    }

    internal static bool Due(DateTime last, DateTime now) => last > now || now - last >= TimeSpan.FromDays(1);

    public async Task<bool> UpdateAsync(bool setup, CancellationToken ct)
    {
        try
        {
            ct.ThrowIfCancellationRequested();
            if ((File.GetAttributes(_root) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Unexpected YARA directory redirection");
            using var lease = File.Open(Path.Combine(_root, "update.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            var engine = Path.Combine(_root, "yr.exe");
            if (!Matches(engine, YaraScanner.EngineHash))
            {
                using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
                limit.CancelAfter(TimeSpan.FromSeconds(35));
                var bytes = await DownloadAsync(EngineUrl, 64 * MiB, limit.Token).ConfigureAwait(false);
                CheckHash(bytes, ArchiveHash);
                using var zip = new ZipArchive(new MemoryStream(bytes));
                var entry = zip.GetEntry("yr.exe") ?? throw new InvalidDataException("Missing YARA-X executable");
                var image = ReadEntry(entry, 128 * MiB);
                CheckHash(image, YaraScanner.EngineHash);
                Publish("yr.exe", image);
            }
            using var locked = YaraScanner.Verified(engine, YaraScanner.EngineHash);
            var complete = true;
            foreach (var source in new[] { "Elastic", "Forge" })
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    if (!setup && Fresh(source)) continue;
                    using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    limit.CancelAfter(TimeSpan.FromSeconds(45));
                    await BuildAsync(source, engine, limit.Token).ConfigureAwait(false);
                    _log.LogInformation("YARA-X {Source} update verified", source);
                }
                catch (Exception ex) when (!ct.IsCancellationRequested)
                {
                    complete = false;
                    _log.LogWarning(ex, "YARA-X {Source} update failed, retaining prior bundle", source);
                }
            }
            RetireUnused();
            return complete;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            _log.LogWarning(ex, "YARA-X provisioning incomplete");
            return false;
        }
    }

    private bool Fresh(string source)
    {
        string pointer = Path.Combine(_root, source + ".current");
        if (!File.Exists(pointer) || Due(File.GetLastWriteTimeUtc(pointer), DateTime.UtcNow)) return false;
        string digest = File.ReadAllText(pointer);
        return ValidDigest(digest) && Matches(Path.Combine(_root, digest + ".yarc"), digest)
            && File.Exists(Path.Combine(_root, "probe.txt"));
    }

    private static bool ValidDigest(string id) => Regex.IsMatch(id, @"\A[A-F0-9]{64}\z");

    private void RetireUnused()
    {
        var keep = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var source in new[] { "Forge", "Elastic" })
        foreach (var suffix in new[] { ".current", ".previous" })
        {
            var path = Path.Combine(_root, source + suffix);
            if (File.Exists(path)) keep.Add(File.ReadAllText(path));
        }
        foreach (var file in new DirectoryInfo(_root).EnumerateFiles("*.yarc"))
        {
            var id = Path.GetFileNameWithoutExtension(file.Name);
            if (ValidDigest(id) && !keep.Contains(id) && file.LastWriteTimeUtc < DateTime.UtcNow.AddDays(-2)
                && (file.Attributes & FileAttributes.ReparsePoint) == 0) file.Delete();
        }
    }

    private static bool Matches(string path, string digest)
    {
        if (!File.Exists(path)) return false;
        using var sha = SHA256.Create();
        using var file = File.OpenRead(path);
        return file.Length <= 256 * MiB && Hex(sha.ComputeHash(file)) == digest;
    }

    private static string Hex(byte[] value) => BitConverter.ToString(value).Replace("-", "");

    internal static void CheckHash(byte[] bytes, string digest)
    {
        using var sha = SHA256.Create();
        if (Hex(sha.ComputeHash(bytes)) != digest) throw new InvalidDataException("YARA download checksum mismatch");
    }

    internal void Publish(string name, byte[] bytes)
    {
        string target = Path.Combine(_root, name);
        string staged = Path.Combine(_root, Guid.NewGuid().ToString("N") + ".new");
        try
        {
            File.WriteAllBytes(staged, bytes);
            if (!File.Exists(target)) File.Move(staged, target);
            else
            {
                bool pointer = name.EndsWith(".current", StringComparison.Ordinal);
                if (pointer && File.ReadAllText(target) == Encoding.ASCII.GetString(bytes))
                {
                    File.SetLastWriteTimeUtc(target, DateTime.UtcNow);
                    return;
                }
                File.Replace(staged, target, pointer ? Path.ChangeExtension(target, "previous") : null);
            }
        }
        finally { if (File.Exists(staged)) File.Delete(staged); }
    }

    private async Task<byte[]> DownloadAsync(string url, int cap, CancellationToken ct)
    {
        for (int hop = 0; hop < 4; hop++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.UserAgent.ParseAdd("Gnyida-YaraUpdater/1.0");
            using var response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if ((int)response.StatusCode >= 300 && (int)response.StatusCode < 400)
            {
                var next = response.Headers.Location;
                if (next == null || !next.IsAbsoluteUri || next.Scheme != "https" || !next.IsDefaultPort ||
                    (next.Host != "release-assets.githubusercontent.com" && next.Host != "github.com"))
                    throw new InvalidDataException("Unexpected YARA redirect");
                url = next.AbsoluteUri;
                continue;
            }
            response.EnsureSuccessStatusCode();
            if (response.Content.Headers.ContentLength > cap) throw new InvalidDataException("YARA download too large");
            using var input = await response.Content.ReadAsStreamAsync().ConfigureAwait(false);
            using var cancel = ct.Register(input.Dispose);
            using var output = new MemoryStream();
            var buffer = new byte[81920];
            int count;
            while ((count = await input.ReadAsync(buffer, 0, buffer.Length, ct).ConfigureAwait(false)) != 0)
            {
                if (output.Length + count > cap) throw new InvalidDataException("YARA download exceeds limit");
                output.Write(buffer, 0, count);
            }
            ct.ThrowIfCancellationRequested();
            return output.ToArray();
        }
        throw new InvalidDataException("Too many YARA redirects");
    }

    internal static byte[] ReadEntry(ZipArchiveEntry entry, int remaining)
    {
        if (entry.Length > remaining || entry.Length == 0) throw new InvalidDataException("Unexpected YARA entry size");
        var data = new byte[(int)entry.Length];
        using var stream = entry.Open();
        int offset = 0;
        while (offset < data.Length)
        {
            int read = stream.Read(data, offset, data.Length - offset);
            if (read == 0) throw new EndOfStreamException();
            offset += read;
        }
        if (stream.ReadByte() != -1) throw new InvalidDataException("YARA entry length mismatch");
        return data;
    }

    private async Task<byte[]> FetchAsync(string source, Dictionary<string,string> expected, CancellationToken ct)
    {
        if (source == "Forge")
        {
            using var release = JsonDocument.Parse(await DownloadAsync(
                "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest", 2 * MiB, ct).ConfigureAwait(false));
            var asset = release.RootElement.GetProperty("assets").EnumerateArray()
                .Single(x => x.GetProperty("name").GetString() == "yara-forge-rules-core.zip");
            var url = asset.GetProperty("browser_download_url").GetString() ?? "";
            var hash = asset.GetProperty("digest").GetString() ?? "";
            if (!Regex.IsMatch(url, @"\Ahttps://github\.com/YARAHQ/yara-forge/releases/download/[\w.-]+/yara-forge-rules-core\.zip\z") ||
                !Regex.IsMatch(hash, @"\Asha256:[a-f0-9]{64}\z")) throw new InvalidDataException("Unexpected Forge metadata");
            var data = await DownloadAsync(url, 64 * MiB, ct).ConfigureAwait(false);
            CheckHash(data, hash.Substring(7).ToUpperInvariant());
            return data;
        }

        using var commit = JsonDocument.Parse(await DownloadAsync(ElasticApi + "/commits/main", 8 * MiB, ct).ConfigureAwait(false));
        var revision = commit.RootElement.GetProperty("sha").GetString() ?? "";
        if (!Regex.IsMatch(revision, @"\A[a-f0-9]{40}\z")) throw new InvalidDataException("Invalid Elastic revision");
        using var tree = JsonDocument.Parse(await DownloadAsync(ElasticApi + "/git/trees/" + revision + "?recursive=1",
            16 * MiB, ct).ConfigureAwait(false));
        foreach (var item in tree.RootElement.GetProperty("tree").EnumerateArray())
        {
            string path = item.GetProperty("path").GetString() ?? "";
            if (Regex.IsMatch(path, @"\Ayara/rules/[^/]+\.yar\z"))
                expected.Add(Path.GetFileName(path), item.GetProperty("sha").GetString() ?? "");
        }
        if (tree.RootElement.GetProperty("truncated").GetBoolean() || expected.Count == 0)
            throw new InvalidDataException("Incomplete Elastic tree");
        return await DownloadAsync("https://codeload.github.com/elastic/protections-artifacts/zip/" + revision,
            96 * MiB, ct).ConfigureAwait(false);
    }

    private async Task BuildAsync(string source, string engine, CancellationToken ct)
    {
        var expected = new Dictionary<string,string>(StringComparer.Ordinal);
        var data = await FetchAsync(source, expected, ct).ConfigureAwait(false);
        var work = Directory.CreateDirectory(Path.Combine(_root, Guid.NewGuid().ToString("N")));
        try
        {
            var rules = work.CreateSubdirectory("rules");
            using var zip = new ZipArchive(new MemoryStream(data));
            int count = 0, remaining = 64 * MiB;
            foreach (var entry in zip.Entries)
            {
                ct.ThrowIfCancellationRequested();
                if (!Regex.IsMatch(entry.FullName, source == "Elastic" ? @"/yara/rules/[^/]+\.yar\z" : @"\.yara?\z")) continue;
                if (++count > 10000) throw new InvalidDataException("Too many YARA rules");
                var content = ReadEntry(entry, remaining);
                remaining -= content.Length;
                if (source == "Elastic")
                {
                    // Git tree blob IDs cover the object header and the exact source bytes.
                    using var sha = SHA1.Create();
                    var header = Encoding.ASCII.GetBytes(FormattableString.Invariant($"blob {content.Length}\0"));
                    sha.TransformBlock(header, 0, header.Length, header, 0);
                    sha.TransformFinalBlock(content, 0, content.Length);
                    if (!expected.TryGetValue(entry.Name, out var id) ||
                        !string.Equals(id, Hex(sha.Hash!), StringComparison.OrdinalIgnoreCase))
                        throw new InvalidDataException("Elastic blob mismatch");
                    expected.Remove(entry.Name);
                }
                File.WriteAllBytes(Path.Combine(rules.FullName, count + ".yar"), content);
            }
            if (count == 0 || expected.Count != 0) throw new InvalidDataException("Incomplete YARA archive");
            var sample = Encoding.ASCII.GetBytes("GnyidaProbe2026");
            File.WriteAllBytes(Path.Combine(work.FullName, "probe.txt"), sample);
            File.WriteAllText(Path.Combine(rules.FullName, "probe.yar"),
                "rule GnyidaCompatibilityProbe { strings: $a = \"GnyidaProbe2026\" condition: filesize == 15 and $a }");
            await InvokeAsync(engine, work.FullName, false, ct).ConfigureAwait(false);
            await InvokeAsync(engine, work.FullName, true, ct).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            var compiled = new FileInfo(Path.Combine(work.FullName, "compiled.yarc"));
            if (compiled.Length == 0 || compiled.Length > 256 * MiB) throw new InvalidDataException("Invalid rule bundle");
            using var hash = SHA256.Create();
            string digest;
            using (var stream = compiled.OpenRead()) digest = Hex(hash.ComputeHash(stream));
            string target = Path.Combine(_root, digest + ".yarc");
            if (!File.Exists(target)) compiled.MoveTo(target);
            else if (!Matches(target, digest)) File.Replace(compiled.FullName, target, null);
            Publish("probe.txt", sample);
            Publish(source + ".current", Encoding.ASCII.GetBytes(digest));
        }
        finally { work.Delete(true); }
    }

    private static async Task InvokeAsync(string engine, string work, bool probe, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo(engine, probe
                ? "scan -C --timeout 8 --output-format=ndjson compiled.yarc probe.txt"
                : "compile --disable-warnings -o compiled.yarc rules")
            {
                WorkingDirectory = work, UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, StandardOutputEncoding = Encoding.UTF8
            }
        };
        process.Start();
        try
        {
            var output = new char[65536];
            var read = process.StandardOutput.ReadBlockAsync(output, 0, output.Length);
            await process.WaitForExitAsync(ct).ConfigureAwait(false);
            int length = await read.ConfigureAwait(false);
            if (process.ExitCode != 0 || length == output.Length || (probe &&
                !YaraScanner.Parse(new string(output, 0, length), "probe.txt").Contains("GnyidaCompatibilityProbe")))
                throw new InvalidDataException("YARA-X compilation or self-test failed");
        }
        finally
        {
            if (!process.HasExited) { process.Kill(); process.WaitForExit(2000); }
        }
    }
}
