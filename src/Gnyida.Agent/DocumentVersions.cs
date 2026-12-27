using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Collections.Generic;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Agent
{
    // Only the interactive Agent runs this worker. No request can specify a filesystem path.
    public sealed class DocumentVersions : BackgroundService
    {
        private readonly ILogger<DocumentVersions> _log;
        private readonly string _source, _vault;
        private readonly object _gate = new();
        private string _message = "Waiting for first check";
        private DateTime _next;
        private bool _busy;
        private const int Limit = 64 * 1024 * 1024;
        private const int MaxVersions = 7;
        private string Marker => Path.Combine(_vault, "daily.enabled");

        public DocumentVersions(ILogger<DocumentVersions> log) : this(log,
            Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "GnyidaDocumentVersions")) { }

        internal DocumentVersions(ILogger<DocumentVersions> log, string source, string vault)
        {
            _source = source;
            _vault = vault;
            _log = log;
        }

        private static void CheckPath(string path)
        {
            if (string.IsNullOrEmpty(path) || !Path.IsPathRooted(path) || path.StartsWith(@"\\", StringComparison.Ordinal))
                throw new IOException("Local paths required");
            for (var item = new DirectoryInfo(path); item != null; item = item.Parent)
                if (item.Attributes != (FileAttributes)(-1) && (item.Attributes & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Linked directory refused");
        }

        private FileInfo[] Versions()
        {
            CheckPath(_vault);
            return !Directory.Exists(_vault) ? Array.Empty<FileInfo>() :
                new DirectoryInfo(_vault).EnumerateFiles("*.gdoc")
                    .Where(f => Guid.TryParseExact(Path.GetFileNameWithoutExtension(f.Name), "N", out _) &&
                        (f.Attributes & FileAttributes.ReparsePoint) == 0)
                    .OrderByDescending(f => f.LastWriteTimeUtc).Take(MaxVersions + 1).ToArray();
        }

        public object Status()
        {
            lock (_gate)
            {
                var files = Versions();
                return new { ok = true, enabled = File.Exists(Marker), busy = _busy, message = _message,
                    versions = files.Select(f => new { id = Path.GetFileNameWithoutExtension(f.Name), utc = f.LastWriteTimeUtc, bytes = f.Length }).ToArray() };
            }
        }

        public bool Queue(string command, string? id)
        {
            lock (_gate)
            {
                if (_busy || (command != "enable" && command != "disable" && command != "copy" && command != "recover"))
                    return false;
                CheckPath(_vault);
                if (command == "recover" && !Versions().Any(f => f.Name == id + ".gdoc")) return false;
                if (command == "disable")
                {
                    if (File.Exists(Marker)) File.Delete(Marker);
                    _message = "Daily copies disabled. Existing versions retained.";
                    return true;
                }
                Directory.CreateDirectory(_vault);
                CheckPath(_vault);
                if (command == "enable" && !File.Exists(Marker))
                {
                    using var marker = new FileStream(Marker, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                }
                _pending = command == "recover" ? id : null;
                _busy = true;
                _message = "Queued";
                return true;
            }
        }

        private string? _pending;
        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(2), ct).ConfigureAwait(false);
                try { RunDue(DateTime.UtcNow, ct); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
                catch (Exception ex)
                {
                    lock (_gate)
                    {
                        _message = "Operation failed. Check free space, folder permissions and version limits.";
                        _next = DateTime.UtcNow.AddHours(1);
                        _busy = false;
                    }
                    _log.LogWarning(ex, "Document version operation failed");
                }
            }
        }

        internal void RunDue(DateTime now, CancellationToken ct)
        {
            string? restore;
            lock (_gate)
            {
                if (!_busy)
                {
                    if (now < _next) return;
                    _next = now.AddMinutes(15);
                    var last = Versions().FirstOrDefault();
                    if (!File.Exists(Marker)) { _message = "Daily copies off"; return; }
                    if (last != null && last.LastWriteTimeUtc.AddDays(1) > now)
                    {
                        _message = "Next copy due " + last.LastWriteTimeUtc.AddDays(1).ToString("u");
                        return;
                    }
                }
                restore = _pending;
                _pending = null;
                _busy = true;
                _message = restore == null ? "Copying documents" : "Verifying version";
            }

            var result = restore == null ? Capture(ct) : Recover(restore, ct);
            lock (_gate)
            {
                _message = result;
                _next = now.AddMinutes(15);
                _busy = false;
            }
        }

        private static bool Supported(string name) =>
            new[] { ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt", ".ods", ".pdf", ".txt", ".rtf", ".csv", ".md" }
                .Contains(Path.GetExtension(name), StringComparer.OrdinalIgnoreCase);

        private IEnumerable<FileInfo> Documents(DirectoryInfo dir, int depth, CancellationToken ct)
        {
            if (depth > 32) throw new IOException("Too many subdirectories");
            CheckPath(dir.FullName);
            foreach (var item in dir.EnumerateFileSystemInfos())
            {
                ct.ThrowIfCancellationRequested();
                if ((item.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                if (item is DirectoryInfo child)
                {
                    foreach (var file in Documents(child, depth + 1, ct)) yield return file;
                }
                else if (item is FileInfo file && Supported(file.Name)) yield return file;
            }
        }

        private string Capture(CancellationToken ct)
        {
            CheckPath(_source);
            if ((_vault + "\\").StartsWith(_source.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))
                throw new IOException("Vault must be outside Documents");
            var prior = Versions();
            if (prior.Length >= MaxVersions) return "Seven versions retained. Archive an older version outside the vault before copying again.";
            var id = Guid.NewGuid().ToString("N");
            var path = Path.Combine(_vault, id + ".gdoc");
            var temp = path + ".tmp";
            int count = 0;
            long total = 0;
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                try
                {
                    using var writer = new BinaryWriter(stream, Encoding.UTF8, true);
                    foreach (var file in Documents(new DirectoryInfo(_source), 0, ct))
                    {
                        using var input = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.Read);
                        if (++count > 2000 || (total += input.Length) > Limit)
                            throw new IOException("Document version exceeds limits");
                        var name = file.FullName.Substring(_source.TrimEnd('\\').Length + 1);
                        using var plain = new MemoryStream();
                        using var record = new BinaryWriter(plain, Encoding.UTF8, true);
                        record.Write(name);
                        input.CopyTo(plain);
                        var protectedBytes = Protect(plain.ToArray(), id, count);
                        writer.Write(protectedBytes.Length);
                        writer.Write(protectedBytes);
                    }
                    ct.ThrowIfCancellationRequested();
                    if (count == 0) throw new IOException("No supported documents");
                    writer.Write(0);
                    writer.Write(Protect(BitConverter.GetBytes(count), id, 0));
                    stream.Flush(true);
                }
                catch
                {
                    stream.Dispose();
                    File.Delete(temp);
                    throw;
                }
            }
            File.Move(temp, path);
            return $"Saved {count} documents. {prior.Length + 1} of {MaxVersions} versions retained.";
        }

        private static byte[] Entropy(string id, int index) => Encoding.ASCII.GetBytes("Gnyida.Documents.1/" + id + "/" + index);
        private static byte[] Protect(byte[] bytes, string id, int index) =>
            ProtectedData.Protect(bytes, Entropy(id, index), DataProtectionScope.CurrentUser);

        private string Recover(string id, CancellationToken ct)
        {
            var file = Versions().Single(f => f.Name == id + ".gdoc");
            var root = Path.Combine(_vault, "Review-" + Guid.NewGuid().ToString("N"));
            using var stream = file.OpenRead();
            if (stream.Length > Limit + 8L * 1024 * 1024) throw new IOException("Oversized copy");
            using var reader = new BinaryReader(stream);
            // Verify every record and the end marker before writing any plaintext.
            for (int pass = 0; pass < 2; pass++)
            {
                stream.Position = 0;
                int count = 0, length;
                var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                while ((length = reader.ReadInt32()) != 0)
                {
                    ct.ThrowIfCancellationRequested();
                    if (++count > 2000 || length < 1 || length > stream.Length - stream.Position) throw new InvalidDataException();
                    var bytes = ProtectedData.Unprotect(reader.ReadBytes(length), Entropy(id, count), DataProtectionScope.CurrentUser);
                    using var plain = new MemoryStream(bytes);
                    using var record = new BinaryReader(plain);
                    var name = record.ReadString();
                    var target = Path.GetFullPath(Path.Combine(root, name));
                    if (name.Contains(":") || Path.IsPathRooted(name) || !Supported(name) ||
                        !target.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase) || !paths.Add(target))
                        throw new InvalidDataException();
                    if (pass == 0) continue;
                    var parent = Path.GetDirectoryName(target)!;
                    CheckPath(parent);
                    Directory.CreateDirectory(parent);
                    CheckPath(parent);
                    using var output = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                    plain.CopyTo(output);
                }
                if (count == 0 || stream.Length - stream.Position > 4096 ||
                    !ProtectedData.Unprotect(reader.ReadBytes(4096), Entropy(id, 0), DataProtectionScope.CurrentUser)
                        .SequenceEqual(BitConverter.GetBytes(count))) throw new InvalidDataException();
            }
            return "Recovered for review in " + root;
        }
    }
}
