using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Extensions.Logging;
using Microsoft.Win32.SafeHandles;

namespace Gnyida.Core
{
    // Review a snapshot rather than accumulating overlapping tails on every poll.
    public sealed class IisSignInMonitor : CoverageReader
    {
        private const int TailBytes = 512 * 1024;
        private const int MaxSites = 16;
        private bool _seen;
        private static readonly string Root = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory)!, @"inetpub\logs\LogFiles");

        public IisSignInMonitor(DetectionEngine engine, ILogger<IisSignInMonitor> log)
            : base(engine, log, "IIS sign-ins") { }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint size, uint flags);

        private static bool IsSite(string name)
        {
            if (!name.StartsWith("W3SVC", StringComparison.OrdinalIgnoreCase) &&
                !name.StartsWith("FTPSVC", StringComparison.OrdinalIgnoreCase)) return false;
            return uint.TryParse(name.Substring(name.StartsWith("FTP", StringComparison.OrdinalIgnoreCase) ? 6 : 5), NumberStyles.None, CultureInfo.InvariantCulture, out _);
        }

        protected override List<DetectionEvent> Read(DateTime now, CancellationToken ct)
        {
            var results = new List<DetectionEvent>();
            var root = new DirectoryInfo(Root);
            if (!root.Exists && !_seen)
            {
                Scope = "Standby: default IIS log directory absent or inaccessible.";
                return results;
            }
            for (var dir = root; dir != null && dir.Parent != null; dir = dir.Parent)
                if ((dir.Attributes & FileAttributes.ReparsePoint) != 0) throw new IOException("Redirected log directory");
            bool partial = false;
            int sites = 0, reviewed = 0, webFailures = 0, ftpFailures = 0;
            foreach (var site in root.EnumerateDirectories().Where(d => IsSite(d.Name)))
            {
                ct.ThrowIfCancellationRequested();
                if (++sites > MaxSites) { partial = true; break; }
                _seen = true;
                if ((site.Attributes & FileAttributes.ReparsePoint) != 0) { partial = true; continue; }
                try
                {
                    bool ftp = site.Name.StartsWith("FTP", StringComparison.OrdinalIgnoreCase);
                    var candidates = site.EnumerateFiles("*.log").Take(4097).ToArray();
                    if (candidates.Length > 4096) partial = true;
                    var files = candidates.Where(f => f.LastWriteTimeUtc >= now.AddMinutes(-15))
                        .OrderByDescending(f => f.LastWriteTimeUtc).Take(3).ToArray();
                    if (files.Length > 2) partial = true;
                    var sources = new List<string>();
                    foreach (var file in files.Take(2))
                    {
                        if ((file.Attributes & FileAttributes.ReparsePoint) != 0) { partial = true; continue; }
                        using var stream = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                        var final = new StringBuilder(1024);
                        uint length = GetFinalPathNameByHandleW(stream.SafeFileHandle, final, (uint)final.Capacity, 0);
                        if (length == 0 || length >= final.Capacity ||
                            !string.Equals(final.ToString(), @"\\?\" + file.FullName, StringComparison.OrdinalIgnoreCase))
                        { partial = true; continue; }
                        partial |= ReadTail(stream, ftp, now, sources, ct);
                        reviewed++;
                    }
                    if (ftp) ftpFailures += sources.Count;
                    else webFailures += sources.Count;
                    var finding = Evaluate(sources, site.Name);
                    if (finding != null) results.Add(finding);
                }
                catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
                {
                    partial = true; // Surface one gap notice, continue with the other sites.
                }
            }
            if (_seen && sites == 0) partial = true;
            Scope = partial ? "Limited: some IIS records could not be reviewed." :
                reviewed == 0 ? "Standby: no recent site logs in the default IIS location." :
                $"Reviewed {reviewed} recent IIS log file(s). Matching failures in 15 minutes: web {webFailures}, FTP {ftpFailures}.";
            if (partial) results.Add(Notice("Partial IIS sign-in coverage",
                "Check IIS log access, W3C fields, site count and log volume. Some records could not be reviewed."));
            return results;
        }

        internal static DetectionEvent? Evaluate(List<string> sources, string site)
        {
            var groups = sources.GroupBy(x => x).OrderByDescending(g => g.Count()).ToArray();
            if (groups.Length == 0 || (groups[0].Count() < 10 && (groups.Length < 8 || sources.Count < 24))) return null;
            return Notice("Repeated sign-in failures on " + site,
                $"{sources.Count} failures from {groups.Length} client addresses in 15 minutes. Check IIS logs, shared proxies and saved credentials.");
        }

        internal static bool ReadTail(Stream stream, bool ftp, DateTime now, List<string> sources, CancellationToken ct)
        {
            long length = stream.Length;
            if (length == 0) return false;
            string[]? fields = null;
            using var reader = new StreamReader(stream, Encoding.UTF8, true, 4096, leaveOpen: true);
            // Bound the initial header search and the tail even if the file is growing.
            var prefix = new char[8192];
            int prefixSize = reader.ReadBlock(prefix, 0, prefix.Length);
            foreach (var line in new string(prefix, 0, prefixSize).Split('\n'))
                if (line.StartsWith("#Fields:", StringComparison.Ordinal)) { fields = Columns(line); break; }
            long start = Math.Max(0, length - TailBytes);
            stream.Position = start;
            var bytes = new byte[(int)(length - start)];
            int used = 0;
            while (used < bytes.Length)
            {
                int n = stream.Read(bytes, used, bytes.Length - used);
                if (n == 0) break;
                used += n;
            }
            var lines = Encoding.UTF8.GetString(bytes, 0, used).TrimStart('\uFEFF').Split('\n');
            bool partial = used != bytes.Length;
            bool sawOld = false;
            for (int i = start == 0 ? 0 : 1; i < lines.Length - 1; i++)
            {
                ct.ThrowIfCancellationRequested();
                string line = lines[i].TrimEnd('\r');
                if (line.StartsWith("#Fields:", StringComparison.Ordinal)) { fields = Columns(line); continue; }
                if (line.Length == 0 || line[0] == '#') continue;
                if (line.Length > 16384 || fields == null) { partial = true; continue; }
                var values = line.Split(' ');
                if (values.Length != fields.Length) { partial = true; continue; }
                string Field(string key)
                {
                    int index = Array.IndexOf(fields, key);
                    return index < 0 ? "" : values[index];
                }
                if (!DateTime.TryParseExact(Field("date") + " " + Field("time"), "yyyy-MM-dd HH:mm:ss",
                    CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var time))
                { partial = true; continue; }
                if (time < now.AddMinutes(-15)) { sawOld = true; continue; }
                if (time > now) continue;
                if (Field("c-ip") == "" || Field("sc-status") == "" ||
                    (ftp ? Field("cs-method") == "" || Field("sc-win32-status") == "" : Field("sc-substatus") == ""))
                { partial = true; continue; }
                if (ftp)
                {
                    if (Field("sc-status") != "530" || Field("sc-win32-status") != "1326" ||
                        !Field("cs-method").Equals("PASS", StringComparison.OrdinalIgnoreCase)) continue;
                }
                else if (Field("sc-status") != "401" || Field("sc-substatus") != "1") continue;
                string raw = Field("c-ip");
                if (!IPAddress.TryParse(raw, out _) || (!raw.Contains(":") && raw.Count(c => c == '.') != 3)) continue;
                string ip = BruteForceTracker.NormalizeSource(raw);
                if (ip.Length > 0) sources.Add(ip);
            }
            return partial || (start > 0 && !sawOld);
        }

        private static string[] Columns(string line) =>
            line.Substring(8).Trim().ToLowerInvariant().Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
    }
}
