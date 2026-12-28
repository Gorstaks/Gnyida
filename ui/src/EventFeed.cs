using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace GnyidaUI
{
    internal sealed class DetectionRow
    {
        public DateTime Time;
        public string Rule = "";
        public string Process = "";
        public string Module = "";
        public string Tier = "";
        public bool Ejected;
        public bool Quarantined;
        public Severity Sev;
    }

    internal enum Severity { Info, Review, Hostile, Ejected }

    // Reads Gnyida's live events.jsonl without locking it (shared read), returns the most
    // recent DLL/module-related detections for the animated list. Minimal hand parse of the
    // fields we show - no external JSON dependency, keeps the UI build a plain csc compile.
    internal static class EventFeed
    {
        public static readonly string EventsPath = @"C:\ProgramData\Gnyida\events.jsonl";

        private static long _lastLen = 0;
        private static readonly List<DetectionRow> _cache = new List<DetectionRow>();

        public static bool ServiceEventsExist { get { return File.Exists(EventsPath); } }

        public static IReadOnlyList<DetectionRow> Recent(int max)
        {
            try
            {
                if (!File.Exists(EventsPath)) return _cache;
                var fi = new FileInfo(EventsPath);
                if (fi.Length == _lastLen) return _cache;   // nothing new
                _lastLen = fi.Length;

                // Read the tail cheaply: last ~256 KB is plenty for recent rows.
                using (var fs = new FileStream(EventsPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    long start = Math.Max(0, fs.Length - 256 * 1024);
                    fs.Seek(start, SeekOrigin.Begin);
                    using (var sr = new StreamReader(fs))
                    {
                        string all = sr.ReadToEnd();
                        var rows = new List<DetectionRow>();
                        foreach (var line in all.Split('\n'))
                        {
                            var r = ParseLine(line);
                            if (r != null) rows.Add(r);
                        }
                        _cache.Clear();
                        _cache.AddRange(rows.OrderByDescending(r => r.Time).Take(max));
                    }
                }
            }
            catch { /* feed is best-effort; keep last good cache */ }
            return _cache;
        }

        private static DetectionRow ParseLine(string line)
        {
            if (string.IsNullOrWhiteSpace(line)) return null;
            if (line.IndexOf("\"type\":\"detection\"", StringComparison.Ordinal) < 0) return null;

            string rule = Field(line, "RuleName");
            if (rule.Length == 0) return null;
            // Only surface module/injection-relevant rules in this view.
            bool relevant =
                rule.IndexOf("Module", StringComparison.OrdinalIgnoreCase) >= 0 ||
                rule.IndexOf("DLL", StringComparison.OrdinalIgnoreCase) >= 0 ||
                rule.IndexOf("Inject", StringComparison.OrdinalIgnoreCase) >= 0 ||
                rule.IndexOf("Sideload", StringComparison.OrdinalIgnoreCase) >= 0;
            if (!relevant) return null;

            var row = new DetectionRow
            {
                Time = ParseTime(Field(line, "timestamp")),
                Rule = rule,
                Process = Field(line, "ProcessName"),
                Tier = Field(line, "Tier"),
                Module = ExtractModule(Field(line, "Evidence")),
            };
            row.Ejected = line.IndexOf("Unloaded", StringComparison.OrdinalIgnoreCase) >= 0 ||
                          line.IndexOf("Remediated", StringComparison.OrdinalIgnoreCase) >= 0;
            row.Quarantined = line.IndexOf("\"Quarantined\":\"True\"", StringComparison.OrdinalIgnoreCase) >= 0;

            if (row.Ejected) row.Sev = Severity.Ejected;
            else if (rule.IndexOf("Incomplete", StringComparison.OrdinalIgnoreCase) >= 0 ||
                     rule.IndexOf("Injection", StringComparison.OrdinalIgnoreCase) >= 0) row.Sev = Severity.Hostile;
            else if (rule.IndexOf("Unverified", StringComparison.OrdinalIgnoreCase) >= 0 ||
                     rule.IndexOf("Review", StringComparison.OrdinalIgnoreCase) >= 0) row.Sev = Severity.Review;
            else row.Sev = Severity.Info;
            return row;
        }

        private static string Field(string line, string key)
        {
            string needle = "\"" + key + "\":\"";
            int i = line.IndexOf(needle, StringComparison.Ordinal);
            if (i < 0) return "";
            i += needle.Length;
            int j = i;
            while (j < line.Length && line[j] != '"') { if (line[j] == '\\') j++; j++; }
            if (j > line.Length) j = line.Length;
            return line.Substring(i, j - i).Replace("\\u0027", "'").Replace("\\\\", "\\");
        }

        private static string ExtractModule(string evidence)
        {
            if (string.IsNullOrEmpty(evidence)) return "";
            int d = evidence.LastIndexOf(".dll", StringComparison.OrdinalIgnoreCase);
            if (d < 0) return "";
            int s = evidence.LastIndexOfAny(new[] { ' ', ':', '\'', '\\' }, d);
            // walk back to the start of the path token
            int start = evidence.LastIndexOf(' ', d);
            string token = start >= 0 ? evidence.Substring(start + 1, (d + 4) - (start + 1)) : evidence.Substring(0, d + 4);
            return Path.GetFileName(token.Trim('\'', '"', ' '));
        }

        private static DateTime ParseTime(string s)
        {
            DateTime t;
            return DateTime.TryParse(s, null, System.Globalization.DateTimeStyles.AdjustToUniversal, out t)
                ? t.ToLocalTime() : DateTime.Now;
        }
    }
}
