using System;
using System.Collections.Generic;
using System.IO;
namespace Gnyida.Core
{
    /// <summary>
    /// After a <see cref="LoaderTradecraftRule.SideloadHostTitle"/> kill, decides which planted DLLs beside
    /// the signed host may be moved to quarantine. The signed host itself is refused by
    /// <see cref="QuarantineManager"/> (it is a genuine vendor file), so without this step the malicious
    /// DLL would stay on disk and load again on the next start.
    ///
    /// Fail-closed re-verification at response time, because the directory is user-writable: the rule
    /// and tier must match, the host image must sit in the named directory, the directory must still be
    /// user-writable and not a protected game path, and every DLL must be a bare name from the catalog
    /// list, exist now, not be a reparse point and still be unsigned. Pure apart from the injected probes.
    /// </summary>
    internal static class SideloadQuarantinePolicy
    {
        private static readonly char[] ListSeparator = { ';' };
        private static readonly char[] PathChars = { '\\', '/', ':' };
        private static readonly HashSet<string> Listed = new(IndicatorCatalog.Lower("chainTradecraft.sideloadDlls"), StringComparer.OrdinalIgnoreCase);
        public static List<string> Targets(DetectionEvent? detection, Func<string, bool> isSigned, Func<string, bool> fileExists,
            Func<string, bool> isReparsePoint)
        {
            var targets = new List<string>();
            if (detection?.Metadata == null || detection.Tier != DetectionTier.Tier1Behavioral ||
                !string.Equals(detection.RuleName, LoaderTradecraftRule.SideloadHostTitle, StringComparison.Ordinal))
                return targets;
            if (!detection.Metadata.TryGetValue("HostDirectory", out var dir) || !detection.Metadata.TryGetValue("HostImage", out var image) ||
                !detection.Metadata.TryGetValue("SideloadDlls", out var names) || string.IsNullOrWhiteSpace(dir) || string.IsNullOrWhiteSpace(image))
                return targets;
            try
            {
                var fullDir = Path.GetFullPath(dir).TrimEnd('\\');
                var imageDir = Path.GetDirectoryName(Path.GetFullPath(image))?.TrimEnd('\\');
                if (!string.Equals(fullDir, imageDir, StringComparison.OrdinalIgnoreCase)) return targets;
                if (!RegistryRemovalPolicy.IsUserWritableLocation(fullDir + "\\") || SecurityValidation.IsGameOrAntiCheatPath(image)) return targets;
                if (isReparsePoint(fullDir)) return targets;
                foreach (var raw in names.Split(ListSeparator, StringSplitOptions.RemoveEmptyEntries))
                {
                    var name = raw.Trim();
                    if (name.Length == 0 || name.IndexOfAny(PathChars) >= 0 || name.Contains("..") || !Listed.Contains(name)) continue;
                    var path = Path.Combine(fullDir, name);
                    if (!fileExists(path) || isReparsePoint(path) || isSigned(path)) continue;
                    targets.Add(path);
                }
            }
            catch (Exception ex) when (ex is ArgumentException || ex is NotSupportedException || ex is PathTooLongException ||
                                       ex is IOException || ex is UnauthorizedAccessException)
            {
                BestEffort.Debug(ex, "SideloadQuarantinePolicy.Targets");
                targets.Clear();
            }
            return targets;
        }
        public static bool IsReparsePoint(string path)
        {
            try { return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0; }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is ArgumentException || ex is NotSupportedException)
            {
                BestEffort.Debug(ex, "SideloadQuarantinePolicy.IsReparsePoint");
                return true; // unreadable: fail closed (no quarantine)
            }
        }
    }
}
