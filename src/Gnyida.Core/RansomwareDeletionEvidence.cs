using System;
using System.Collections.Generic;
using System.IO;

namespace Gnyida.Core
{
    /// <summary>Damage evidence for a burst of file deletions, using paths only.</summary>
    public sealed class DeletionEvidence
    {
        public int Total { get; init; }
        public int SampledFiles { get; init; }
        public int UserDataFiles { get; init; }
        public int DistinctUserDataDirectories { get; init; }
        public int DistinctUserDataExtensions { get; init; }
        public bool HasDamagePattern { get; init; }
    }

    /// <summary>
    /// A deletion count alone cannot separate ransomware from installers, OS-image builders,
    /// database maintenance or backup cleanup. A broad deletion pattern can corroborate an
    /// already widespread user-data rename burst in the same RansomwareIoMonitor window. No file is opened.
    /// </summary>
    public static class RansomwareDeletionEvidence
    {
        public const int MinFiles = 100;
        private const double MinUserDataShare = 0.80;
        private const int MinDistinctDirectories = 4;
        private const int MinDistinctExtensions = 4;

        public static DeletionEvidence Evaluate(IReadOnlyList<string> paths, int? totalDeletions = null)
        {
            int userDataFiles = 0;
            var directories = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var extensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var path in paths)
            {
                if (string.IsNullOrWhiteSpace(path)) continue;
                string extension;
                string? directory;
                try
                {
                    extension = Path.GetExtension(path) ?? "";
                    directory = Path.GetDirectoryName(path);
                }
                catch (ArgumentException) { continue; }

                if (!RansomwareRenameEvidence.IsUserDataExtension(extension)) continue;
                userDataFiles++;
                extensions.Add(extension);
                if (!string.IsNullOrEmpty(directory)) directories.Add(directory!);
            }

            int total = Math.Max(totalDeletions ?? paths.Count, paths.Count);
            int sampled = paths.Count;
            bool damagePattern = total >= MinFiles
                                && sampled >= MinFiles
                                && userDataFiles >= MinUserDataShare * sampled
                                && directories.Count >= MinDistinctDirectories
                                && extensions.Count >= MinDistinctExtensions;

            return new DeletionEvidence
            {
                Total = total,
                SampledFiles = sampled,
                UserDataFiles = userDataFiles,
                DistinctUserDataDirectories = directories.Count,
                DistinctUserDataExtensions = extensions.Count,
                HasDamagePattern = damagePattern,
            };
        }
    }
}
