// SlidingWindowRules.cs - ported from GorstaksProtection
//
// Sliding-window detection rules that complement the existing
// single-event RansomwareDetectionRule (shadow-copy / renamed-extension):
//
//   SlidingWindowRansomwareRule (SENT-SW-001)
//     Fires when a single process writes/renames files bearing more than
//     ExtensionThreshold unique extensions within a 30-second window.
//     Confidence: 0.90  ->  Tier1 / KillProcessTree
//
//   SlidingWindowMassDeletionRule (SENT-SW-002)
//     Observes a process deleting DeletionThreshold files within a 10-second window.
//     Tier1 requires corroborating broad user-data deletion evidence; count alone is LogOnly.
//
// Both use:
//   - Per-PID state in a ConcurrentDictionary
//   - A sliding-window Prune() that removes stale timestamps
//   - Idle-PID eviction every EvictionInterval evaluations to bound memory
//     (Interlocked.Increment counter - zero heap pressure between evictions)

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;

namespace Gnyida.Core
{
    // 
    // Rule 1: Ransomware File Extension Spray  (SENT-SW-001)
    // 

    /// <summary>
    /// Detects ransomware-style encryption by tracking how many unique file
    /// extensions a single process touches within a 30-second sliding window.
    /// Fires at &gt;ExtensionThreshold unique extensions - independently of the
    /// existing shadow-copy / .locked-extension single-event rule.
    /// </summary>
    public sealed class SlidingWindowRansomwareRule : IDetectionRule
    {
        public string Name => "SlidingWindowRansomwareRule";

        private const int ExtensionThreshold = 50;
        private static readonly TimeSpan Window  = TimeSpan.FromSeconds(30);
        private static readonly TimeSpan IdleTtl = TimeSpan.FromMinutes(5);
        private const int EvictionInterval = 1_000;

        private readonly ConcurrentDictionary<int, PidExtensionActivity> _activity = new();
        private int _evalCount;

        public DetectionEvent? Evaluate(FusedTelemetryContext context)
        {
            if (context.TriggeringEvent is not FileActivityTelemetry ft)
                return null;
            if (ft.OperationType != "WRITE" && ft.OperationType != "RENAME")
                return null;

            // Prefer TargetPath for renames (the new name carries the encrypted extension)
            var targetFile = (ft.OperationType == "RENAME" && !string.IsNullOrEmpty(ft.TargetPath))
                ? ft.TargetPath! : ft.FilePath;

            var ext = Path.GetExtension(targetFile)?.ToLowerInvariant() ?? "";
            if (string.IsNullOrEmpty(ext)) return null;

            var now      = DateTime.UtcNow;
            var activity = _activity.GetOrAdd(ft.ProcessId, _ => new PidExtensionActivity());
            int uniqueCount;

            lock (activity)
            {
                activity.Prune(now, Window);
                activity.RecordExtension(ext, now);
                uniqueCount = activity.UniqueExtensionCount;
            }

            // Periodic idle-PID eviction
            if (Interlocked.Increment(ref _evalCount) % EvictionInterval == 0)
                EvictIdleEntries(now);

            if (uniqueCount < ExtensionThreshold) return null;

            // v3.5.2: Genuine Windows servicing actors stage files across many extensions during
            // updates. Suppress only when anchored on trusted-OS-tree residence AND a valid
            // Microsoft signature (process name alone grants nothing). See SENT-SW-002 for the
            // matching rationale.
            if (WindowsServicingTrust.IsGenuineServicingActor(ft.ProcessId))
                return null;

            return new DetectionEvent
            {
                RuleName          = Name,
                ProcessName       = ft.ProcessName,
                ProcessId         = ft.ProcessId,
                SignalType        = SignalType.Ransomware,
                Confidence        = 0.90,
                Tier              = DetectionTier.Tier1Behavioral,
                AuthorizedResponse = ResponseAction.KillProcessTree,
                Evidence          = $"Process '{ft.ProcessName}' (PID {ft.ProcessId}) touched {uniqueCount} " +
                                    $"unique file extensions within {Window.TotalSeconds}s (threshold: {ExtensionThreshold}).",
                Reasoning         = "A single process generating writes/renames across a high number of distinct " +
                                    "file extensions in a short window is the primary behavioural fingerprint of " +
                                    "ransomware file-encryption loops. Kill authorised.",
                Metadata          = new System.Collections.Generic.Dictionary<string, string>
                {
                    { "RuleId",           "SENT-SW-001" },
                    { "UniqueExtensions", uniqueCount.ToString() },
                    { "WindowSeconds",    Window.TotalSeconds.ToString() }
                }
            };
        }

        private void EvictIdleEntries(DateTime now)
        {
            foreach (var kv in _activity)
            {
                bool idle;
                lock (kv.Value) { idle = (now - kv.Value.LastSeen) > IdleTtl; }
                if (idle) _activity.TryRemove(kv.Key, out _);
            }
        }

        //  Per-PID extension tracker 

        private sealed class PidExtensionActivity
        {
            // extension -> most recent timestamp within the window
            private readonly Dictionary<string, DateTime> _extensions =
                new(StringComparer.OrdinalIgnoreCase);

            public DateTime LastSeen { get; private set; } = DateTime.UtcNow;
            public int UniqueExtensionCount => _extensions.Count;

            public void RecordExtension(string ext, DateTime when)
            {
                _extensions[ext] = when;
                LastSeen = when;
            }

            public void Prune(DateTime now, TimeSpan window)
            {
                var cutoff   = now - window;
                var toRemove = new List<string>();
                foreach (var kv in _extensions)
                    if (kv.Value < cutoff) toRemove.Add(kv.Key);
                foreach (var key in toRemove) _extensions.Remove(key);
            }
        }
    }

    // 
    // Rule 2: Mass File Deletion  (SENT-SW-002)
    // 

    /// <summary>
    /// Observes a process deleting DeletionThreshold files within a 10-second sliding window.
    /// A kill requires broad deletion evidence across user-data extensions and directories;
    /// a deletion count alone is LogOnly because legitimate bulk-file tools do the same.
    /// </summary>
    public sealed class SlidingWindowMassDeletionRule : IDetectionRule
    {
        public string Name => "SlidingWindowMassDeletionRule";

        /// <summary>
        /// 3.7.1: true for paths inside a per-user (<c>\AppData\Local\Temp\</c>) or system
        /// (<c>\Windows\Temp\</c>) temp directory, in DOS or NT device form. Paths containing
        /// traversal segments never qualify.
        /// </summary>
        internal static bool IsTempScratchPath(string? path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            var p = path!.Replace('/', '\\');
            if (p.IndexOf(@"\..\", StringComparison.Ordinal) >= 0 || p.EndsWith(@"\..", StringComparison.Ordinal)) return false;
            return p.IndexOf(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   p.IndexOf(@"\Windows\Temp\", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private const int DeletionThreshold = RansomwareDeletionEvidence.MinFiles;
        private const int MaxEvidencePaths = 512;
        private const int EvidenceEvaluationStride = 100;
        private static readonly TimeSpan Window  = TimeSpan.FromSeconds(10);
        private static readonly TimeSpan IdleTtl = TimeSpan.FromMinutes(5);
        private const int EvictionInterval = 1_000;

        private readonly ConcurrentDictionary<int, PidDeletionActivity> _activity = new();
        private int _evalCount;

        public DetectionEvent? Evaluate(FusedTelemetryContext context)
        {
            if (context.TriggeringEvent is not FileActivityTelemetry ft)
                return null;
            if (ft.OperationType != "DELETE") return null;
            // 3.7.1: deleting scratch files under a Temp directory is not destructive to user data,
            // so it does not count toward the wiper threshold. Test runners, compilers and installers
            // clean up hundreds of temp files in seconds; counting them killed `dotnet test` and its
            // parent shells. The decision is on the deleted object's location, never on the process
            // name or image, so a renamed tool gains nothing, and a wiper that sticks to Temp does
            // no harm. Deletions of user data elsewhere still count exactly as before.
            if (IsTempScratchPath(ft.FilePath)) return null;

            var now      = DateTime.UtcNow;
            var activity = _activity.GetOrAdd(ft.ProcessId, _ => new PidDeletionActivity());
            int count;
            List<string> sample;
            DeletionEvidence evidence;
            bool emitKill;
            bool evaluateEvidence;

            lock (activity)
            {
                activity.Prune(now, Window);
                if (activity.Count < DeletionThreshold)
                {
                    activity.ObservationEmitted = false;
                    activity.KillEmitted = false;
                    activity.ThresholdActive = false;
                    activity.EventsSinceEvidenceEvaluation = 0;
                }
                activity.Record(now, ft.FilePath, MaxEvidencePaths);
                count = activity.Count;
                if (count < DeletionThreshold)
                {
                    sample = new List<string>();
                    evidence = new DeletionEvidence();
                    emitKill = false;
                    evaluateEvidence = false;
                }
                else
                {
                    evaluateEvidence = !activity.ThresholdActive
                                       || ++activity.EventsSinceEvidenceEvaluation >= EvidenceEvaluationStride;
                    if (evaluateEvidence)
                    {
                        activity.ThresholdActive = true;
                        activity.EventsSinceEvidenceEvaluation = 0;
                        sample = activity.SamplePaths();
                        evidence = RansomwareDeletionEvidence.Evaluate(sample, count);
                    }
                    else
                    {
                        sample = new List<string>();
                        evidence = new DeletionEvidence();
                    }

                    if (evidence.HasDamagePattern)
                    {
                        emitKill = !activity.KillEmitted;
                        activity.KillEmitted = true;
                    }
                    else
                    {
                        emitKill = false;
                    }
                }
            }

            if (Interlocked.Increment(ref _evalCount) % EvictionInterval == 0)
                EvictIdleEntries(now);

            if (count < DeletionThreshold) return null;
            if (!evaluateEvidence) return null;

            if (!evidence.HasDamagePattern)
            {
                lock (activity)
                {
                    if (activity.ObservationEmitted) return null;
                    activity.ObservationEmitted = true;
                }
                return new DetectionEvent
                {
                    RuleName = "File Activity: Rapid File Deletion",
                    ProcessName = ft.ProcessName,
                    ProcessId = ft.ProcessId,
                    SignalType = SignalType.Generic,
                    Confidence = 0.40,
                    Tier = DetectionTier.Tier2Indicator,
                    AuthorizedResponse = ResponseAction.LogOnly,
                    Evidence = $"Process '{ft.ProcessName}' (PID {ft.ProcessId}) deleted {count} files in {Window.TotalSeconds}s, " +
                               $"but only {evidence.UserDataFiles} sampled files matched user-data types across " +
                               $"{evidence.DistinctUserDataDirectories} directories and {evidence.DistinctUserDataExtensions} extensions.",
                    Reasoning = "A high deletion count alone is common during image building, installation, database maintenance and backup cleanup. " +
                                "The observed paths do not show broad deletion of user data, so this is logged only.",
                    Metadata = new Dictionary<string, string>
                    {
                        { "RuleId", "SENT-SW-002" },
                        { "DeletionCount", count.ToString() },
                        { "WindowSeconds", Window.TotalSeconds.ToString() },
                        { "UserDataFiles", evidence.UserDataFiles.ToString() },
                        { "SampledFiles", evidence.SampledFiles.ToString() },
                        { "UserDataDirectories", evidence.DistinctUserDataDirectories.ToString() },
                        { "UserDataExtensions", evidence.DistinctUserDataExtensions.ToString() },
                        { "DamagePattern", "none" },
                    }
                };
            }

            // v3.5.2: A genuine Windows OS-image servicing actor legitimately deletes
            // superseded component files. Suppress Tier1 only when anchored on a protected OS
            // path and a valid Microsoft signature; process name alone grants nothing.
            if (WindowsServicingTrust.IsGenuineServicingActor(ft.ProcessId))
                return null;

            if (!emitKill) return null;

            return new DetectionEvent
            {
                RuleName          = Name,
                ProcessName       = ft.ProcessName,
                ProcessId         = ft.ProcessId,
                SignalType        = SignalType.Ransomware,
                Confidence        = 0.85,
                Tier              = DetectionTier.Tier1Behavioral,
                AuthorizedResponse = ResponseAction.KillProcessTree,
                Evidence          = $"Process '{ft.ProcessName}' (PID {ft.ProcessId}) deleted {count} files " +
                                    $"in {Window.TotalSeconds}s with a broad user-data deletion pattern: " +
                                    $"{evidence.UserDataFiles} user-data files across {evidence.DistinctUserDataDirectories} directories " +
                                    $"and {evidence.DistinctUserDataExtensions} extensions. Sample: {string.Join("; ", sample.Take(3))}",
                Reasoning         = "At least 80% of sampled deletions affect recognized user-data types across multiple directories and extensions, " +
                                    "which is consistent with a broad data-wiping operation. A deletion count alone is not kill evidence.",
                Metadata          = new Dictionary<string, string>
                {
                    { "RuleId",          "SENT-SW-002" },
                    { "DeletionCount",   count.ToString() },
                    { "WindowSeconds",   Window.TotalSeconds.ToString() },
                    { "UserDataFiles", evidence.UserDataFiles.ToString() },
                    { "SampledFiles", evidence.SampledFiles.ToString() },
                    { "UserDataDirectories", evidence.DistinctUserDataDirectories.ToString() },
                    { "UserDataExtensions", evidence.DistinctUserDataExtensions.ToString() },
                    { "DamagePattern", "broad-user-data-deletion" },
                }
            };
        }

        private void EvictIdleEntries(DateTime now)
        {
            foreach (var kv in _activity)
            {
                bool idle;
                lock (kv.Value) { idle = (now - kv.Value.LastSeen) > IdleTtl; }
                if (idle) _activity.TryRemove(kv.Key, out _);
            }
        }

        //  Per-PID deletion tracker 

        private sealed class PidDeletionActivity
        {
            private readonly Queue<DateTime> _timestamps = new();
            private readonly Queue<(DateTime Timestamp, string Path)> _sample = new();

            public DateTime LastSeen { get; private set; } = DateTime.UtcNow;
            public int Count => _timestamps.Count;
            public bool ObservationEmitted { get; set; }
            public bool KillEmitted { get; set; }
            public bool ThresholdActive { get; set; }
            public int EventsSinceEvidenceEvaluation { get; set; }

            public void Record(DateTime when, string path, int maxSamples)
            {
                _timestamps.Enqueue(when);
                if (!string.IsNullOrWhiteSpace(path))
                {
                    _sample.Enqueue((when, path));
                    while (_sample.Count > maxSamples) _sample.Dequeue();
                }
                LastSeen = when;
            }

            public void Prune(DateTime now, TimeSpan window)
            {
                var cutoff = now - window;
                while (_timestamps.Count > 0 && _timestamps.Peek() < cutoff) _timestamps.Dequeue();
                while (_sample.Count > 0 && _sample.Peek().Timestamp < cutoff) _sample.Dequeue();
            }

            public List<string> SamplePaths() => _sample.Select(s => s.Path).ToList();
        }
    }
}
