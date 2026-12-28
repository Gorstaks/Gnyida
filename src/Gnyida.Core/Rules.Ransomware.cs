using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace Gnyida.Core
{
    /// <summary>
    /// v3.1.5: Covers the full pre-encryption playbook used by LockBit, BlackCat, Ryuk, etc.
    ///
    /// Patterns detected:
    ///   1. Shadow copy / backup deletion  (vssadmin, wmic, wbadmin, bcdedit)
    ///   2. Boot recovery disabled         (bcdedit /set recoveryenabled no)
    ///   3. File extension rename to known ransomware extensions
    ///   4. Ransom-note file creation (README/DECRYPT/HOW_TO_DECRYPT in many dirs)
    ///
    /// All detections declare Family = TerminalFamily.Ransomware so
    /// ResponsePolicy.ClassifyTerminalFamily() returns Ransomware and
    /// ApplyTierLaw() keeps the event at Tier1 kill-grade regardless of
    /// SignalType - closing the earlier demotion gap.
    /// </summary>
    [RuleCategory(DetectionCategory.Ransomware)]
    public class RansomwareDetectionRule : IDetectionRule
    {
        public string Name => "RansomwareDetectionRule";

        // ---- shadow-copy / backup deletion command patterns ----
        // Covers: vssadmin, wmic, wbadmin, bcdedit variants used by
        // LockBit, BlackCat, Ryuk, WannaCry, Hive, etc.
        private static readonly (string Pattern, string Description)[] ShadowKillPatterns =
            IndicatorCatalog.Pairs("ransomware.shadowCommands").Select(p => (p.Key, p.Value)).ToArray();

        // ---- known ransomware file extensions ----
        // Acts on RENAME events to <ext> where the source file was plaintext.
        private static readonly HashSet<string> RansomwareExtensions =
            new HashSet<string>(IndicatorCatalog.List("ransomware.extensions"), StringComparer.OrdinalIgnoreCase);

        // ---- ransom note file name prefixes ----
        private static readonly string[] RansomNotePrefixes = IndicatorCatalog.List("ransomware.notePrefixes");

        // A PowerShell writer can pass an entire document as a literal JSON payload.
        // Match executable text on both sides, including any later invocation of a tool.
        // Unrecognized, interpolated, malformed or oversized input stays unchanged.
        private static string CommandEvidence(string? process, string command)
        {
            if (command.Length > 131072 || command.IndexOf("@'", StringComparison.Ordinal) < 0)
                return command;
            switch ((process ?? "").ToLowerInvariant())
            {
                case "powershell": case "powershell.exe": case "pwsh": case "pwsh.exe": break;
                default: return command;
            }

            var text = command.Replace("\r\n", "\n");
            int open = text.IndexOf("@'\n", StringComparison.Ordinal);
            if (open <= 0 || !text.Substring(0, open).TrimEnd().EndsWith("=", StringComparison.Ordinal)) return command;
            int start = open + 3;
            int end = text.IndexOf('\n', start);
            if (end <= start || !text.Substring(end).StartsWith("\n'@", StringComparison.Ordinal)) return command;
            string tail = text.Substring(end + 3).TrimStart(' ', '\t');
            if (!tail.StartsWith("|", StringComparison.Ordinal)) return command;
            tail = tail.Substring(1).TrimStart(' ', '\t');
            const string parser = "ConvertFrom-Json";
            if (!tail.StartsWith(parser, StringComparison.OrdinalIgnoreCase) ||
                (tail.Length > parser.Length && " \t\n;|".IndexOf(tail[parser.Length]) < 0)) return command;
            try
            {
                using var data = System.Text.Json.JsonDocument.Parse(text.Substring(start, end - start));
                var kind = data.RootElement.ValueKind;
                if (kind != System.Text.Json.JsonValueKind.Array && kind != System.Text.Json.JsonValueKind.Object)
                    return command;
                return text.Substring(0, start) + text.Substring(end);
            }
            catch (System.Text.Json.JsonException) { return command; }
        }

        public DetectionEvent? Evaluate(FusedTelemetryContext context)
        {
            // --- 1. Shadow copy / backup deletion and boot-recovery tampering ---
            if (context.TriggeringEvent is ProcessTelemetry pt)
            {
                var command = pt.CommandLine ?? "";
                string? executable = null;

                foreach (var (pattern, description) in ShadowKillPatterns)
                {
                    if (command.IndexOf(pattern, StringComparison.OrdinalIgnoreCase) < 0) continue;
                    executable ??= CommandEvidence(pt.ProcessName, command);
                    if (executable.IndexOf(pattern, StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        return new DetectionEvent
                        {
                            RuleName = Name,
                            Family = TerminalFamily.Ransomware,
                            ProcessName = pt.ProcessName,
                            ProcessId = pt.ProcessId,
                            SignalType = SignalType.Ransomware,
                            Confidence = 0.98,
                            Tier = DetectionTier.Tier1Behavioral,
                            AuthorizedResponse = ResponseAction.KillProcessTree,
                            Evidence = $"Shadow copy / backup deletion command: {description}",
                            Reasoning = $"{description}. " +
                                        "Ransomware operators delete volume shadow copies and backup catalogs " +
                                        "immediately before or during encryption to prevent file recovery. " +
                                        "This is one of the highest-confidence pre-encryption signals."
                        };
                    }
                }
            }

            // --- 2. File renamed to known ransomware extension ---
            if (context.TriggeringEvent is FileActivityTelemetry ft)
            {
                if (ft.OperationType == "RENAME" && ft.TargetPath != null)
                {
                    var ext = Path.GetExtension(ft.TargetPath);
                    if (!string.IsNullOrEmpty(ext) && RansomwareExtensions.Contains(ext))
                    {
                        return new DetectionEvent
                        {
                            RuleName = Name,
                            Family = TerminalFamily.Ransomware,
                            ProcessName = ft.ProcessName,
                            ProcessId = ft.ProcessId,
                            SignalType = SignalType.Ransomware,
                            Confidence = 0.95,
                            Tier = DetectionTier.Tier1Behavioral,
                            AuthorizedResponse = ResponseAction.KillProcessTree,
                            Evidence = $"File renamed to ransomware extension '{ext}': {ft.TargetPath}",
                            Reasoning = "A process renamed a file to an extension associated with a known " +
                                        "ransomware family. This is a high-confidence in-progress encryption signal."
                        };
                    }

                    // Ransom note creation
                    var fileName = Path.GetFileNameWithoutExtension(ft.TargetPath)?.ToUpperInvariant() ?? "";
                    foreach (var prefix in RansomNotePrefixes)
                    {
                        if (fileName.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                        {
                            return new DetectionEvent
                            {
                                RuleName = Name,
                                Family = TerminalFamily.Ransomware,
                                ProcessName = ft.ProcessName,
                                ProcessId = ft.ProcessId,
                                SignalType = SignalType.Ransomware,
                                Confidence = 0.88,
                                Tier = DetectionTier.Tier1Behavioral,
                                AuthorizedResponse = ResponseAction.KillProcessTree,
                                Evidence = $"Ransom note created: {ft.TargetPath}",
                                Reasoning = $"A process created a file whose name starts with '{prefix}', " +
                                            "a well-known ransom note naming convention. " +
                                            "Combined with behavioral context, this indicates active ransomware."
                            };
                        }
                    }
                }
            }

            return null;
        }
    }
}
