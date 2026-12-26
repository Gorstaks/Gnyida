using System;
using System.Collections.Generic;
using System.IO;

namespace Gnyida.Core
{
    /// <summary>
    /// Reports every start of the Windows dial-up / VPN and Remote Desktop clients
    /// (rasdial, rasphone, rasautou, mstsc). Malware uses rasdial to bring up its own VPN or dial-up
    /// route, and mstsc with a crafted .rdp (drive and clipboard redirection) to copy files out to an
    /// attacker's RDP server. On a machine whose owner never uses these tools, a start is worth a line
    /// in the log.
    ///
    /// Event-driven: it sees every <see cref="ProcessTelemetry"/> start (ETW, WMI fallback, Prefetch for
    /// processes that already exited), so a one-second rasdial run is still reported, unlike a polling
    /// sweep. A copy outside System32/SysWOW64 is named in the evidence and scored higher, because the
    /// real binaries only live there. Tier2 / LogOnly unconditionally: a tool name alone never authorizes
    /// a response. The engine's per-rule, per-PID dedup window removes duplicates from the several
    /// process sources.
    /// </summary>
    [RuleCategory(DetectionCategory.LateralMovement)]
    public class RemoteDialToolRule : IDetectionRule
    {
        public string Name => "RemoteDialToolRule";

        private static readonly Dictionary<string, string> Tools = new(StringComparer.OrdinalIgnoreCase)
        {
            ["rasdial"]  = "dial-up/VPN dialer",
            ["rasphone"] = "dial-up/VPN phonebook dialer",
            ["rasautou"] = "RAS auto-dial helper",
            ["mstsc"]    = "Remote Desktop client",
        };

        /// <summary>Tool stem from the image path, else the process name; "" when not a watched tool.</summary>
        internal static string ToolStem(string? imagePath, string? processName)
        {
            string candidate = "";
            try
            {
                if (!string.IsNullOrEmpty(imagePath) && imagePath!.IndexOfAny(Path.GetInvalidPathChars()) < 0)
                    candidate = Path.GetFileNameWithoutExtension(imagePath);
            }
            catch (ArgumentException) { candidate = ""; }
            if (string.IsNullOrEmpty(candidate)) candidate = processName ?? "";
            if (candidate.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                candidate = candidate.Substring(0, candidate.Length - 4);
            return Tools.ContainsKey(candidate) ? candidate.ToLowerInvariant() : "";
        }

        public DetectionEvent? Evaluate(FusedTelemetryContext context)
        {
            if (context.TriggeringEvent is not ProcessTelemetry pt) return null;
            if (pt.IsScriptBlockText) return null; // script text naming a tool is not a run of it

            string stem = ToolStem(pt.ImagePath, pt.ProcessName);
            if (stem.Length == 0) return null;

            bool hasPath = !string.IsNullOrEmpty(pt.ImagePath) && pt.ImagePath.IndexOf('\\') >= 0;
            bool systemCopy = hasPath && SecurityValidation.IsWindowsSystemImage(pt.ImagePath);
            bool foreignCopy = hasPath && !systemCopy;

            var cmd = pt.CommandLine ?? "";
            var truncated = cmd.Length > 200 ? cmd.Substring(0, 200) + "..." : cmd;
            string where = foreignCopy ? $" from NON-SYSTEM path '{pt.ImagePath}'" :
                           hasPath ? $" ('{pt.ImagePath}')" : "";

            var metadata = new Dictionary<string, string>
            {
                ["Tool"] = stem,
                ["SystemCopy"] = systemCopy ? "true" : "false",
            };
            if (!string.IsNullOrEmpty(pt.ParentProcessName)) metadata["ParentProcess"] = pt.ParentProcessName;
            if (pt.ParentProcessId > 0) metadata["ParentPid"] = pt.ParentProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture);

            return new DetectionEvent
            {
                RuleName           = "Remote Access: Dial-up/VPN or RDP Client Started",
                ProcessName        = pt.ProcessName,
                ProcessId          = pt.ProcessId,
                SignalType         = SignalType.SuspiciousProcess,
                Confidence         = foreignCopy ? 0.70 : 0.50,
                Tier               = DetectionTier.Tier2Indicator,
                AuthorizedResponse = ResponseAction.LogOnly,
                Evidence           = $"{Tools[stem]} '{stem}' (PID {pt.ProcessId}) started{where}" +
                                     (string.IsNullOrEmpty(pt.ParentProcessName) ? "" : $", parent '{pt.ParentProcessName}' (PID {pt.ParentProcessId})") +
                                     (truncated.Length > 0 ? $", command line: {truncated}" : ""),
                Reasoning          = "rasdial/rasphone can bring up an attacker-controlled VPN or dial-up route; mstsc with a " +
                                     "crafted .rdp can copy files out through drive redirection. Tier2 indicator only " +
                                     "(LogOnly): a tool start alone never authorizes a response; it feeds correlation.",
                Metadata           = metadata
            };
        }
    }
}
