// NetworkIntegrity - userland coverage for UDP, ICMP, WFP net-event subscription,
// non-TCP/UDP IP protocols, and VoIP signaling/RTP-like binds.
// No kernel driver, no WinDivert, no raw sniffer, no audit-policy mutation.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core
{

    internal static class ProtocolProcessLookup
    {
        public static (string name, string? path) Resolve(int pid, ProcessAncestryCache? ancestry)
        {
            string name = "";
            string? path = null;
            if (ancestry != null)
            {
                try
                {
                    var info = ancestry.GetProcessInfo(pid);
                    if (!string.IsNullOrEmpty(info.name) &&
                        !info.name.Equals("unknown", StringComparison.OrdinalIgnoreCase))
                        name = info.name;
                    if (!string.IsNullOrEmpty(info.imagePath))
                        path = info.imagePath;
                }
                catch (Exception ex) { /* ancestry miss is non-fatal */ BestEffort.Debug(ex, "ProtocolProcessLookup.Resolve #1"); }
            }

            if (string.IsNullOrEmpty(name) || string.IsNullOrEmpty(path))
            {
                try
                {
                    using var p = Process.GetProcessById(pid);
                    if (string.IsNullOrEmpty(name)) name = p.ProcessName;
                }
                catch (Exception ex) { /* process exited */ BestEffort.Debug(ex, "ProtocolProcessLookup.Resolve #2"); }
                try { path ??= SecurityValidation.GetProcessImagePath(pid); }
                catch (Exception ex) { /* path unavailable */ BestEffort.Debug(ex, "ProtocolProcessLookup.Resolve #3"); }
            }

            if (string.IsNullOrEmpty(name)) name = "unknown";
            return (name, path);
        }

        public static string NameFromPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return "unknown";
            try
            {
                var file = System.IO.Path.GetFileNameWithoutExtension(path);
                return string.IsNullOrEmpty(file) ? "unknown" : file;
            }
            catch { return "unknown"; }
        }
    }
}
