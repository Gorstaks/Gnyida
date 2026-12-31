using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Gnyida.Core
{
    /// <summary>PID plus creation time identifies a process. Dead entries are evidence only.</summary>
    public class ProcessAncestryCache : IDisposable
    {
        internal sealed class Identity
        {
            public int Pid { get; set; }
            public int ParentPid { get; set; }
            public string Name { get; set; } = "";
            public string ImagePath { get; set; } = "";
            public long CreationTicks { get; set; }
        }
        private sealed class Entry
        {
            public Identity Process { get; set; } = new();
            public DateTimeOffset? DeadSince { get; set; }
        }
        private readonly object _gate = new();
        private readonly Dictionary<int, Entry> _cache = new();
        private readonly Func<int, Identity?> _readIdentity;
        private readonly System.Threading.Timer? _refreshTimer;
        private readonly ILogger<ProcessAncestryCache> _logger;
        private static readonly TimeSpan Retention = TimeSpan.FromSeconds(60);

        public ProcessAncestryCache(ILogger<ProcessAncestryCache>? logger = null)
            : this(pid => ReadIdentity(pid, logger ?? NullLogger<ProcessAncestryCache>.Instance), true, logger) { }
        internal ProcessAncestryCache(Func<int, Identity?> readIdentity, bool refresh, ILogger<ProcessAncestryCache>? logger = null)
        {
            _readIdentity = readIdentity;
            _logger = logger ?? NullLogger<ProcessAncestryCache>.Instance;
            if (refresh)
            {
                SafeRefresh();
                _refreshTimer = new System.Threading.Timer(_ => SafeRefresh(), null, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5));
            }
        }

        private const uint ProcessQueryLimitedInformation = 0x1000;
        private const int ErrorInvalidParameter = 87;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessTimes(IntPtr process, out long creation, out long exit, out long kernel, out long user);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "QueryFullProcessImageNameW")]
        private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder path, ref int size);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        /// <summary>
        /// Every lookup reads live identity. The previous reader called Process.GetProcessById twice, and each
        /// call snapshots every process on the system; with per-connection lookups from the network monitors this
        /// was the service's largest CPU cost. This reader opens one QUERY_LIMITED handle and reads creation time,
        /// exit state, parent and image path from it. While the handle is open the PID cannot be reused, so all
        /// fields belong to one process without the old double read. Falls back to the snapshot reader only when
        /// the image path cannot be read from the handle.
        /// </summary>
        private static Identity? ReadIdentity(int pid, ILogger<ProcessAncestryCache> logger)
        {
            if (pid <= 0) return null;
            IntPtr handle = NativeResolver.OpenProcess(ProcessQueryLimitedInformation, false, pid);
            if (handle == IntPtr.Zero)
            {
                int error = Marshal.GetLastWin32Error();
                // Exited (87) or not openable: the old reader also returned no live identity for both.
                if (error != ErrorInvalidParameter) logger.LogDebug("Process identity unavailable for PID {Pid} (open error {Error})", pid, error);
                return null;
            }
            try
            {
                if (!GetProcessTimes(handle, out long created, out long exited, out _, out _) || created <= 0)
                    return null;
                // A handle keeps an exited process object alive; it is not a live process.
                if (exited != 0) return null;
                var builder = new StringBuilder(1024);
                int size = builder.Capacity;
                if (!QueryFullProcessImageName(handle, 0, builder, ref size) || size <= 0)
                    return ReadIdentityFromSnapshot(pid, logger);
                string imagePath = builder.ToString();
                var pbi = new ParentPidSpoofDetector.PROCESS_BASIC_INFORMATION();
                int status = NativeResolver.NtQueryInformationProcess(handle, 0, ref pbi, out _);
                return new Identity
                {
                    Pid = pid,
                    // Same value the snapshot reader produced (Process.StartTime converted to UTC).
                    CreationTicks = DateTime.FromFileTime(created).ToUniversalTime().Ticks,
                    Name = ShortProcessName(imagePath),
                    ParentPid = status == 0 ? pbi.InheritedFromUniqueProcessId.ToInt32() : 0,
                    ImagePath = imagePath
                };
            }
            finally { CloseHandle(handle); }
        }

        /// <summary>Process.ProcessName semantics: file name with a trailing ".exe" removed, other extensions kept.</summary>
        internal static string ShortProcessName(string imagePath)
        {
            string name;
            try { name = System.IO.Path.GetFileName(imagePath); }
            catch (ArgumentException) { return ""; }
            return name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name.Substring(0, name.Length - 4) : name;
        }

        private static Identity? ReadIdentityFromSnapshot(int pid, ILogger<ProcessAncestryCache> logger)
        {
            try
            {
                using var process = Process.GetProcessById(pid);
                long created = process.StartTime.ToUniversalTime().Ticks;
                var pbi = new ParentPidSpoofDetector.PROCESS_BASIC_INFORMATION();
                int status = NativeResolver.NtQueryInformationProcess(process.Handle, 0, ref pbi, out _);
                string imagePath = SecurityValidation.GetProcessImagePath(pid) ?? "";
                using var verify = Process.GetProcessById(pid);
                if (verify.StartTime.ToUniversalTime().Ticks != created) return null;
                return new Identity
                {
                    Pid = pid, CreationTicks = created, Name = process.ProcessName,
                    ParentPid = status == 0 ? pbi.InheritedFromUniqueProcessId.ToInt32() : 0,
                    ImagePath = imagePath
                };
            }
            catch (Exception ex) when (ex is ArgumentException || ex is InvalidOperationException || ex is System.ComponentModel.Win32Exception)
            {
                logger.LogDebug(ex, "Process identity unavailable for PID {Pid}", pid);
                return null;
            }
        }

        private void SafeRefresh()
        {
            try { RefreshCache(); }
            catch (Exception ex) { _logger.LogDebug(ex, "Process ancestry refresh unavailable"); }
        }

        private void RefreshCache()
        {
            var living = new HashSet<int>();
            foreach (var process in Process.GetProcesses())
            {
                using (process)
                {
                    int pid;
                    try { pid = process.Id; }
                    catch (InvalidOperationException) { continue; }
                    living.Add(pid);
                    TryGetLiveProcessInfo(pid, out _);
                }
            }
            PruneDeadEntries(living, DateTimeOffset.UtcNow);
        }

        internal void PruneDeadEntries(ISet<int> living, DateTimeOffset now)
        {
            lock (_gate)
            {
                foreach (var pid in _cache.Keys.ToArray())
                {
                    var entry = _cache[pid];
                    if (living.Contains(pid)) continue;
                    entry.DeadSince ??= now;
                    if (now - entry.DeadSince.Value >= Retention) _cache.Remove(pid);
                }
            }
        }

        public void RecordProcessStart(int pid, int parentPid, string processName, string imagePath)
        {
            // The OS read is slow (it enumerates every process) and must not run under _gate: callers on
            // many threads used to queue and spin on the lock behind it. Only the cache update is serialized.
            var live = _readIdentity(pid);
            // Delayed telemetry for a different image cannot overwrite live identity.
            if (live != null && (live.CreationTicks <= 0 ||
                !SameName(live.Name, processName) ||
                (!string.IsNullOrEmpty(imagePath) && !string.IsNullOrEmpty(live.ImagePath) &&
                 !string.Equals(imagePath, live.ImagePath, StringComparison.OrdinalIgnoreCase)))) return;
            live ??= new Identity { Pid = pid, Name = processName, ImagePath = imagePath ?? "" };
            live.ParentPid = parentPid;
            lock (_gate)
            {
                // A concurrent reader may already have stored a newer process on this PID; keep it.
                if (live.CreationTicks > 0 && _cache.TryGetValue(pid, out var existing) &&
                    existing.Process.CreationTicks > live.CreationTicks) return;
                _cache[pid] = new Entry { Process = live };
            }
        }

        private static bool SameName(string left, string right)
        {
            string Normalize(string name) => name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name[..^4] : name;
            return string.Equals(Normalize(left), Normalize(right), StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>Live generation-validated data only; never returns retained history on failure.</summary>
        public bool TryGetLiveProcessInfo(int pid, out (int parentId, string name, string imagePath) info)
        {
            info = (0, "unknown", "");
            // Read outside _gate (see RecordProcessStart); validate and update under it.
            var live = _readIdentity(pid);
            if (live == null || live.CreationTicks <= 0) return false;
            lock (_gate)
            {
                if (!_cache.TryGetValue(pid, out var entry) || entry.Process.CreationTicks != live.CreationTicks)
                {
                    // This read raced with PID reuse and another thread already stored the newer process.
                    // The read describes a process that no longer owns the PID: fail closed.
                    if (entry != null && entry.Process.CreationTicks > live.CreationTicks) return false;
                    _cache[pid] = entry = new Entry { Process = live };
                }
                entry.DeadSince = null;
                info = (entry.Process.ParentPid, live.Name, live.ImagePath);
                return true;
            }
        }

        // TCP tables report the owner PID. Never substitute its parent or retained history.
        internal string SocketOwnerName(int pid)
        {
            if (pid == 4) return "System";
            if (pid <= 0 || !TryGetLiveProcessInfo(pid, out var owner) || string.IsNullOrWhiteSpace(owner.name))
                return "unknown";
            return owner.name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? owner.name[..^4] : owner.name;
        }

        public (int parentId, string name) GetParent(int pid)
        {
            var info = GetProcessInfo(pid);
            var parent = GetProcessInfo(info.parentId);
            return (info.parentId, parent.name);
        }

        public (int parentId, string name, string imagePath) GetProcessInfo(int pid)
        {
            if (TryGetLiveProcessInfo(pid, out var info)) return info;
            // Historical data remains available for evidence, never response targeting.
            lock (_gate)
                return _cache.TryGetValue(pid, out var entry)
                    ? (entry.Process.ParentPid, entry.Process.Name, entry.Process.ImagePath) : (0, "unknown", "");
        }
        public void Stop() => Dispose();
        public void Dispose() => _refreshTimer?.Dispose();
    }
}
