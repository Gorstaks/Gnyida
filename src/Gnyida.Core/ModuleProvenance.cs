using System;
using System.Collections.Concurrent;
using System.IO;

namespace Gnyida.Core
{
    /// <summary>
    /// Records which process created a loadable module (DLL, OCX, ...) inside a Temp folder, from
    /// Kernel-File NameCreate events, so <see cref="DllUnloadEngine"/> can tell an installer that
    /// extracted its own helper DLLs from a module planted by someone else.
    ///
    /// Installers (NSIS System.dll / nsExec.dll in %TEMP%\nsXXXX.tmp, vendor self-extractors, WiX/Burn
    /// engines in Windows\Temp) extract DLLs into a Temp subfolder and then load them. The loader's
    /// image is not in that folder, so <see cref="ModuleIdentity.Evaluate"/> returns
    /// "user-writable-drop" and the engine used to kill the installer and quarantine its files.
    ///
    /// A module counts as self-extracted only when, for the exact same path:
    ///   - the creating process is the loading process (same PID and creation time), or
    ///   - the creating process is one of the loader's first <see cref="MaxAncestorDepth"/> ancestors
    ///     (same PID and creation time) and the loader is not a Windows binary. A dropper that writes
    ///     payload.dll and starts rundll32/regsvr32/a script host on it is therefore still denied.
    /// Never self-extracted: hijack/sideload names, servicing-name impersonation, paths outside a
    /// Temp folder, unknown creator, expired record (<see cref="EntryLifetime"/>), unknown or reused
    /// process identity. A self-extracted module is downgraded to an observe-only review; it is
    /// never trusted. Limitation: an in-place overwrite by another process after creation does not
    /// raise NameCreate, so it is not seen here.
    /// </summary>
    internal static class ModuleProvenance
    {
        internal const int MaxEntries = 4096;
        internal const int MaxAncestorDepth = 4;
        internal static readonly TimeSpan EntryLifetime = TimeSpan.FromMinutes(30);

        private readonly struct Creator
        {
            public Creator(int pid, long creationTime, DateTime recordedUtc)
            {
                Pid = pid;
                CreationTime = creationTime;
                RecordedUtc = recordedUtc;
            }

            public int Pid { get; }
            public long CreationTime { get; }
            public DateTime RecordedUtc { get; }
        }

        private static readonly ConcurrentDictionary<string, Creator> Creators = new(StringComparer.Ordinal);

        /// <summary>Parent PID lookup (set by <see cref="EtwEventDispatcher"/>). Null: only an exact creator match counts.</summary>
        internal static Func<int, int>? ParentResolver;

        /// <summary>Process creation time (FILETIME); 0 when the process is gone or unreadable.</summary>
        internal static Func<int, long> CreationTimeResolver = WindowsProcessTreeOperations.GetCreationTime;

        /// <summary>Clock, replaceable in tests.</summary>
        internal static Func<DateTime> UtcNow = () => DateTime.UtcNow;

        internal static int Count => Creators.Count;

        internal static void ResetForTests()
        {
            Creators.Clear();
            ParentResolver = null;
            CreationTimeResolver = WindowsProcessTreeOperations.GetCreationTime;
            UtcNow = () => DateTime.UtcNow;
        }

        /// <summary>A loadable module under a Temp folder (user %TEMP%, Windows\Temp, any "\temp\" segment).</summary>
        internal static bool IsTempModulePath(string? path)
        {
            if (!ModuleIdentity.IsModuleFileName(path)) return false;
            var key = Key(path);
            return key.IndexOf(@"\temp\", StringComparison.Ordinal) >= 0;
        }

        /// <summary>
        /// Lower-case path without its volume, so a Kernel-File device path
        /// (\Device\HarddiskVolume3\Users\...) and a DOS path (C:\Users\...) of the same file match.
        /// </summary>
        internal static string Key(string? path)
        {
            var p = ModuleIdentity.Normalize(path);
            if (p.Length == 0) return "";
            if (p.StartsWith(@"\device\", StringComparison.Ordinal))
            {
                int next = p.IndexOf('\\', 8);
                return next > 0 ? p.Substring(next) : "";
            }
            if (p.Length >= 2 && p[1] == ':')
                return p.Substring(2);
            return p;
        }

        /// <summary>Kernel-File NameCreate: remember who created a Temp module. Cheap no-op for anything else.</summary>
        public static void RecordCreate(string? path, int creatorPid)
        {
            if (creatorPid <= 4 || !IsTempModulePath(path)) return;
            long created;
            try { created = CreationTimeResolver(creatorPid); }
            catch { return; }
            if (created <= 0) return; // unknown identity: record nothing (fail closed)

            var now = UtcNow();
            if (Creators.Count >= MaxEntries)
            {
                foreach (var entry in Creators)
                    if (now - entry.Value.RecordedUtc > EntryLifetime)
                        Creators.TryRemove(entry.Key, out _);
                if (Creators.Count >= MaxEntries)
                    Creators.Clear(); // worst case: a later load is evaluated without provenance (denied as before)
            }
            Creators[Key(path)] = new Creator(creatorPid, created, now);
        }

        /// <summary>
        /// True when <paramref name="loaderPid"/> (or, for a non-Windows loader, one of its ancestors)
        /// created <paramref name="modulePath"/> in a Temp folder. See the class remarks for the rules.
        /// </summary>
        public static bool IsSelfExtracted(string? modulePath, int loaderPid, string? loaderImagePath)
        {
            if (loaderPid <= 4 || !IsTempModulePath(modulePath)) return false;
            if (DllUnloadEngine.IsSideloadTargetFileName(modulePath) ||
                ModuleIdentity.IsServicingImpersonationName(modulePath))
                return false;
            if (!Creators.TryGetValue(Key(modulePath), out var creator)) return false;
            if (UtcNow() - creator.RecordedUtc > EntryLifetime) return false;

            try
            {
                if (creator.Pid == loaderPid)
                {
                    long loaderCreated = CreationTimeResolver(loaderPid);
                    return loaderCreated > 0 && loaderCreated == creator.CreationTime;
                }

                // rundll32 / regsvr32 / script hosts started on a dropped DLL: the dropper is an
                // ancestor, but a Windows binary never extracts installer payloads for its parent.
                if (IsWindowsBinary(loaderImagePath)) return false;

                var parentOf = ParentResolver;
                if (parentOf == null) return false;

                int pid = loaderPid;
                for (int depth = 0; depth < MaxAncestorDepth; depth++)
                {
                    int parent = parentOf(pid);
                    if (parent <= 4 || parent == pid) return false;
                    if (parent == creator.Pid)
                    {
                        long parentCreated = CreationTimeResolver(parent);
                        return parentCreated > 0 && parentCreated == creator.CreationTime;
                    }
                    pid = parent;
                }
                return false;
            }
            catch
            {
                return false;
            }
        }

        private static bool IsWindowsBinary(string? imagePath)
        {
            var image = ModuleIdentity.Normalize(imagePath);
            if (image.Length == 0) return true; // unknown loader: no ancestor grant
            string win;
            try { win = ModuleIdentity.Normalize(Environment.GetFolderPath(Environment.SpecialFolder.Windows)); }
            catch { return true; }
            if (win.Length == 0) return true;
            if (!image.StartsWith(win + @"\", StringComparison.Ordinal)) return false;
            // A binary under Windows\Temp is an extracted installer stage, not a Windows binary.
            return !image.StartsWith(Path.Combine(win, "temp") + @"\", StringComparison.Ordinal);
        }
    }
}
