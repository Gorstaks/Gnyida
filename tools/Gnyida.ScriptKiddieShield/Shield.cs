using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using Microsoft.Win32;

namespace ScriptKiddieShield
{
    /// <summary>
    /// Runtime layer. Polls the process list, suspends each new process while it is checked,
    /// kills it if it matches a rule. Also keeps the static policy applied and cleans autoruns.
    /// </summary>
    internal sealed class Shield : IDisposable
    {
        private readonly bool _audit;
        private readonly int _selfPid = Process.GetCurrentProcess().Id;
        private readonly HashSet<int> _seen = new HashSet<int>();
        private volatile bool _stop;
        private Thread _procThread, _maintThread, _engineThread;
        private string[] _allow = new string[0];
        private DateTime _allowLoaded = DateTime.MinValue;
        private readonly object _allowLock = new object();

        // PowerShell engine host watch (see Rules.EvaluateEngineHost).
        private sealed class EngineWatch
        {
            public DateTime FirstSeen;
            public DateTime LastScan;
            public bool Cleared;   // image is an allowed host, or already reported; never scanned again
            public string Exe;
        }
        private readonly Dictionary<int, EngineWatch> _engine = new Dictionary<int, EngineWatch>();
        private string _gnyidaDir;
        private DateTime _gnyidaDirRead = DateTime.MinValue;
        private const int EngineCycleMs = 250;
        private static readonly TimeSpan EngineNewWindow = TimeSpan.FromSeconds(15);
        private static readonly TimeSpan EngineRescan = TimeSpan.FromSeconds(5);

        public static readonly string AllowFile = Path.Combine(Logger.Dir, "allowlist.txt");
        private static readonly string QuarantineDir = Path.Combine(Logger.Dir, "quarantine");

        private static readonly HashSet<string> NeverSuspend = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
            "lsaiso.exe", "fontdrvhost.exe", "dwm.exe", "memcompression", "secure system", "svchost.exe", "conhost.exe",
            "msmpeng.exe", "nissrv.exe", "sihost.exe", "ctfmon.exe", "explorer.exe", "taskhostw.exe", "runtimebroker.exe"
        };

        private static readonly string[] RunKeys =
        {
            @"Software\Microsoft\Windows\CurrentVersion\Run",
            @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            @"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
            @"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce"
        };

        private static readonly string[] HostScriptExt = { ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".sct", ".wsc" };

        public Shield(bool audit) { _audit = audit; }

        public void Start()
        {
            PrepareDataDir();
            Logger.Write("Shield started. Mode: " + (_audit ? "AUDIT (log only)" : "BLOCK"));

            int changed = ApplyPolicy();
            Logger.Write("Policy applied at startup (" + changed + " values written)");

            foreach (int pid in ProcInfo.Snapshot().Keys) _seen.Add(pid); // leave pre-existing processes alone

            _procThread = new Thread(ProcLoop) { IsBackground = true, Priority = ThreadPriority.AboveNormal };
            _procThread.Start();
            _engineThread = new Thread(EngineLoop) { IsBackground = true, Priority = ThreadPriority.AboveNormal };
            _engineThread.Start();
            _maintThread = new Thread(MaintLoop) { IsBackground = true };
            _maintThread.Start();
        }

        public void Dispose()
        {
            _stop = true;
            Logger.Write("Shield stopping");
        }

        private int ApplyPolicy()
        {
            try
            {
                int fail;
                int c = Policy.Apply(Policy.Build(Policy.InstalledExe), out fail);
                if (fail > 0) Logger.Write("Policy apply: " + fail + " operations failed");
                return c;
            }
            catch (Exception ex) { Logger.Write("Policy apply error: " + ex.Message); return 0; }
        }

        // ---------------------------------------------------------------- data folder

        private static void PrepareDataDir()
        {
            Directory.CreateDirectory(Logger.Dir);
            try
            {
                DirectorySecurity ds = new DirectorySecurity();
                ds.SetAccessRuleProtection(true, false);
                InheritanceFlags inh = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
                ds.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
                ds.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
                ds.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.ReadAndExecute, inh, PropagationFlags.None, AccessControlType.Allow));
                Directory.SetAccessControl(Logger.Dir, ds);
            }
            catch (Exception ex) { Logger.Write("ACL on data folder failed: " + ex.Message); }

            if (!File.Exists(AllowFile))
                File.WriteAllText(AllowFile,
                    "# One entry per line. A process whose command line contains the text is never stopped by the runtime layer." + Environment.NewLine +
                    "# Safer (SRP) rules still apply; place trusted scripts under Program Files to satisfy both layers." + Environment.NewLine +
                    "# Example: E:\\Tools\\build.ps1" + Environment.NewLine);
        }

        // ---------------------------------------------------------------- processes

        private void ProcLoop()
        {
            while (!_stop)
            {
                try
                {
                    Dictionary<int, ProcRecord> snap = ProcInfo.Snapshot();
                    foreach (ProcRecord r in snap.Values)
                    {
                        if (_seen.Contains(r.Pid)) continue;
                        _seen.Add(r.Pid);
                        if (r.Pid == _selfPid || r.Pid <= 4) continue;
                        ProcRecord parent;
                        string parentName = snap.TryGetValue(r.ParentPid, out parent) ? parent.Name : null;
                        Inspect(r, parentName);
                    }
                    _seen.IntersectWith(snap.Keys);
                }
                catch (Exception ex) { Logger.Write("Process loop error: " + ex.Message); }
                Thread.Sleep(40);
            }
        }

        private void Inspect(ProcRecord r, string parentName)
        {
            IntPtr h = ProcInfo.Open(r.Pid, true);
            bool full = h != IntPtr.Zero;
            if (!full) { h = ProcInfo.Open(r.Pid, false); if (h == IntPtr.Zero) return; }

            bool suspended = false;
            try
            {
                if (full && !NeverSuspend.Contains(r.Name))
                    suspended = Native.NtSuspendProcess(h) == 0;

                string exe = ProcInfo.ImagePath(h) ?? r.Name;
                string cmd = full ? ProcInfo.CommandLine(h) : null;
                string reason = Rules.Evaluate(exe, cmd, parentName, ProcInfo.RunsAsAdministrator(h));
                if (reason == null) return;
                if (IsAllowed(cmd) && !reason.Contains(" running script ") && !reason.StartsWith("script host ", StringComparison.Ordinal)) return;

                string line = reason + " | pid " + r.Pid + " " + exe + " | parent " + (parentName ?? "?") + " (" + r.ParentPid + ") | " + Trim(cmd);
                if (_audit) { Logger.Write("AUDIT  would block: " + line); return; }

                if (Native.TerminateProcess(h, 1))
                {
                    suspended = false;
                    Logger.Write("BLOCKED " + line);
                }
                else
                    Logger.Write("FAILED to terminate pid " + r.Pid + " (" + line + ")");
            }
            catch (Exception ex) { Logger.Write("Inspect error pid " + r.Pid + ": " + ex.Message); }
            finally
            {
                if (suspended) try { Native.NtResumeProcess(h); } catch { }
                Native.CloseHandle(h);
            }
        }

        // ---------------------------------------------------------------- PowerShell engine hosts

        private void EngineLoop()
        {
            while (!_stop)
            {
                try
                {
                    DateTime now = DateTime.UtcNow;
                    RefreshGnyidaDir(now);
                    Dictionary<int, ProcRecord> snap = ProcInfo.Snapshot();
                    foreach (ProcRecord r in snap.Values)
                    {
                        if (_stop) break;
                        if (r.Pid == _selfPid || r.Pid <= 4 || NeverSuspend.Contains(r.Name)) continue;

                        EngineWatch w;
                        if (!_engine.TryGetValue(r.Pid, out w))
                        {
                            w = new EngineWatch();
                            w.FirstSeen = now;
                            w.LastScan = DateTime.MinValue;
                            _engine[r.Pid] = w;
                        }
                        if (w.Cleared) continue;

                        bool young = now - w.FirstSeen < EngineNewWindow;
                        if (!young && now - w.LastScan < EngineRescan) continue;
                        w.LastScan = now;
                        CheckEngineHost(r, w);
                    }
                    List<int> gone = new List<int>();
                    foreach (int pid in _engine.Keys) if (!snap.ContainsKey(pid)) gone.Add(pid);
                    foreach (int pid in gone) _engine.Remove(pid);
                }
                catch (Exception ex) { Logger.Write("Engine host loop error: " + ex.Message); }
                Thread.Sleep(EngineCycleMs);
            }
        }

        private void CheckEngineHost(ProcRecord r, EngineWatch w)
        {
            if (w.Exe == null)
            {
                IntPtr q = ProcInfo.Open(r.Pid, false);
                if (q == IntPtr.Zero) return;
                try { w.Exe = ProcInfo.ImagePath(q); } finally { Native.CloseHandle(q); }
                if (w.Exe == null) return;
                // Allowed hosts are decided by path alone, so they never need a module scan.
                if (Rules.EvaluateEngineHost(w.Exe, _gnyidaDir) == null) { w.Cleared = true; return; }
            }

            string module = ProcInfo.FindModule(r.Pid, Rules.EngineModulePrefix);
            if (string.IsNullOrEmpty(module)) return; // not loaded yet, or list unreadable: scan again later

            string reason = Rules.EvaluateEngineHost(w.Exe, _gnyidaDir);
            if (reason == null) { w.Cleared = true; return; }

            IntPtr h = ProcInfo.Open(r.Pid, true);
            bool full = h != IntPtr.Zero;
            if (!full) { h = ProcInfo.Open(r.Pid, false); if (h == IntPtr.Zero) return; }
            try
            {
                string cmd = full ? ProcInfo.CommandLine(h) : null;
                w.Cleared = true; // one decision per process
                if (IsAllowed(cmd) || IsAllowed(w.Exe)) { Logger.Write("ALLOWED (allowlist) " + reason + " | pid " + r.Pid + " " + w.Exe); return; }

                string line = reason + " | pid " + r.Pid + " " + w.Exe + " | module " + module + " | " + Trim(cmd);
                if (_audit) { Logger.Write("AUDIT  would block: " + line); return; }
                if (Native.TerminateProcess(h, 1)) Logger.Write("BLOCKED " + line);
                else { w.Cleared = false; Logger.Write("FAILED to terminate pid " + r.Pid + " (" + line + ")"); }
            }
            finally { Native.CloseHandle(h); }
        }

        /// <summary>
        /// Folder of the installed Gnyida service, read from its service configuration (writable only by
        /// administrators). Gnyida.PolicyHost.exe is exempt only at that exact location.
        /// </summary>
        private void RefreshGnyidaDir(DateTime now)
        {
            if (now - _gnyidaDirRead < TimeSpan.FromSeconds(30)) return;
            _gnyidaDirRead = now;
            string dir = null;
            try
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Gnyida"))
                {
                    string image = k == null ? null : k.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                    if (!string.IsNullOrEmpty(image))
                    {
                        image = Environment.ExpandEnvironmentVariables(image.Trim());
                        string exe = image.StartsWith("\"", StringComparison.Ordinal) ? image.Substring(1, Math.Max(0, image.IndexOf('"', 1) - 1)) : image.Split(' ')[0];
                        if (exe.Length > 0) dir = Path.GetDirectoryName(Path.GetFullPath(exe));
                    }
                }
            }
            catch (Exception ex) { Logger.Write("Gnyida service lookup failed: " + ex.Message); }
            if (!string.Equals(dir, _gnyidaDir, StringComparison.OrdinalIgnoreCase))
            {
                _gnyidaDir = dir;
                Logger.Write(dir == null ? "Gnyida service not found; no PowerShell engine host exception"
                                         : "PowerShell engine host exception: " + Path.Combine(dir, Rules.GnyidaPolicyHostExe));
            }
        }

        private bool IsAllowed(string cmd)
        {
            if (string.IsNullOrEmpty(cmd)) return false;
            lock (_allowLock) return IsAllowedLocked(cmd);
        }

        private bool IsAllowedLocked(string cmd)
        {
            try
            {
                DateTime t = File.GetLastWriteTimeUtc(AllowFile);
                if (t != _allowLoaded)
                {
                    List<string> l = new List<string>();
                    foreach (string raw in File.ReadAllLines(AllowFile))
                    {
                        string s = raw.Trim();
                        if (s.Length > 0 && !s.StartsWith("#", StringComparison.Ordinal)) l.Add(s.ToLowerInvariant());
                    }
                    _allow = l.ToArray();
                    _allowLoaded = t;
                }
            }
            catch { }
            string c = cmd.ToLowerInvariant();
            foreach (string a in _allow) if (c.Contains(a)) return true;
            return false;
        }

        private static string Trim(string s)
        {
            if (s == null) return "";
            return s.Length > 400 ? s.Substring(0, 400) + "..." : s;
        }

        // ---------------------------------------------------------------- maintenance

        private void MaintLoop()
        {
            while (!_stop)
            {
                for (int i = 0; i < 300 && !_stop; i++) Thread.Sleep(100); // ~30s, responsive to stop
                if (_stop) break;
                try { int c = ApplyPolicy(); if (c > 0) Logger.Write("Policy drift repaired (" + c + " values)"); } catch (Exception ex) { Logger.Write("Policy reapply error: " + ex.Message); }
                try { CheckAutoruns(); } catch (Exception ex) { Logger.Write("Autorun check error: " + ex.Message); }
                try { CheckStartupFolders(); } catch (Exception ex) { Logger.Write("Startup check error: " + ex.Message); }
                try { CheckDefenderTamper(); } catch (Exception ex) { Logger.Write("Defender check error: " + ex.Message); }
            }
        }

        private void CheckAutoruns()
        {
            List<RegistryKey> roots = new List<RegistryKey> { Registry.LocalMachine };
            foreach (string sid in Registry.Users.GetSubKeyNames())
            {
                if (sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase)) continue;
                try { RegistryKey k = Registry.Users.OpenSubKey(sid); if (k != null) roots.Add(k); } catch { }
            }
            foreach (RegistryKey root in roots)
            {
                foreach (string sub in RunKeys)
                {
                    try
                    {
                        using (RegistryKey k = root.OpenSubKey(sub, !_audit))
                        {
                            if (k == null) continue;
                            foreach (string name in k.GetValueNames())
                            {
                                string v = k.GetValue(name) as string;
                                string why = Rules.EvaluateAutorun(v);
                                if (why == null || IsAllowed(v)) continue;
                                if (_audit) { Logger.Write("AUDIT  autorun would be removed: " + root.Name + "\\" + sub + "\\" + name + " = " + Trim(v) + " (" + why + ")"); continue; }
                                k.DeleteValue(name, false);
                                Logger.Write("REMOVED autorun " + root.Name + "\\" + sub + "\\" + name + " = " + Trim(v) + " (" + why + ")");
                            }
                        }
                    }
                    catch { }
                }
                if (!ReferenceEquals(root, Registry.LocalMachine)) root.Close();
            }
        }

        private void CheckStartupFolders()
        {
            List<string> dirs = new List<string>
            {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Windows\Start Menu\Programs\Startup")
            };
            string usersRoot = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory), "Users");
            if (Directory.Exists(usersRoot))
                foreach (string u in Directory.GetDirectories(usersRoot))
                    dirs.Add(Path.Combine(u, @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"));

            foreach (string d in dirs)
            {
                if (!Directory.Exists(d)) continue;
                foreach (string f in Directory.GetFiles(d))
                {
                    if (Array.IndexOf(HostScriptExt, Path.GetExtension(f).ToLowerInvariant()) < 0) continue;
                    if (_audit) { Logger.Write("AUDIT  startup script would be quarantined: " + f); continue; }
                    try
                    {
                        Directory.CreateDirectory(QuarantineDir);
                        string dest = Path.Combine(QuarantineDir, DateTime.Now.ToString("yyyyMMddHHmmss") + "_" + Path.GetFileName(f) + ".quarantined");
                        File.Move(f, dest);
                        Logger.Write("QUARANTINED startup script " + f + " -> " + dest);
                    }
                    catch (Exception ex) { Logger.Write("Quarantine failed for " + f + ": " + ex.Message); }
                }
            }
        }

        private void CheckDefenderTamper()
        {
            string[] defenderOff =
            {
                @"SOFTWARE\Policies\Microsoft\Windows Defender|DisableAntiSpyware",
                @"SOFTWARE\Policies\Microsoft\Windows Defender|DisableAntiVirus",
                @"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection|DisableRealtimeMonitoring",
                @"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection|DisableBehaviorMonitoring",
                @"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection|DisableScriptScanning",
                @"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection|DisableIOAVProtection"
            };
            foreach (string item in defenderOff)
            {
                string[] p = item.Split('|');
                try
                {
                    using (RegistryKey k = Registry.LocalMachine.OpenSubKey(p[0], !_audit))
                    {
                        if (k == null) continue;
                        object v = k.GetValue(p[1]);
                        if (v is int && (int)v == 1)
                        {
                            if (_audit) { Logger.Write("AUDIT  Defender policy disabled: " + p[0] + "\\" + p[1]); continue; }
                            k.DeleteValue(p[1], false);
                            Logger.Write("RESTORED Defender policy: removed " + p[0] + "\\" + p[1]);
                        }
                    }
                }
                catch { }
            }
        }
    }
}
