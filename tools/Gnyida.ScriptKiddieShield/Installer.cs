using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using Microsoft.Win32;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;

namespace ScriptKiddieShield
{
    /// <summary>Installs the service through the service control manager API. No sc.exe, no schtasks.</summary>
    internal static class Installer
    {
        private static IntPtr OpenScm()
        {
            IntPtr scm = Native.OpenSCManagerW(null, null, Native.SC_MANAGER_ALL_ACCESS);
            if (scm == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            return scm;
        }

        private static void WaitStopped(IntPtr svc, int ms)
        {
            DateTime end = DateTime.UtcNow.AddMilliseconds(ms);
            Native.SERVICE_STATUS st;
            while (DateTime.UtcNow < end)
            {
                if (!Native.QueryServiceStatus(svc, out st) || st.dwCurrentState == Native.SERVICE_STOPPED) return;
                Thread.Sleep(200);
            }
        }

        private static void StopService(IntPtr svc)
        {
            Native.SERVICE_STATUS st;
            Native.ControlService(svc, Native.SERVICE_CONTROL_STOP, out st);
            WaitStopped(svc, 20000);
        }

        public static void Install(bool audit)
        {
            string self = Assembly.GetExecutingAssembly().Location;
            string target = Policy.InstalledExe;
            string binPath = "\"" + target + "\" service" + (audit ? " --audit" : "");

            IntPtr scm = OpenScm();
            try
            {
                IntPtr svc = Native.OpenServiceW(scm, ShieldService.Name, Native.SERVICE_ALL_ACCESS);
                if (svc != IntPtr.Zero) { StopService(svc); }

                Directory.CreateDirectory(Policy.InstallDir);
                if (!string.Equals(Path.GetFullPath(self), Path.GetFullPath(target), StringComparison.OrdinalIgnoreCase))
                {
                    for (int i = 0; ; i++)
                    {
                        try { File.Copy(self, target, true); break; }
                        catch (IOException) { if (i >= 20) throw; Thread.Sleep(500); }
                    }
                }

                if (svc == IntPtr.Zero)
                {
                    svc = Native.CreateServiceW(scm, ShieldService.Name, "Script Kiddie Shield", Native.SERVICE_ALL_ACCESS,
                        Native.SERVICE_WIN32_OWN_PROCESS, Native.SERVICE_AUTO_START, Native.SERVICE_ERROR_NORMAL,
                        binPath, null, IntPtr.Zero, null, null, null);
                    if (svc == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
                }
                else
                {
                    if (!Native.ChangeServiceConfigW(svc, Native.SERVICE_NO_CHANGE, Native.SERVICE_AUTO_START, Native.SERVICE_NO_CHANGE,
                        binPath, null, IntPtr.Zero, null, null, null, "Script Kiddie Shield"))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                }

                SetDescription(svc, "Blocks scripts and script-based attack chains (Safer policy + runtime guard).");
                SetRecovery(svc);

                // Apply the static layer now so protection is in force before the service even starts.
                int fail;
                int changed = Policy.Apply(Policy.Build(target), out fail);
                Logger.Write("Installed to " + target + (audit ? " (audit mode)" : "") + "; policy values written: " + changed + ", failed: " + fail);

                if (!Native.StartServiceW(svc, 0, IntPtr.Zero))
                {
                    int err = Marshal.GetLastWin32Error();
                    if (err != 1056) throw new Win32Exception(err); // 1056 = already running
                }
                Native.CloseServiceHandle(svc);
            }
            finally { Native.CloseServiceHandle(scm); }
        }

        /// <summary>
        /// Install for Sentinel: Sentinel runs this exe from its own folder as a child ("host"), so there is no
        /// service and no copy in Program Files\ScriptKiddieShield. The policy points to this exe (Policy.Hosted).
        /// </summary>
        public static void InstallHosted()
        {
            IntPtr scm = OpenScm();
            try
            {
                IntPtr svc = Native.OpenServiceW(scm, ShieldService.Name, Native.SERVICE_ALL_ACCESS);
                if (svc != IntPtr.Zero)
                {
                    StopService(svc);
                    Native.DeleteService(svc);
                    Native.CloseServiceHandle(svc);
                }
            }
            finally { Native.CloseServiceHandle(scm); }

            string self = Assembly.GetExecutingAssembly().Location;
            try
            {
                if (Directory.Exists(Policy.InstallDir) &&
                    !string.Equals(Path.GetDirectoryName(self), Policy.InstallDir, StringComparison.OrdinalIgnoreCase))
                {
                    foreach (string f in Directory.GetFiles(Policy.InstallDir, "*", SearchOption.AllDirectories))
                        File.SetAttributes(f, FileAttributes.Normal);
                    Directory.Delete(Policy.InstallDir, true);
                }
            }
            catch { }

            int fail;
            int changed = Policy.Apply(Policy.Build(self), out fail);
            Logger.Write("Installed for Sentinel: " + self + "; policy values written: " + changed + ", failed: " + fail);
        }

        public static void Uninstall()
        {
            IntPtr scm = OpenScm();
            try
            {
                IntPtr svc = Native.OpenServiceW(scm, ShieldService.Name, Native.SERVICE_ALL_ACCESS);
                if (svc != IntPtr.Zero)
                {
                    StopService(svc);
                    Native.DeleteService(svc);
                    Native.CloseServiceHandle(svc);
                }
            }
            finally { Native.CloseServiceHandle(scm); }

            // A shield process that did not stop in time (or a leftover copy) re-applies the policy every
            // 30 seconds, which left the Safer key and a running shield after uninstall.
            StopOtherShieldProcesses();

            Policy.Remove();
            if (SaferPolicyPresent())
            {
                Thread.Sleep(1000);
                Policy.Remove();
                if (SaferPolicyPresent())
                    throw new InvalidOperationException("The Safer policy key is still present after removal: HKLM\\" + Policy.Safer);
            }
            Logger.Write("Uninstalled; policy removed");

            string self = Assembly.GetExecutingAssembly().Location;
            try
            {
                if (Directory.Exists(Policy.InstallDir) &&
                    !string.Equals(Path.GetDirectoryName(self), Policy.InstallDir, StringComparison.OrdinalIgnoreCase))
                    Directory.Delete(Policy.InstallDir, true);
            }
            catch { }
        }

        private static void StopOtherShieldProcesses()
        {
            int self = Process.GetCurrentProcess().Id;
            foreach (Process p in Process.GetProcessesByName("ScriptKiddieShield"))
            {
                try
                {
                    if (p.Id == self) continue;
                    p.Kill();
                    p.WaitForExit(5000);
                    Logger.Write("Uninstall: stopped shield process " + p.Id);
                }
                catch (Exception ex) { Logger.Write("Uninstall: could not stop shield process " + p.Id + ": " + ex.Message); }
                finally { p.Dispose(); }
            }
        }

        private static bool SaferPolicyPresent()
        {
            using (RegistryKey k = Registry.LocalMachine.OpenSubKey(Policy.Safer))
                return k != null;
        }

        public static bool IsInstalled()
        {
            IntPtr scm = OpenScm();
            try
            {
                IntPtr svc = Native.OpenServiceW(scm, ShieldService.Name, 0x4);
                if (svc == IntPtr.Zero) return false;
                Native.CloseServiceHandle(svc);
                return true;
            }
            finally { Native.CloseServiceHandle(scm); }
        }

        private static void SetDescription(IntPtr svc, string text)
        {
            IntPtr p = Marshal.StringToHGlobalUni(text);
            IntPtr info = Marshal.AllocHGlobal(IntPtr.Size);
            try
            {
                Marshal.WriteIntPtr(info, p);
                Native.ChangeServiceConfig2W(svc, Native.SERVICE_CONFIG_DESCRIPTION, info);
            }
            finally { Marshal.FreeHGlobal(info); Marshal.FreeHGlobal(p); }
        }

        /// <summary>Restart the service after a crash or if it is killed.</summary>
        private static void SetRecovery(IntPtr svc)
        {
            const uint SC_ACTION_RESTART = 1;
            Native.SC_ACTION[] acts = new Native.SC_ACTION[3];
            for (int i = 0; i < acts.Length; i++) { acts[i].Type = SC_ACTION_RESTART; acts[i].Delay = 1000; }
            int sz = Marshal.SizeOf(typeof(Native.SC_ACTION));
            IntPtr arr = Marshal.AllocHGlobal(sz * acts.Length);
            IntPtr info = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Native.SERVICE_FAILURE_ACTIONS)));
            try
            {
                for (int i = 0; i < acts.Length; i++) Marshal.StructureToPtr(acts[i], new IntPtr(arr.ToInt64() + i * sz), false);
                Native.SERVICE_FAILURE_ACTIONS fa = new Native.SERVICE_FAILURE_ACTIONS();
                fa.dwResetPeriod = 86400;
                fa.cActions = (uint)acts.Length;
                fa.lpsaActions = arr;
                Marshal.StructureToPtr(fa, info, false);
                Native.ChangeServiceConfig2W(svc, Native.SERVICE_CONFIG_FAILURE_ACTIONS, info);
            }
            finally { Marshal.FreeHGlobal(info); Marshal.FreeHGlobal(arr); }
        }
    }
}
