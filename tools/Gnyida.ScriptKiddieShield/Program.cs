using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace ScriptKiddieShield
{
    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            bool quiet = Array.Exists(args, delegate (string a) { return a.Trim('-', '/').ToLowerInvariant() == "quiet"; });
            bool audit = Array.Exists(args, delegate (string a) { return a.Trim('-', '/').ToLowerInvariant() == "audit"; });
            bool hosted = Array.Exists(args, delegate (string a) { return a.Trim('-', '/').ToLowerInvariant() == "hosted"; });
            string cmd = "install";
            foreach (string a in args)
            {
                string s = a.Trim('-', '/').ToLowerInvariant();
                if (s == "audit" || s == "quiet" || s == "hosted") continue;
                cmd = s;
                break;
            }
            if (hosted || cmd == "host") Policy.Hosted = true;

            try
            {
                switch (cmd)
                {
                    case "install":
                        // --quiet is used by the Gnyida installer, which already runs elevated; a quiet call
                        // that is not elevated fails with 5 (access denied) instead of prompting.
                        if (!IsAdmin()) return quiet ? 5 : Elevate(args);
                        if (hosted)
                        {
                            // Sentinel runs the guard as its child ("host"); no service of its own.
                            Installer.InstallHosted();
                            return 0;
                        }
                        Installer.Install(audit);
                        if (!quiet) MessageBox.Show("Script Kiddie Shield is installed and running.\n\nScripts and script hosts are blocked by policy and by the runtime guard. Nothing else to do.\n\nLog: " + Logger.LogFile,
                            "Script Kiddie Shield", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        return 0;

                    case "uninstall":
                        if (!IsAdmin()) return quiet ? 5 : Elevate(args);
                        Installer.Uninstall();
                        if (!quiet) MessageBox.Show("Script Kiddie Shield removed. Policy values were reverted where Windows defaults are known.", "Script Kiddie Shield");
                        return 0;

                    case "service":
                        ServiceBase.Run(new ShieldService(audit));
                        return 0;

                    case "host":
                        {
                            // Run inside Sentinel until it sets the stop event (--stop-event <name>, default Global\Sentinel.Stop).
                            string stopName = @"Global\Sentinel.Stop";
                            int si = Array.FindIndex(args, delegate (string a) { return a.Trim('-', '/').ToLowerInvariant() == "stop-event"; });
                            if (si >= 0 && si + 1 < args.Length) stopName = args[si + 1];
                            bool created;
                            using (EventWaitHandle stop = new EventWaitHandle(false, EventResetMode.ManualReset, stopName, out created))
                            using (Shield shield = new Shield(audit))
                            {
                                shield.Start();
                                stop.WaitOne();
                            }
                            return 0;
                        }

                    case "view":
                        if (args.Length > 1) Viewer.Show(args[1]);
                        return 0;

                    case "log":
                        Viewer.Show(Logger.LogFile);
                        return 0;

                    case "export-reg":
                        {
                            string outPath = args.Length > 1 ? args[1] : "Restrictions.reg";
                            File.WriteAllText(outPath, Policy.ExportReg(Policy.InstalledExe), new UTF8Encoding(false));
                            return 0;
                        }

                    default:
                        if (!quiet) MessageBox.Show(
                            "Script Kiddie Shield\n\n" +
                            "(no arguments)       install and start (asks for administrator once)\n" +
                            "install --audit     install, log only\n" +
                            "uninstall           remove\n" +
                            "log                 view the log\n" +
                            "export-reg <file>   write the policy as a .reg",
                            "Script Kiddie Shield");
                        return 0;
                }
            }
            catch (Exception ex)
            {
                Logger.Write("Fatal: " + ex);
                if (cmd != "service" && !quiet) MessageBox.Show("Error: " + ex.Message, "Script Kiddie Shield", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }
        }

        private static bool IsAdmin()
        {
            using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }

        /// <summary>Relaunch elevated: this is the single UAC prompt.</summary>
        private static int Elevate(string[] args)
        {
            ProcessStartInfo psi = new ProcessStartInfo(Assembly.GetExecutingAssembly().Location);
            psi.UseShellExecute = true;
            psi.Verb = "runas";
            StringBuilder sb = new StringBuilder();
            foreach (string a in args) sb.Append('"').Append(a).Append("\" ");
            psi.Arguments = sb.ToString();
            try { Process.Start(psi); return 0; }
            catch { return 5; } // UAC declined
        }
    }
}
