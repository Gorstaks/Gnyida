using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Windows.Forms;

namespace ScriptKiddieShield
{
    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            string cmd = args.Length > 0 ? args[0].Trim('-', '/').ToLowerInvariant() : "install";
            bool audit = Array.Exists(args, delegate (string a) { return a.Trim('-', '/').ToLowerInvariant() == "audit"; });
            // --quiet: no message boxes, result only through the exit code. Used by the Gnyida installer,
            // which already runs elevated; a quiet call that is not elevated fails instead of prompting.
            bool quiet = Array.Exists(args, delegate (string a) { return a.Trim('-', '/').ToLowerInvariant() == "quiet"; });

            try
            {
                switch (cmd)
                {
                    case "install":
                        if (!IsAdmin()) return quiet ? 5 : Elevate(args);
                        Installer.Install(audit);
                        if (quiet) return 0;
                        MessageBox.Show("Script Kiddie Shield is installed and running.\n\nScripts and script hosts are blocked by policy and by the runtime guard. Nothing else to do.\n\nLog: " + Logger.LogFile,
                            "Script Kiddie Shield", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        return 0;

                    case "uninstall":
                        if (!IsAdmin()) return quiet ? 5 : Elevate(args);
                        Installer.Uninstall();
                        if (quiet) return 0;
                        MessageBox.Show("Script Kiddie Shield removed. Policy values were reverted where Windows defaults are known.", "Script Kiddie Shield");
                        return 0;

                    case "service":
                        ServiceBase.Run(new ShieldService(audit));
                        return 0;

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
                        MessageBox.Show(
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
