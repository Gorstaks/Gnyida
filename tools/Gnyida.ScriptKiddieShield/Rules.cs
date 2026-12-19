using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;

namespace ScriptKiddieShield
{
    /// <summary>Decides whether a freshly started process looks like script-kiddie tooling.</summary>
    internal static class Rules
    {
        private static readonly HashSet<string> OfficeParents = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe",
            "msaccess.exe", "mspub.exe", "visio.exe", "wordpad.exe", "acrord32.exe", "acrobat.exe"
        };

        private static readonly HashSet<string> ScriptHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "wscript.exe", "cscript.exe", "mshta.exe", "cmstp.exe", "scriptrunner.exe"
        };

        // Children that an Office document or PDF reader has no reason to start.
        private static readonly HashSet<string> OfficeBadChildren = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
            "regsvr32.exe", "rundll32.exe", "certutil.exe", "bitsadmin.exe", "msbuild.exe",
            "installutil.exe", "regasm.exe", "regsvcs.exe", "wmic.exe", "cmstp.exe", "forfiles.exe", "curl.exe"
        };

        private static readonly Regex PsEncoded = new Regex(@"(^|\s)[-/](e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex PsHidden = new Regex(@"(^|\s)[-/](w|wi|win|wind|windo|window|windows|windowst|windowsty|windowstyl|windowstyle)\s+(hidden|h|1)\b|(^|\s)[-/](nop|noprofile)\b.*[-/](ep|executionpolicy)\s+bypass", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex PsDownload = new Regex(@"downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|start-bitstransfer|frombase64string|\biex\b|invoke-expression|reflection\.assembly\]::load|\[convert\]::from|amsiutils|amsiinitfailed", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex PsDowngrade = new Regex(@"(^|\s)[-/](v|ve|ver|vers|versi|versio|version)\s+['""]?[12](\.0)?\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex DoubleExt = new Regex(@"\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|gif|zip|rar|mp[34]|rtf)\s*\.(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|hta|lnk|ps1)$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex RtlOverride = new Regex("[\u202E\u202D]", RegexOptions.Compiled);

        private static readonly HashSet<string> HostSet = new HashSet<string>(Policy.HostNames, StringComparer.OrdinalIgnoreCase);

        private static readonly HashSet<string> Interpreters = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "cmd.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe",
            "python.exe", "pythonw.exe", "py.exe", "pyw.exe", "perl.exe", "ruby.exe", "rubyw.exe", "php.exe", "php-cgi.exe",
            "lua.exe", "luajit.exe", "tclsh.exe", "wish.exe", "node.exe", "deno.exe", "bun.exe", "java.exe", "javaw.exe",
            "autohotkey.exe", "autohotkey32.exe", "autohotkey64.exe", "autohotkeyu32.exe", "autohotkeyu64.exe", "autohotkeya32.exe",
            "autoit3.exe", "autoit3_x64.exe", "groovy.exe", "sh.exe", "bash.exe", "zsh.exe", "ksh.exe", "csh.exe",
            "rscript.exe", "julia.exe", "regsvr32.exe", "rundll32.exe", "msbuild.exe", "mmc.exe"
        };

        private static readonly HashSet<string> ClientParents = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe", "iexplore.exe",
            "thunderbird.exe", "outlook.exe", "olk.exe", "7zfm.exe", "winrar.exe", "7zg.exe", "teams.exe",
            "discord.exe", "telegram.exe", "slack.exe", "skype.exe"
        };

        // File tokens with a script extension. .com, .cpl, .scr and .pif are excluded here because
        // they appear in ordinary arguments (host names); Safer still blocks them as files.
        private static readonly Regex ScriptToken = BuildScriptToken();

        private static Regex BuildScriptToken()
        {
            List<string> exts = new List<string>();
            foreach (string[] r in Policy.ScriptExts)
            {
                if (r[0] == "com" || r[0] == "scr" || r[0] == "pif" || r[0] == "application") continue;
                // Driver packages: SetupAPI installers (rundll32 setupapi,InstallHinfSection x.inf) run them
                // from %TEMP%. The advpack LaunchINFSection abuse is still caught by the rundll32 rule below.
                if (Policy.IsDriverPackageExt(r[0])) continue;
                exts.Add(Regex.Escape(r[0]));
            }
            return new Regex("[^\\s\"'<>|=,;()]+\\.(" + string.Join("|", exts.ToArray()) + ")(?![A-Za-z0-9_])",
                RegexOptions.IgnoreCase | RegexOptions.Compiled);
        }

        // Folders inside Windows that standard users can write to, so files there are not trusted as
        // "part of Windows" by the runtime layer. This is wider than Policy.WritableWinDirs: Safer has no
        // folder rule for Windows\Temp (elevated installers run their UI from there), but a script or a
        // PowerShell engine host in Windows\Temp is still untrusted.
        private static readonly string[] UntrustedWinDirs = BuildUntrustedWinDirs();

        private static string[] BuildUntrustedWinDirs()
        {
            List<string> l = new List<string>(Policy.WritableWinDirs);
            if (!l.Contains("Temp")) l.Add("Temp");
            return l.ToArray();
        }

        private static bool InUntrustedWinDir(string fullPath)
        {
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            foreach (string w in UntrustedWinDirs)
                if (StartsWithDir(fullPath, Path.Combine(win, w))) return true;
            return false;
        }

        private static bool IsAllowedLocation(string token)
        {
            try
            {
                string p = Environment.ExpandEnvironmentVariables(token.Trim('"', '\''));
                if (!Path.IsPathRooted(p)) return false;
                p = Path.GetFullPath(p);
                string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                if (InUntrustedWinDir(p)) return false;
                if (StartsWithDir(p, win)) return true;
                if (StartsWithDir(p, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles))) return true;
                string x86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
                if (!string.IsNullOrEmpty(x86) && StartsWithDir(p, x86)) return true;
                return false;
            }
            catch { return false; }
        }

        private static bool StartsWithDir(string path, string dir)
        {
            if (!dir.EndsWith("\\", StringComparison.Ordinal)) dir += "\\";
            return path.StartsWith(dir, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>Returns a reason string if the process should be stopped, otherwise null.</summary>
        public static string Evaluate(string exePath, string commandLine, string parentName)
        {
            return Evaluate(exePath, commandLine, parentName, false);
        }

        /// <param name="administrator">
        /// The process runs elevated or as SYSTEM. Like Safer's PolicyScope=1, the two location rules that mirror
        /// the Safer policy (script host by name, interpreter running a script outside Windows/Program Files)
        /// do not apply, so elevated installers can run what they extract to %TEMP%. Every behaviour rule
        /// (encoded or download PowerShell, Office/browser children, LOLBin downloads, ransomware preparation,
        /// filename spoofing) still applies.
        /// </param>
        public static string Evaluate(string exePath, string commandLine, string parentName, bool administrator)
        {
            string name = SafeName(exePath);
            string cmd = commandLine ?? "";
            string lcmd = cmd.ToLowerInvariant();

            if (RtlOverride.IsMatch(exePath ?? "") || RtlOverride.IsMatch(cmd))
                return "right-to-left override character in path or command line (filename spoofing)";

            if (!string.IsNullOrEmpty(exePath) && DoubleExt.IsMatch(exePath))
                return "double extension executable (" + Path.GetFileName(exePath) + ")";

            // Layer 2 mirror of the Safer policy: script hosts never run.
            if (!administrator && HostSet.Contains(name))
                return "script host " + name + " is blocked";

            // Mirror of the Safer script-extension rules for interpreters, which Safer cannot see
            // because the script is only an argument (python x.py, cmd /c x.bat, powershell -File x.ps1).
            if (!administrator && Interpreters.Contains(name) && !string.IsNullOrEmpty(cmd))
            {
                foreach (Match m in ScriptToken.Matches(cmd))
                {
                    if (!IsAllowedLocation(m.Value))
                        return name + " running script " + m.Value + " outside Windows/Program Files";
                }
            }

            // Browsers, mail clients and archivers never need to start shells or interpreters.
            if (parentName != null && ClientParents.Contains(parentName) && (Interpreters.Contains(name) || OfficeBadChildren.Contains(name)))
                return "client application " + parentName + " spawned " + name;

            if (parentName != null && OfficeParents.Contains(parentName) && OfficeBadChildren.Contains(name))
                return "Office/PDF reader " + parentName + " spawned " + name;

            if (ScriptHosts.Contains(name))
            {
                if (lcmd.Contains("http://") || lcmd.Contains("https://") || lcmd.Contains("\\\\") || lcmd.Contains("javascript:") || lcmd.Contains("vbscript:"))
                    return name + " running a remote or inline script";
                if (IsUserWritable(cmd))
                    return name + " running a script from a user-writable folder";
            }

            if (name == "powershell.exe" || name == "pwsh.exe" || name == "powershell_ise.exe")
            {
                if (PsDowngrade.IsMatch(cmd)) return "PowerShell 2.0 downgrade (bypasses logging and AMSI)";
                if (PsEncoded.IsMatch(cmd)) return "PowerShell encoded command";
                bool enc = false;
                bool hidden = PsHidden.IsMatch(cmd);
                bool dl = PsDownload.IsMatch(cmd);
                if (enc && (hidden || dl)) return "PowerShell encoded command with hidden window or download primitives";
                if (hidden && dl) return "hidden PowerShell with download or in-memory execution primitives";
                if (dl && (lcmd.Contains("http://") || lcmd.Contains("https://")) && (lcmd.Contains("iex") || lcmd.Contains("invoke-expression")))
                    return "PowerShell download-and-execute";
            }

            switch (name)
            {
                case "certutil.exe":
                    if (lcmd.Contains("-urlcache") || lcmd.Contains("-verifyctl") || lcmd.Contains("-decode") || lcmd.Contains("-decodehex"))
                        return "certutil used as downloader or decoder";
                    break;
                case "bitsadmin.exe":
                    if (lcmd.Contains("/transfer") || lcmd.Contains("/addfile") || lcmd.Contains("/setnotifycmdline"))
                        return "bitsadmin used as downloader";
                    break;
                case "regsvr32.exe":
                    if (lcmd.Contains("scrobj.dll") || lcmd.Contains("/i:http") || lcmd.Contains("/i:\\\\"))
                        return "regsvr32 script-scriptlet execution (Squiblydoo)";
                    break;
                case "rundll32.exe":
                    if (lcmd.Contains("javascript:") || lcmd.Contains("vbscript:") || lcmd.Contains("mshtml,runhtmlapplication") || lcmd.Contains("advpack.dll,launchinfsection") || lcmd.Contains("ieadvpack.dll,launchinfsection"))
                        return "rundll32 script execution";
                    break;
                case "wmic.exe":
                    if (lcmd.Contains("/format:http") || lcmd.Contains("/format:\"http") || lcmd.Contains("/format:\\\\") || (lcmd.Contains("process") && lcmd.Contains("call") && lcmd.Contains("create") && lcmd.Contains("/node:")))
                        return "wmic remote XSL or remote process creation";
                    break;
                case "msiexec.exe":
                    if ((lcmd.Contains("http://") || lcmd.Contains("https://")) && (lcmd.Contains("/q") || lcmd.Contains("-q")))
                        return "silent msiexec install from the internet";
                    break;
                case "vssadmin.exe":
                    if (lcmd.Contains("delete shadows"))
                        return "shadow copy deletion (ransomware behaviour)";
                    break;
                case "wbadmin.exe":
                    if (lcmd.Contains("delete catalog") || lcmd.Contains("delete systemstatebackup"))
                        return "backup catalog deletion (ransomware behaviour)";
                    break;
                case "bcdedit.exe":
                    if (lcmd.Contains("recoveryenabled no") || lcmd.Contains("bootstatuspolicy ignoreallfailures"))
                        return "recovery disabled (ransomware behaviour)";
                    break;
                case "cmd.exe":
                    if (lcmd.Contains("vssadmin") && lcmd.Contains("delete shadows"))
                        return "shadow copy deletion (ransomware behaviour)";
                    break;
            }

            return null;
        }

        /// <summary>
        /// Module that every process running PowerShell code has loaded (System.Management.Automation.dll,
        /// or its native image .ni.dll). powershell.exe obeys the machine-wide __PSLockdownPolicy, but any other
        /// program can load the engine itself and open a runspace with LanguageMode = FullLanguage
        /// ("PowerShell without powershell.exe": PowerPick, nps, unmanaged PowerShell injected into another
        /// process). That bypasses Constrained Language Mode and AMSI-aware script rules completely.
        /// </summary>
        public const string EngineModulePrefix = "System.Management.Automation";

        public const string GnyidaPolicyHostExe = "Gnyida.PolicyHost.exe";

        /// <summary>
        /// Returns a reason if a process with the PowerShell engine loaded must be stopped, otherwise null.
        /// Allowed: Windows' own binaries (outside the user-writable folders inside Windows), the real
        /// PowerShell 7 under Program Files\PowerShell, and Gnyida's firewall host in the Gnyida service folder.
        /// Every other host is stopped, wherever it lives, including Program Files.
        /// </summary>
        public static string EvaluateEngineHost(string exePath, string gnyidaDir)
        {
            if (string.IsNullOrEmpty(exePath)) return null; // cannot judge; caller retries
            string p;
            try { p = Path.GetFullPath(exePath); } catch { return null; }

            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (!InUntrustedWinDir(p) && StartsWithDir(p, win)) return null;

            string name = SafeName(p);
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            if (name == "pwsh.exe" && StartsWithDir(p, Path.Combine(pf, "PowerShell"))) return null;

            if (!string.IsNullOrEmpty(gnyidaDir) &&
                string.Equals(p, Path.Combine(gnyidaDir, GnyidaPolicyHostExe), StringComparison.OrdinalIgnoreCase))
                return null;

            return "PowerShell engine hosted outside powershell.exe by " + Path.GetFileName(p) +
                   " (Full Language runspace bypasses Constrained Language Mode)";
        }

        public static string SafeName(string path)
        {
            if (string.IsNullOrEmpty(path)) return "";
            try { return Path.GetFileName(path).ToLowerInvariant(); } catch { return path.ToLowerInvariant(); }
        }

        private static bool IsUserWritable(string cmd)
        {
            string l = cmd.ToLowerInvariant();
            return l.Contains("\\appdata\\") || l.Contains("\\temp\\") || l.Contains("\\downloads\\") ||
                   l.Contains("\\users\\public\\") || l.Contains("\\programdata\\") || l.Contains("\\$recycle.bin\\");
        }

        /// <summary>Same patterns, used on autorun values.</summary>
        public static string EvaluateAutorun(string value)
        {
            if (string.IsNullOrEmpty(value)) return null;
            string l = value.ToLowerInvariant();
            if (PsEncoded.IsMatch(value)) return "encoded PowerShell in autorun";
            if (PsDownload.IsMatch(value) && (l.Contains("powershell") || l.Contains("pwsh"))) return "PowerShell download/exec in autorun";
            if ((l.Contains("mshta") || l.Contains("wscript") || l.Contains("cscript")) &&
                (l.Contains("http://") || l.Contains("https://") || l.Contains("\\appdata\\") || l.Contains("\\temp\\") || l.Contains("javascript:") || l.Contains("vbscript:")))
                return "script host with remote or temp payload in autorun";
            if (l.Contains("regsvr32") && (l.Contains("scrobj") || l.Contains("http"))) return "regsvr32 scriptlet in autorun";
            if (l.Contains("rundll32") && (l.Contains("javascript:") || l.Contains("vbscript:"))) return "rundll32 script in autorun";
            return null;
        }
    }
}
