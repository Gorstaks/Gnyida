using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using Microsoft.Win32;

namespace ScriptKiddieShield
{
    internal enum Hive { Machine, User }
    internal enum OpKind { Set, CreateKey, DeleteKey, Prune }

    internal sealed class RegOp
    {
        public OpKind Op;
        public Hive Hive;
        public string Path;
        public string Name;
        public RegistryValueKind Kind;
        public object Value;
        public string[] Keep;
    }

    /// <summary>
    /// Single source of truth for the static layer: Safer (SRP) rules, Script Host lockdown,
    /// file associations, PowerShell and Office policy. Applied by the service and exportable as a .reg.
    /// </summary>
    internal static partial class Policy
    {
        public const string Safer = @"SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers";

        // Extension, description. Disallowed anywhere except Windows and Program Files.
        public static readonly string[][] ScriptExts = new string[][] {
            new[]{"js","JavaScript (WSH)"}, new[]{"jse","Encoded JavaScript"}, new[]{"vbs","VBScript"}, new[]{"vbe","Encoded VBScript"},
            new[]{"vb","Visual Basic script"}, new[]{"wsf","Windows Script File"}, new[]{"wsh","Windows Script Host settings"},
            new[]{"ws","Windows Script"}, new[]{"wsc","Windows Script Component"}, new[]{"sct","Script Component"},
            new[]{"hta","HTML Application"}, new[]{"bat","Batch file"}, new[]{"cmd","Command script"},
            new[]{"ps1","PowerShell script"}, new[]{"ps1xml","PowerShell format/type XML"}, new[]{"psc1","PowerShell console file"},
            new[]{"psm1","PowerShell module"}, new[]{"psd1","PowerShell manifest"}, new[]{"psrc","PowerShell role capability"},
            new[]{"cdxml","PowerShell CDXML cmdlet definition"}, new[]{"ps2","PowerShell 2 script"}, new[]{"ps2xml","PowerShell 2 XML"}, new[]{"psc2","PowerShell 2 console file"},
            new[]{"msh","Monad shell script"}, new[]{"msh1","Monad shell script"}, new[]{"msh2","Monad shell script"},
            new[]{"mshxml","Monad XML"}, new[]{"msh1xml","Monad XML"}, new[]{"msh2xml","Monad XML"},
            new[]{"py","Python script"}, new[]{"pyw","Python windowless script"}, new[]{"pyc","Python bytecode"}, new[]{"pyo","Python optimized bytecode"},
            new[]{"pyz","Python zipapp"}, new[]{"pyzw","Python windowless zipapp"},
            new[]{"pl","Perl script"}, new[]{"rb","Ruby script"}, new[]{"rbw","Ruby windowless script"}, new[]{"php","PHP script"},
            new[]{"tcl","Tcl script"}, new[]{"lua","Lua script"}, new[]{"groovy","Groovy script"}, new[]{"au3","AutoIt script"},
            new[]{"sh","Shell script"}, new[]{"bash","Bash script"}, new[]{"csh","C shell script"}, new[]{"ksh","Korn shell script"}, new[]{"zsh","Z shell script"},
            new[]{"inf","Setup information"}, new[]{"ins","Internet settings"}, new[]{"isp","Internet provider settings"},
            new[]{"mst","Installer transform"}, new[]{"maf","Access form shortcut"}, new[]{"mam","Access macro shortcut"},
            new[]{"gadget","Sidebar gadget"}, new[]{"vto","Visual Studio test script"},
            new[]{"scf","Shell command file"}, new[]{"xbap","XAML browser application"},
            new[]{"application","ClickOnce application"}, new[]{"scr","Screen saver / executable"}, new[]{"pif","Program information file"},
            new[]{"ahk","AutoHotkey script"}, new[]{"ahkl","AutoHotkey library"}, new[]{"jar","Java archive"}, new[]{"jnlp","Java Web Start"},
            new[]{"msc","Management console snap-in"}, new[]{"reg","Registry script"}, new[]{"vba","VBA module"},
            new[]{"appref-ms","ClickOnce shortcut"}, new[]{"settingcontent-ms","Settings shortcut"},
            new[]{"library-ms","Library description"}, new[]{"searchconnector-ms","Search connector"}, new[]{"com","DOS executable"},
            new[]{"cjs","CommonJS script"}, new[]{"mjs","JavaScript module"}, new[]{"jsx","JSX script"},
            new[]{"ts","TypeScript script"}, new[]{"tsx","TSX script"}, new[]{"cts","CommonJS TypeScript"},
            new[]{"mts","TypeScript module"}
        };

        // Driver package files. Kept in ScriptExts so the Safer rule numbering stays stable, but never
        // Disallowed, never in the Explorer high-risk list and never a runtime script token: every driver
        // package (Device Manager, pnputil, right-click Install, vendor setup through SetupAPI from %TEMP%)
        // is an .inf, and blocking it broke signed driver installs. The .inf abuse paths stay closed:
        // cmstp.exe is blocked by path, and rundll32 advpack/ieadvpack LaunchINFSection is a runtime rule.
        public static readonly string[] DriverPackageExts = { "inf" };

        public static bool IsDriverPackageExt(string ext)
        {
            return Array.IndexOf(DriverPackageExts, ext) >= 0;
        }

        // Script hosts and code-running helpers, blocked by exact path (System32, SysWOW64 and .NET).
        public static readonly string[] HostNames = {
            "wscript.exe", "cscript.exe", "mshta.exe", "cmstp.exe", "scriptrunner.exe", "wmic.exe", "msxsl.exe",
            "pcalua.exe", "forfiles.exe", "bash.exe", "wsl.exe", "ieexec.exe", "syncappvpublishingserver.exe",
            "installutil.exe", "regasm.exe", "regsvcs.exe", "csi.exe", "jsc.exe", "vbc.exe"
        };

        // User-writable folders inside Windows, where the Windows allow rule must not apply.
        public static readonly string[] WritableWinDirs = {
            @"System32\Tasks", "Tasks", @"System32\spool\drivers\color", "Tracing", "PLA", "Debug",
            @"Registration\CRMLog", @"System32\Com\dmp", @"System32\FxsTmp", @"SysWOW64\Tasks"
        };

        // Safer path-rule precedence puts "*.ext" ABOVE a folder rule ("C:\Program Files\"), so the folder
        // allow rules alone never exempted a script type: Windows' own chcp.com/more.com and Git's
        // Program Files\Git\post-install.bat were refused. Allow rules of the more specific forms
        // "folder\*.ext" and "folder\file.ext" outrank "*.ext".

        // Registry macros, not environment variables: a parent process controls its child's environment,
        // so "%ProgramFiles%" could be pointed at a user folder. ProgramW6432Dir is the 64-bit Program Files
        // in both registry views (a 32-bit caller reads ProgramFilesDir as the x86 folder).
        public static readonly string[] TrustedProgramRoots = {
            @"%HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\ProgramFilesDir%",
            @"%HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\ProgramFilesDir (x86)%",
            @"%HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\ProgramW6432Dir%"
        };

        // Script types that programs installed under Program Files start through Windows (cmd, ShellExecute,
        // CreateProcess, PowerShell): npm.cmd, code.cmd, post-install .bat files, vendor .msc consoles.
        public static readonly string[] ProgramFilesScriptExts = { "com", "msc" };

        // "root\*.ext" up to "root\*\*\*\*\*\*.ext". If Safer's "*" also matches "\", depth 1 covers all and the
        // rest are redundant; if it does not, these reach six folders deep. Program Files is writable only by
        // administrators, so a broader match cannot admit a user-planted file.
        public const int ProgramFilesDepth = 6;

        private const string SystemRootMacro = @"%HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRoot%";

        // Exact Windows files of a Disallowed type. Exact paths only: a "System32\*.com" wildcard could also
        // match the user-writable System32\Tasks or spool\drivers\color folders.
        public static readonly string[] WindowsFiles = {
            "chcp.com", "format.com", "mode.com", "more.com", "tree.com", "diskcomp.com", "diskcopy.com",
            "azman.msc", "certlm.msc", "certmgr.msc", "comexp.msc", "compmgmt.msc", "devmgmt.msc", "diskmgmt.msc",
            "eventvwr.msc", "fsmgmt.msc", "gpedit.msc", "gpme.msc", "gptedit.msc", "lusrmgr.msc", "napclcfg.msc",
            "perfmon.msc", "printmanagement.msc", "rsop.msc", "secpol.msc", "services.msc", "taskschd.msc",
            "tpm.msc", "wf.msc", "wmimgmt.msc", "DevModeRunAsUserConfig.msc",
            "scrnsave.scr", "ssText3d.scr", "Mystify.scr", "Ribbons.scr", "Bubbles.scr", "PhotoScreensaver.scr"
        };

        // Progids whose double-click action becomes "view in the shield's read-only viewer".
        public static readonly string[] ViewerProgIds = {
            "JSFile", "JSEFile", "VBSFile", "VBEFile", "WSFFile", "WSHFile", "htafile", "scriptletfile",
            "batfile", "cmdfile", "regfile", "Microsoft.PowerShellScript.1", "Microsoft.PowerShellModule.1",
            "Microsoft.PowerShellData.1", "Microsoft.PowerShellConsole.1", "AutoHotkeyScript", "AutoHotkeyScript.1",
            "AutoIt3Script", "jarfile", "JNLPFile", "Python.File", "Python.NoConFile", "Python.CompiledFile",
            "Python.ArchiveFile", "Python.NoConArchiveFile", "Perl", "RubyFile", "SHCmdFile"
        };

        public static readonly string[] ExtraExecTypes = {
            "SCT", "GADGET", "PSM1", "PSRC", "CDXML", "SCF", "XBAP", "APPLICATION", "JAR", "AU3", "PS2", "PS2XML", "PSC2",
            "REG", "SCR", "PIF", "MSI", "VB", "JS", "JSE", "VBS", "VBE", "WSF", "WSH", "WSC", "HTA", "AHK", "AHKL", "MSC",
            "JNLP", "WSL", "BAT", "CMD", "PS1", "PS1XML", "PSC1", "PSD1", "PYC", "PYO", "PYZ", "PYZW", "WS", "APPREF-MS",
            "SETTINGCONTENT-MS", "LIBRARY-MS", "SEARCHCONNECTOR-MS", "VBA"
        };

        public static string InstallDir
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ScriptKiddieShield"); }
        }
        /// <summary>True when Sentinel runs this exe from its own modules folder (install --hosted, host).</summary>
        public static bool Hosted;

        /// <summary>The exe the policy (viewer associations) points to: the running exe when hosted by Sentinel.</summary>
        public static string InstalledExe
        {
            get { return Hosted ? System.Reflection.Assembly.GetExecutingAssembly().Location : Path.Combine(InstallDir, "ScriptKiddieShield.exe"); }
        }

        // ------------------------------------------------------------------ model

        private static void Set(List<RegOp> l, Hive h, string path, string name, RegistryValueKind kind, object v)
        {
            RegOp o = new RegOp(); o.Op = OpKind.Set; o.Hive = h; o.Path = path; o.Name = name; o.Kind = kind; o.Value = v; l.Add(o);
        }
        private static void Dw(List<RegOp> l, Hive h, string p, string n, int v) { Set(l, h, p, n, RegistryValueKind.DWord, v); }
        private static void Sz(List<RegOp> l, Hive h, string p, string n, string v) { Set(l, h, p, n, RegistryValueKind.String, v); }
        private static void Key(List<RegOp> l, string path)
        {
            RegOp o = new RegOp(); o.Op = OpKind.CreateKey; o.Hive = Hive.Machine; o.Path = path; l.Add(o);
        }
        private static void Del(List<RegOp> l, string path)
        {
            RegOp o = new RegOp(); o.Op = OpKind.DeleteKey; o.Hive = Hive.Machine; o.Path = path; l.Add(o);
        }
        private static void Prune(List<RegOp> l, string path, string[] keep)
        {
            RegOp o = new RegOp(); o.Op = OpKind.Prune; o.Hive = Hive.Machine; o.Path = path; o.Keep = keep; l.Add(o);
        }

        private static byte[] HexBytes(string hex)
        {
            byte[] b = new byte[hex.Length / 2];
            for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            return b;
        }

        public static List<RegOp> Build(string viewerExe)
        {
            List<RegOp> l = new List<RegOp>();
            Hive M = Hive.Machine, U = Hive.User;
            long stamp = DateTime.UtcNow.ToFileTimeUtc();

            // Revoked code-signing certificate (kept from the original file).
            Set(l, M, @"SOFTWARE\Microsoft\SystemCertificates\Disallowed\" + CertThumb, "Blob", RegistryValueKind.Binary, HexBytes(CertBlobHex));

            // ---- Safer / SRP
            List<string> types = new List<string>(BaseExecTypes);
            foreach (string t in ExtraExecTypes) if (!types.Contains(t)) types.Add(t);
            foreach (string[] entry in ScriptExts)
            {
                string ext = entry[0].ToUpperInvariant();
                if (!IsDriverPackageExt(entry[0]) && !types.Contains(ext)) types.Add(ext);
            }
            Dw(l, M, Safer, "DefaultLevel", 0x00040000);
            Dw(l, M, Safer, "TransparentEnabled", 2);
            // 1 = "All users except local administrators". Elevated installers (UAC-approved, and SYSTEM such
            // as msiexec custom actions) run the scripts they extract to %TEMP%; unelevated scripts are refused
            // before they start. An elevated process can rewrite this policy anyway, so little is lost.
            Dw(l, M, Safer, "PolicyScope", 0);
            Set(l, M, Safer, "ExecutableTypes", RegistryValueKind.MultiString, types.ToArray());
            Dw(l, M, Safer, "AuthenticodeEnabled", 1);
            Key(l, Safer + @"\0");
            Key(l, Safer + @"\0\Paths");
            Key(l, Safer + @"\262144");
            Key(l, Safer + @"\262144\Paths");

            List<string> disallowed = new List<string>();
            int n = 1;
            Action<string, string> deny = delegate (string item, string desc)
            {
                string g = "{00000000-0000-0000-0000-" + n.ToString("D12") + "}";
                n++;
                disallowed.Add(g);
                string p = Safer + @"\0\Paths\" + g;
                Set(l, M, p, "LastModified", RegistryValueKind.QWord, stamp);
                Sz(l, M, p, "Description", desc);
                Dw(l, M, p, "SaferFlags", 0);
                Set(l, M, p, "ItemData", RegistryValueKind.ExpandString, item);
            };
            foreach (string[] r in ScriptExts)
            {
                // Keep the rule number reserved so later GUIDs do not shift; Prune removes an old rule.
                if (IsDriverPackageExt(r[0])) { n++; continue; }
                deny("*." + r[0], r[1]);
            }
            foreach (string h in HostNames)
            {
                deny(@"%SystemRoot%\System32\" + h, "Script host: " + h);
                deny(@"%SystemRoot%\SysWOW64\" + h, "Script host: " + h);
            }
            foreach (string fw in new string[] { "Framework", "Framework64" })
                foreach (string ver in new string[] { "v4.0.30319", "v2.0.50727" })
                    foreach (string h in new string[] { "jsc.exe", "vbc.exe", "installutil.exe", "regasm.exe", "regsvcs.exe" })
                        deny(@"%SystemRoot%\Microsoft.NET\" + fw + @"\" + ver + @"\" + h, "Script host: " + h);
            deny(@"%SystemRoot%\System32\wbem\wmic.exe", "Script host: wmic.exe");
            deny(@"%SystemRoot%\SysWOW64\wbem\wmic.exe", "Script host: wmic.exe");
            foreach (string w in WritableWinDirs) deny(@"%SystemRoot%\" + w, "User-writable folder inside Windows: " + w);
            Prune(l, Safer + @"\0\Paths", disallowed.ToArray());

            List<string> allowGuids = new List<string>();
            Action<string, string, string> allowRule = delegate (string guid, string item, string desc)
            {
                allowGuids.Add(guid);
                string p = Safer + @"\262144\Paths\" + guid;
                Set(l, M, p, "LastModified", RegistryValueKind.QWord, stamp);
                Sz(l, M, p, "Description", desc);
                Dw(l, M, p, "SaferFlags", 0);
                Set(l, M, p, "ItemData", RegistryValueKind.ExpandString, item);
            };
            // Folder rules (exe/dll and every type without a "*.ext" rule).
            allowRule("{191cd7fa-f240-4a17-8986-94d480a6c8ca}", SystemRootMacro, "");
            allowRule("{d2c34ab2-529a-46b2-b293-fc853fce72ea}", TrustedProgramRoots[0], "");
            allowRule("{3a1f6c0e-5b7d-4d3e-9a41-6f2b8c1d7e55}", TrustedProgramRoots[1], "");
            int a = 1;
            Func<string> nextAllow = delegate { return "{00000000-0000-0000-0001-" + (a++).ToString("D12") + "}"; };
            allowRule(nextAllow(), TrustedProgramRoots[2], "");
            foreach (string root in TrustedProgramRoots)
                foreach (string ext in ProgramFilesScriptExts)
                {
                    string mid = "";
                    for (int d = 0; d < ProgramFilesDepth; d++)
                    {
                        allowRule(nextAllow(), root + mid + @"\*." + ext, "Program Files ." + ext + " (outranks *." + ext + ")");
                        mid += @"\*";
                    }
                }
            foreach (string dir in new string[] { "System32", "SysWOW64" })
                foreach (string f in WindowsFiles)
                    allowRule(nextAllow(), SystemRootMacro + @"\" + dir + @"\" + f, "Windows file (outranks *" + Path.GetExtension(f) + ")");
            Prune(l, Safer + @"\262144\Paths", allowGuids.ToArray());
            Dw(l, M, @"SYSTEM\CurrentControlSet\Control\Srp\Gp", "RuleCount", 0);

            // ---- Windows Script Host
            foreach (string p in new string[] { @"SOFTWARE\Microsoft\Windows Script Host\Settings", @"SOFTWARE\WOW6432Node\Microsoft\Windows Script Host\Settings" })
            {
                Dw(l, M, p, "Enabled", 0); Dw(l, M, p, "Remote", 0); Dw(l, M, p, "TrustPolicy", 2); Dw(l, M, p, "IgnoreUserSettings", 1);
            }
            Dw(l, M, @"SOFTWARE\Microsoft\Windows Script Host\Settings", "DisplayLogo", 0);
            string wshu = @"SOFTWARE\Microsoft\Windows Script Host\Settings";
            Dw(l, U, wshu, "Enabled", 0); Dw(l, U, wshu, "Remote", 0); Dw(l, U, wshu, "TrustPolicy", 2);

            // ---- double-click opens the shield's read-only viewer
            string cmd = "\"" + viewerExe + "\" view \"%1\"";
            foreach (string pid in ViewerProgIds)
            {
                Sz(l, M, @"SOFTWARE\Classes\" + pid + @"\Shell\Open\Command", "", cmd);
            }
            foreach (string pid in new string[] { "JSFile", "JSEFile", "VBSFile", "VBEFile", "WSFFile", "Microsoft.PowerShellScript.1" })
            {
                string verb = pid == "Microsoft.PowerShellScript.1" ? "0" : "Open2";
                Sz(l, M, @"SOFTWARE\Classes\" + pid + @"\Shell\" + verb + @"\Command", "", cmd);
            }

            // ---- PowerShell: signed scripts only
            foreach (string p in new string[] { @"SOFTWARE\Policies\Microsoft\Windows\PowerShell", @"SOFTWARE\Policies\Microsoft\PowerShellCore" })
            {
                Dw(l, M, p, "EnableScripts", 1); Sz(l, M, p, "ExecutionPolicy", "AllSigned");
            }
            Sz(l, M, @"SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell", "ExecutionPolicy", "AllSigned");
            Sz(l, M, @"SOFTWARE\WOW6432Node\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell", "ExecutionPolicy", "AllSigned");

            // ---- Office macros
            string off = @"SOFTWARE\Policies\Microsoft\Office\16.0\";
            foreach (string app in new string[] { "word", "excel", "powerpoint", "access", "publisher", "visio", "project" })
            {
                Dw(l, U, off + app + @"\security", "vbawarnings", 4);
                if (app != "publisher" && app != "project") Dw(l, U, off + app + @"\security", "blockcontentexecutionfrominternet", 1);
            }
            Dw(l, U, off + @"excel\security", "excel4macrowarnings", 4);
            Dw(l, U, off + @"outlook\security", "level", 4);
            Dw(l, U, @"SOFTWARE\Policies\Microsoft\Office\Common\Security", "automationsecurity", 3);

            // ---- Explorer high-risk list
            StringBuilder hr = new StringBuilder();
            foreach (string[] r in ScriptExts)
                if (!IsDriverPackageExt(r[0])) hr.Append('.').Append(r[0]).Append(';');
            hr.Append(".cpl;.msi;.msp;.lnk;.url;.iso;.img;.vhd;.vhdx");
            Sz(l, M, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Associations", "HighRiskFileTypes", hr.ToString());

            // ---- PowerShell Constrained Language Mode for everyone (blocks .NET/COM/Win32 abuse from PowerShell)
            Sz(l, M, @"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", "__PSLockdownPolicy", "4");

            // ---- MSDT URL handler (Follina-style chains)
            Del(l, @"SOFTWARE\Classes\ms-msdt");
            return l;
        }

        // ------------------------------------------------------------------ apply

        private static bool SameValue(object a, object b)
        {
            if (a == null || b == null) return false;
            string[] sa = a as string[], sb = b as string[];
            if (sa != null && sb != null)
            {
                if (sa.Length != sb.Length) return false;
                for (int i = 0; i < sa.Length; i++) if (sa[i] != sb[i]) return false;
                return true;
            }
            byte[] ba = a as byte[], bb = b as byte[];
            if (ba != null && bb != null)
            {
                if (ba.Length != bb.Length) return false;
                for (int i = 0; i < ba.Length; i++) if (ba[i] != bb[i]) return false;
                return true;
            }
            return a.Equals(b);
        }

        private static List<RegistryKey> UserRoots()
        {
            List<RegistryKey> r = new List<RegistryKey>();
            foreach (string sid in Registry.Users.GetSubKeyNames())
            {
                if (sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase)) continue;
                if (!sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) && !sid.StartsWith("S-1-12-1-", StringComparison.Ordinal)) continue;
                try { RegistryKey k = Registry.Users.OpenSubKey(sid, true); if (k != null) r.Add(k); } catch { }
            }
            return r;
        }

        /// <summary>Writes every value that differs. Returns the number of changes made.</summary>
        public static int Apply(List<RegOp> ops, out int failures)
        {
            int changed = 0, failed = 0;
            List<RegistryKey> users = null;
            foreach (RegOp op in ops)
            {
                List<RegistryKey> roots;
                if (op.Hive == Hive.Machine) { roots = new List<RegistryKey>(); roots.Add(Registry.LocalMachine); }
                else { if (users == null) users = UserRoots(); roots = users; }

                foreach (RegistryKey root in roots)
                {
                    try
                    {
                        switch (op.Op)
                        {
                            case OpKind.CreateKey:
                                using (RegistryKey k = root.OpenSubKey(op.Path))
                                {
                                    if (k == null) { root.CreateSubKey(op.Path).Close(); changed++; }
                                }
                                break;
                            case OpKind.DeleteKey:
                                using (RegistryKey k = root.OpenSubKey(op.Path))
                                {
                                    if (k != null) { k.Close(); root.DeleteSubKeyTree(op.Path); changed++; }
                                }
                                break;
                            case OpKind.Prune:
                                using (RegistryKey k = root.OpenSubKey(op.Path, true))
                                {
                                    if (k == null) break;
                                    foreach (string sub in k.GetSubKeyNames())
                                    {
                                        if (Array.IndexOf(op.Keep, sub) >= 0) continue;
                                        k.DeleteSubKeyTree(sub); changed++;
                                    }
                                }
                                break;
                            case OpKind.Set:
                                using (RegistryKey k = root.CreateSubKey(op.Path))
                                {
                                    object cur = k.GetValue(op.Name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                                    bool same = false;
                                    if (cur != null)
                                    {
                                        RegistryValueKind ck = k.GetValueKind(op.Name);
                                        // LastModified changes every build; treat any existing QWord as current.
                                        same = ck == op.Kind && (op.Kind == RegistryValueKind.QWord || SameValue(cur, op.Value));
                                    }
                                    if (!same) { k.SetValue(op.Name, op.Value, op.Kind); changed++; }
                                }
                                break;
                        }
                    }
                    catch { failed++; }
                }
            }
            if (users != null) foreach (RegistryKey k in users) k.Close();
            failures = failed;
            return changed;
        }

        // ------------------------------------------------------------------ remove

        private static readonly string[][] WindowsDefaults = {
            new[]{"JSFile", "\"%SystemRoot%\\System32\\WScript.exe\" \"%1\" %*"},
            new[]{"JSEFile", "\"%SystemRoot%\\System32\\WScript.exe\" \"%1\" %*"},
            new[]{"VBSFile", "\"%SystemRoot%\\System32\\WScript.exe\" \"%1\" %*"},
            new[]{"VBEFile", "\"%SystemRoot%\\System32\\WScript.exe\" \"%1\" %*"},
            new[]{"WSFFile", "\"%SystemRoot%\\System32\\WScript.exe\" \"%1\" %*"},
            new[]{"WSHFile", "\"%SystemRoot%\\System32\\WScript.exe\" \"%1\" %*"},
            new[]{"htafile", "\"%SystemRoot%\\System32\\mshta.exe\" \"%1\" %*"},
            new[]{"batfile", "\"%1\" %*"},
            new[]{"cmdfile", "\"%1\" %*"},
            new[]{"regfile", "regedit.exe \"%1\""}
        };

        /// <summary>Best-effort removal of what Apply wrote. Used by uninstall.</summary>
        public static void Remove()
        {
            // The whole CodeIdentifiers key goes (not only \0 and \262144), so no empty Safer key or stray value stays.
            string[] killTrees = {
                Safer,
                @"SYSTEM\CurrentControlSet\Control\Srp\Gp",
                @"SOFTWARE\Microsoft\SystemCertificates\Disallowed\" + CertThumb,
                @"SOFTWARE\Policies\Microsoft\Windows\PowerShell", @"SOFTWARE\Policies\Microsoft\PowerShellCore",
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Associations"
            };
            foreach (string t in killTrees)
                try { using (RegistryKey k = Registry.LocalMachine.OpenSubKey(t)) { if (k != null) { k.Close(); Registry.LocalMachine.DeleteSubKeyTree(t); } } } catch { }
            string[] killValues = { "DefaultLevel", "TransparentEnabled", "PolicyScope", "ExecutableTypes", "AuthenticodeEnabled" };
            try { using (RegistryKey k = Registry.LocalMachine.OpenSubKey(Safer, true)) { if (k != null) foreach (string v in killValues) k.DeleteValue(v, false); } } catch { }

            foreach (string p in new string[] { @"SOFTWARE\Microsoft\Windows Script Host\Settings", @"SOFTWARE\WOW6432Node\Microsoft\Windows Script Host\Settings" })
                try { using (RegistryKey k = Registry.LocalMachine.OpenSubKey(p, true)) { if (k != null) foreach (string v in new string[] { "Enabled", "Remote", "TrustPolicy", "IgnoreUserSettings", "DisplayLogo" }) k.DeleteValue(v, false); } } catch { }
            try { using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", true)) { if (k != null) k.DeleteValue("__PSLockdownPolicy", false); } } catch { }
            foreach (string p in new string[] { @"SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell", @"SOFTWARE\WOW6432Node\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell" })
                try { using (RegistryKey k = Registry.LocalMachine.OpenSubKey(p, true)) { if (k != null) k.SetValue("ExecutionPolicy", "RemoteSigned"); } } catch { }

            foreach (RegistryKey u in UserRoots())
            {
                try { using (RegistryKey k = u.OpenSubKey(@"SOFTWARE\Microsoft\Windows Script Host\Settings", true)) { if (k != null) foreach (string v in new string[] { "Enabled", "Remote", "TrustPolicy" }) k.DeleteValue(v, false); } } catch { }
                try { u.DeleteSubKeyTree(@"SOFTWARE\Policies\Microsoft\Office\16.0", false); } catch { }
                try { u.DeleteSubKeyTree(@"SOFTWARE\Policies\Microsoft\Office\Common\Security", false); } catch { }
                u.Close();
            }

            foreach (string pid in ViewerProgIds)
            {
                string def = null;
                foreach (string[] d in WindowsDefaults) if (d[0] == pid) def = d[1];
                string p = @"SOFTWARE\Classes\" + pid + @"\Shell\Open\Command";
                try
                {
                    if (def != null) { using (RegistryKey k = Registry.LocalMachine.CreateSubKey(p)) k.SetValue("", def, RegistryValueKind.ExpandString); }
                    else Registry.LocalMachine.DeleteSubKeyTree(@"SOFTWARE\Classes\" + pid + @"\Shell\Open", false);
                }
                catch { }
            }
            foreach (string pid in new string[] { "JSFile", "JSEFile", "VBSFile", "VBEFile", "WSFFile" })
                try { Registry.LocalMachine.DeleteSubKeyTree(@"SOFTWARE\Classes\" + pid + @"\Shell\Open2", false); } catch { }
            try { Registry.LocalMachine.DeleteSubKeyTree(@"SOFTWARE\Classes\Microsoft.PowerShellScript.1\Shell\0", false); } catch { }
        }

        // ------------------------------------------------------------------ .reg export

        private static string Esc(string s) { return s.Replace("\\", "\\\\").Replace("\"", "\\\""); }

        private static string HexLine(string prefix, byte[] b)
        {
            StringBuilder o = new StringBuilder(prefix);
            int col = prefix.Length;
            for (int i = 0; i < b.Length; i++)
            {
                string h = b[i].ToString("x2") + (i < b.Length - 1 ? "," : "");
                if (col + h.Length > 77) { o.Append("\\\r\n  "); col = 2; }
                o.Append(h); col += h.Length;
            }
            return o.ToString();
        }

        private static byte[] Utf16(string s, bool terminate)
        {
            List<byte> b = new List<byte>(Encoding.Unicode.GetBytes(s));
            if (terminate) { b.Add(0); b.Add(0); }
            return b.ToArray();
        }

        public static string ExportReg(string viewerExe)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append("Windows Registry Editor Version 5.00\r\n\r\n");
            sb.Append("; Generated by ScriptKiddieShield (export-reg). The service applies the same settings itself.\r\n");
            sb.Append("; Safer rules block every script type and script host for non-elevated processes, before they start;\r\n");
            sb.Append("; Policy applies to administrators as well. Double-click opens the read-only viewer.\r\n\r\n");
            string lastKey = null;
            foreach (RegOp op in Build(viewerExe))
            {
                if (op.Op == OpKind.Prune) continue;
                string root = op.Hive == Hive.Machine ? "HKEY_LOCAL_MACHINE" : "HKEY_CURRENT_USER";
                string full = root + "\\" + op.Path;
                if (op.Op == OpKind.DeleteKey) { sb.Append("[-" + full + "]\r\n\r\n"); lastKey = null; continue; }
                // The service prunes rules it does not own; a .reg import cannot, so it deletes and recreates the
                // rule folders. Otherwise rules from an older policy (the Windows\Temp folder rule, the *.inf
                // rule) would survive the import.
                if (op.Op == OpKind.CreateKey && op.Path.StartsWith(Safer + @"\", StringComparison.Ordinal) &&
                    op.Path.EndsWith(@"\Paths", StringComparison.Ordinal))
                {
                    if (lastKey != null) sb.Append("\r\n");
                    sb.Append("[-" + full + "]\r\n\r\n");
                    lastKey = null;
                }
                if (full != lastKey) { if (lastKey != null) sb.Append("\r\n"); sb.Append("[" + full + "]\r\n"); lastKey = full; }
                if (op.Op == OpKind.CreateKey) continue;
                string name = op.Name.Length == 0 ? "@" : "\"" + Esc(op.Name) + "\"";
                switch (op.Kind)
                {
                    case RegistryValueKind.DWord: sb.Append(name + "=dword:" + ((int)op.Value).ToString("x8") + "\r\n"); break;
                    case RegistryValueKind.String: sb.Append(name + "=\"" + Esc((string)op.Value) + "\"\r\n"); break;
                    case RegistryValueKind.ExpandString: sb.Append(HexLine(name + "=hex(2):", Utf16((string)op.Value, true)) + "\r\n"); break;
                    case RegistryValueKind.MultiString:
                        {
                            List<byte> b = new List<byte>();
                            foreach (string s in (string[])op.Value) b.AddRange(Utf16(s, true));
                            b.Add(0); b.Add(0);
                            sb.Append(HexLine(name + "=hex(7):", b.ToArray()) + "\r\n");
                            break;
                        }
                    case RegistryValueKind.QWord: sb.Append(HexLine(name + "=hex(b):", BitConverter.GetBytes((long)op.Value)) + "\r\n"); break;
                    case RegistryValueKind.Binary: sb.Append(HexLine(name + "=hex:", (byte[])op.Value) + "\r\n"); break;
                }
            }
            sb.Append("\r\n");
            return sb.ToString();
        }
    }
}
