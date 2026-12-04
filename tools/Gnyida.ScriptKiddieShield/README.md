# ScriptKiddieShield

> **In Gnyida:** this folder is the ScriptKiddieShield project, built by `Gnyida.ScriptKiddieShield.csproj` (same sources, plus a `--quiet` flag: no message boxes, result as exit code). Gnyida setup offers it as an optional task (off by default) and runs `install --quiet`, or `install --audit --quiet` for "log only". Its policy and runtime guard are unchanged. Gnyida reads `shield.log` into log-only dashboard events (`ScriptKiddieShieldLogMonitor`) and runs its own firewall management in `Gnyida.PolicyHost.exe`, so it keeps working under the shield's Constrained Language Mode. Uninstalling Gnyida removes the shield only if Gnyida setup turned it on.

One exe. Run it, accept the UAC prompt once, and forget it. It blocks script execution of every kind with two independent layers that overlap on purpose.

C# 5, .NET Framework 4.8, x64, built with `csc.exe`. It installs and runs without `schtasks`, `sc.exe`, `notepad.exe`, WMI or `installutil`; it talks to the Windows APIs directly.

## Build

```
build.bat
```

(or the `csc` line inside it, if `.bat` files are blocked on the machine). Output: `bin\ScriptKiddieShield.exe`.

## Use

| Command | Effect |
|---|---|
| *(double-click)* | Install and start. One UAC prompt. |
| `install --audit` | Install, but log only. Read the log for a few days, then run a plain install. |
| `uninstall` | Stop and delete the service, revert the policy. |
| `log` | Open the log in the built-in viewer. |
| `export-reg <file>` | Write the static layer as a `.reg` (this is how `Registry\Restrictions.reg` is produced). |

Install copies the exe to `%ProgramFiles%\ScriptKiddieShield`, registers an auto-start service running as SYSTEM with restart-on-crash, applies the policy, and starts it.

## Layer 1: static policy (before launch)

Applied at install and re-applied every 30 seconds (and for every user that logs in). Any drift is repaired and logged.

- Safer (SRP) rules: about 75 script file types and about 40 script hosts and helpers are Disallowed. Windows and Program Files are allowed, except the user-writable folders inside Windows (`Temp`, `Tasks`, and others).
- Windows Script Host disabled for machine and user.
- Double-clicking a script, batch file, `.reg`, `.jar`, `.py`, `.ahk` and similar opens a read-only viewer built into this exe. Nothing runs.
- PowerShell: AllSigned, plus Constrained Language Mode machine-wide.
- Office: all VBA macros off, internet macros blocked.
- Explorer high-risk file-type list, MSDT URL handler removed.

## Layer 2: runtime guard (after launch)

Polls the process list every 40 ms. Each new process is suspended while it is checked, then resumed or killed. This repeats the static rules and adds behaviour checks:

- Script hosts (`wscript`, `cscript`, `mshta`, `wmic`, `cmstp`, ...) never run.
- An interpreter (`cmd`, `powershell`, `python`, `perl`, `node`, `java`, AutoHotkey, `regsvr32`, `rundll32`, `msbuild`, ...) is killed if its command line names a script file outside Windows and Program Files. This closes the gap that Safer cannot see: `python x.py`, `cmd /c x.bat`, `powershell -File x.ps1`.
- PowerShell: encoded commands, version-2 downgrade, hidden window with download or in-memory primitives.
- Office, PDF readers, browsers, mail clients and archivers spawning shells or interpreters.
- certutil, bitsadmin, regsvr32, rundll32, wmic and msiexec used as downloaders or script launchers.
- Ransomware preparation (`vssadmin delete shadows`, `wbadmin delete catalog`, `bcdedit` recovery off).
- Double-extension executables and right-to-left-override filenames.
- Every 30 seconds: removes script-based Run/RunOnce values, quarantines script files from Startup folders, removes Defender "disable" policy values.

## Where things are

`%ProgramData%\ScriptKiddieShield`: `shield.log`, `allowlist.txt`, `quarantine\`. The folder is writable only by SYSTEM and Administrators.

## Allowing something

- Put the script under `Program Files` or `Windows`: passes both layers.
- Or add a substring of its command line to `allowlist.txt`: bypasses the runtime layer only. Safer still blocks the file type, so use this for interpreter-driven scripts, not for `.bat`/`.cmd` launched directly.

## Expect disruption

This is deliberately strict. Python, Node, PowerShell and batch files outside Program Files will be killed, `cscript`, `wmic`, `wsl` and `bash` do not run, and `.ps1` files need a signature. Use `--audit` first.

## Limits

- The runtime layer works after a process starts. A process is suspended before it gets to do much, but a handle cannot be opened on protected processes.
- A user with administrator rights can uninstall it. It resists non-admin tampering, not a determined admin.
- Not tested here: install and service start (requires elevation). Compile, `.reg` export and the detection rules were tested.
