<#
    Gnyida SecurityCheckup.ps1 - read-only host checkup.

    Run hidden by Gnyida.Service (SanityCheckupService) about every four hours. This script ONLY LOOKS:
    it never changes a setting, stops a process, deletes a file or contacts a remote host (the only name
    lookup is the local "wpad" check). It writes one JSON object per line to -OutFile:

      {"section","id","title","severity","evidence","family","pid","process","technique"}

    severity: info | low | medium | high | critical. "family" is set only where the observation is
    unambiguous for a terminal family; the service demotes a finding without a typed family to Tier2 and
    maps every finding to LogOnly, so nothing here is ever kill authority on its own.

    Built-in tools first (CIM/cmdlets), raw fallbacks (reg, netstat, wmic-free .NET) on debloated Windows.
    Windows PowerShell 5.1 compatible. ASCII only.
#>
param([Parameter(Mandatory = $true)][string]$OutFile)

Set-StrictMode -Off
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

$script:Count = 0
$script:Deadline = (Get-Date).AddMinutes(12)
# Cmdlets only (no .NET writer), so the checkup still reports under Constrained Language Mode.
Out-File -FilePath $OutFile -InputObject '' -NoNewline -Encoding ASCII

function Cut([string]$s, [int]$n = 600) { if ($null -eq $s) { return '' }; if ($s.Length -gt $n) { return $s.Substring(0, $n) + '...' }; return $s }

function Add-Finding {
    param([string]$Section, [string]$Id, [string]$Title, [string]$Severity, [string]$Evidence,
          [string]$Family = '', [int]$ProcId = 0, [string]$Process = '', [string]$Technique = '')
    if ($script:Count -ge 400) { return }
    $o = [ordered]@{
        section = $Section; id = $Id; title = $Title; severity = $Severity; evidence = (Cut $Evidence)
        family = $Family; pid = $ProcId; process = $Process; technique = $Technique
    }
    Add-Content -Path $OutFile -Value ($o | ConvertTo-Json -Compress) -Encoding UTF8
    $script:Count++
}

function Test-UserWritablePath([string]$p) {
    if (-not $p) { return $false }
    $l = $p.ToLowerInvariant()
    if ($l.Contains('\programdata\microsoft\windows defender\')) { return $false }
    foreach ($m in @('\users\', '\programdata\', '\windows\temp\', '\temp\', '\appdata\', '\perflogs\', '$recycle.bin\')) {
        if ($l.Contains($m)) { return $true }
    }
    return $false
}

function Get-ExePath([string]$cmd) {
    if (-not $cmd) { return '' }
    $c = $cmd.Trim()
    if ($c.StartsWith('"')) { $e = $c.IndexOf('"', 1); if ($e -gt 1) { return $c.Substring(1, $e - 1) } }
    $m = [regex]::Match($c, '^(.*?\.(exe|dll|bat|cmd|ps1|vbs|js|hta|scr|com))(\s|$)', 'IgnoreCase')
    if ($m.Success) { return $m.Groups[1].Value }
    return ($c -split '\s+')[0]
}

function Get-Procs {
    $p = Get-CimInstance Win32_Process
    if (-not $p) { $p = Get-WmiObject Win32_Process }
    return @($p)
}

function Get-RegValue([string]$path, [string]$name) {
    try { return (Get-ItemProperty -Path $path -Name $name -ErrorAction Stop).$name } catch { return $null }
}

$Procs = Get-Procs
$ProcById = @{}
foreach ($p in $Procs) { $ProcById[[int]$p.ProcessId] = $p }

# ---------------------------------------------------------------- 1. Sessions
function Check-Sessions {
    $s = 'Sessions'
    $out = & qwinsta 2>$null
    foreach ($line in $out) {
        if ($line -match 'rdp-tcp#\d+' -and $line -match 'Active') {
            Add-Finding $s 'SES-001' 'Remote desktop session active' 'medium' ($line.Trim()) '' 0 '' 'T1021.001'
        } elseif ($line -match 'Disc' -and $line -match '\s\d+\s') {
            Add-Finding $s 'SES-002' 'Disconnected session left open' 'low' ($line.Trim()) '' 0 '' 'T1563'
        }
    }
}

# ---------------------------------------------------------------- 2. Listeners
function Check-Listeners {
    $s = 'Listeners'
    $rows = @()
    if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
        foreach ($c in (Get-NetTCPConnection -State Listen)) {
            if ($c.LocalAddress -in @('127.0.0.1', '::1')) { continue }
            $rows += [pscustomobject]@{ Port = $c.LocalPort; ProcId = [int]$c.OwningProcess }
        }
    } else {
        foreach ($l in (netstat -ano -p tcp)) {
            if ($l -match '^\s*TCP\s+(\S+):(\d+)\s+\S+\s+LISTENING\s+(\d+)') {
                if ($Matches[1] -in @('127.0.0.1', '[::1]')) { continue }
                $rows += [pscustomobject]@{ Port = [int]$Matches[2]; ProcId = [int]$Matches[3] }
            }
        }
    }
    foreach ($r in $rows) {
        $proc = $ProcById[$r.ProcId]
        if (-not $proc) { continue }
        $path = [string]$proc.ExecutablePath
        if ($path -and (Test-UserWritablePath $path)) {
            Add-Finding $s 'LST-001' 'Network listener from a user-writable location' 'medium' ("$($proc.Name) (PID $($r.ProcId)) listens on port $($r.Port) from $path") '' $r.ProcId $proc.Name 'T1571'
        }
    }
}

# ---------------------------------------------------------------- 3. Debug channels
function Check-DebugChannels {
    $s = 'Debug channels'
    foreach ($p in $Procs) {
        $cl = [string]$p.CommandLine
        if (-not $cl) { continue }
        if ($cl -match '--remote-debugging-(port|pipe)') {
            Add-Finding $s 'DBG-001' 'Browser remote-debugging channel open' 'high' "$($p.Name) (PID $($p.ProcessId)): $cl" '' $p.ProcessId $p.Name 'T1539'
        } elseif ($cl -match '-agentlib:jdwp|-Xrunjdwp|--inspect(-brk)?=0\.0\.0\.0|--inspect-brk') {
            Add-Finding $s 'DBG-002' 'Remote debugger channel in a process command line' 'medium' "$($p.Name) (PID $($p.ProcessId)): $cl" '' $p.ProcessId $p.Name 'T1055'
        }
    }
}

# ---------------------------------------------------------------- 4. Capture devices
function Check-CaptureDevices {
    $s = 'Capture devices'
    foreach ($cap in @('webcam', 'microphone', 'graphicsCaptureProgrammatic')) {
        foreach ($hive in (Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue)) {
            if ($hive.PSChildName -like '*_Classes') { continue }
            $base = "Registry::HKEY_USERS\$($hive.PSChildName)\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\$cap\NonPackaged"
            foreach ($k in (Get-ChildItem $base -ErrorAction SilentlyContinue)) {
                $start = Get-RegValue $k.PSPath 'LastUsedTimeStart'
                $stop = Get-RegValue $k.PSPath 'LastUsedTimeStop'
                if ($start -and ($stop -eq 0 -or $start -gt $stop)) {
                    $path = $k.PSChildName.Replace('#', '\')
                    $sev = 'low'; if (Test-UserWritablePath $path) { $sev = 'medium' }
                    Add-Finding $s 'CAP-001' "$cap in use now" $sev $path '' 0 (Split-Path $path -Leaf) 'T1123'
                }
            }
        }
    }
}

# ---------------------------------------------------------------- 5. Dangerous command lines
function Check-CommandLines {
    $s = 'Dangerous command lines'
    $rx = '(?i)(-enc(odedcommand)?\s+[A-Za-z0-9+/=]{40,})|(downloadstring|downloadfile|invoke-webrequest|iwr\s|iex\s*\()|(frombase64string)|(certutil.*-urlcache)|(bitsadmin.*/transfer)|(mshta\s+https?:)|(rundll32.*javascript:)|(regsvr32.*/i:https?:)|(wmic.*process\s+call\s+create)|(vssadmin.*delete\s+shadows)|(bcdedit.*recoveryenabled\s+no)|(wbadmin.*delete)|(net\s+user\s+\S+\s+\S+\s+/add)'
    foreach ($p in $Procs) {
        $cl = [string]$p.CommandLine
        if ($cl -and $p.ProcessId -ne $PID -and $cl -match $rx) {
            Add-Finding $s 'CMD-001' 'Dangerous command line' 'high' "$($p.Name) (PID $($p.ProcessId)): $cl" '' $p.ProcessId $p.Name 'T1059'
        }
    }
}

# ---------------------------------------------------------------- 6. Browser integrity
function Check-BrowserIntegrity {
    $s = 'Browser integrity'
    foreach ($root in @('HKLM:\SOFTWARE\Policies\Google\Chrome', 'HKLM:\SOFTWARE\Policies\Microsoft\Edge', 'HKLM:\SOFTWARE\Policies\BraveSoftware\Brave')) {
        $force = Join-Path $root 'ExtensionInstallForcelist'
        if (Test-Path $force) {
            $vals = (Get-Item $force).Property | ForEach-Object { (Get-ItemProperty $force).$_ }
            if ($vals) { Add-Finding $s 'BRW-001' 'Browser extensions force-installed by policy' 'medium' ("$root : " + ($vals -join '; ')) '' 0 '' 'T1176' }
        }
        foreach ($n in @('ProxyServer', 'ProxyPacUrl', 'ProxySettings')) {
            $v = Get-RegValue $root $n
            if ($v) { Add-Finding $s 'BRW-002' "Browser policy sets $n" 'medium' "$root $n = $v" '' 0 '' 'T1557' }
        }
    }
    $shell = New-Object -ComObject WScript.Shell
    $dirs = @("$env:PUBLIC\Desktop", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs")
    foreach ($d in (Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue)) { $dirs += "$($d.FullName)\Desktop"; $dirs += "$($d.FullName)\AppData\Roaming\Microsoft\Windows\Start Menu\Programs" }
    foreach ($d in $dirs) {
        foreach ($lnk in (Get-ChildItem $d -Filter *.lnk -Recurse -ErrorAction SilentlyContinue | Select-Object -First 300)) {
            $sc = $shell.CreateShortcut($lnk.FullName)
            if ($sc.TargetPath -match '(?i)(chrome|msedge|brave|vivaldi|firefox)\.exe$' -and $sc.Arguments -match '(?i)--load-extension|--remote-debugging|--disable-web-security|--proxy-server|--user-data-dir') {
                Add-Finding $s 'BRW-003' 'Browser shortcut carries risky launch arguments' 'high' "$($lnk.FullName): $($sc.Arguments)" '' 0 '' 'T1176'
            }
        }
    }
}

# ---------------------------------------------------------------- 7. Rogue root certificates
function Check-RootCerts {
    $s = 'Root certificates'
    $badNames = 'Fiddler|mitmproxy|Burp|Charles Proxy|Proxyman|Superfish|eDellRoot|DSDTestProvider|Komodia|DO_NOT_TRUST|Cloudflare Warp|Zscaler|Netskope'
    foreach ($store in @('Cert:\LocalMachine\Root', 'Cert:\CurrentUser\Root')) {
        foreach ($c in (Get-ChildItem $store -ErrorAction SilentlyContinue)) {
            if ($c.Subject -match $badNames) {
                Add-Finding $s 'CRT-001' 'Interception-capable root certificate trusted' 'high' "$store $($c.Subject) [$($c.Thumbprint)]" '' 0 '' 'T1553.004'
            }
        }
    }
    $user = @(Get-ChildItem 'Cert:\CurrentUser\Root' -ErrorAction SilentlyContinue | Where-Object { $_.Issuer -eq $_.Subject })
    if ($user.Count -gt 0) {
        Add-Finding $s 'CRT-002' 'Self-signed roots in the current user store' 'low' (($user | ForEach-Object { $_.Subject }) -join ' | ') '' 0 '' 'T1553.004'
    }
}

# ---------------------------------------------------------------- 8. Proxy / hosts
function Check-ProxyHosts {
    $s = 'Proxy and hosts'
    foreach ($key in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings')) {
        $en = Get-RegValue $key 'ProxyEnable'; $srv = Get-RegValue $key 'ProxyServer'; $pac = Get-RegValue $key 'AutoConfigURL'
        if ($en -eq 1 -and $srv) { Add-Finding $s 'PRX-001' 'System proxy enabled' 'medium' "$key ProxyServer=$srv" '' 0 '' 'T1090' }
        if ($pac) { Add-Finding $s 'PRX-002' 'Proxy auto-config URL set' 'medium' "$key AutoConfigURL=$pac" '' 0 '' 'T1090' }
    }
    $hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
    foreach ($l in (Get-Content $hosts -ErrorAction SilentlyContinue)) {
        $t = $l.Trim()
        if (-not $t -or $t.StartsWith('#')) { continue }
        if ($t -match '(?i)microsoft|windowsupdate|defender|virustotal|malwarebytes|kaspersky|eset|avast|symantec|crowdstrike|sentinelone') {
            Add-Finding $s 'HST-001' 'Hosts entry redirects a security or update domain' 'high' $t '' 0 '' 'T1565.001'
        } elseif ($t -notmatch '^\s*(127\.0\.0\.1|::1|0\.0\.0\.0)\s+(localhost|.*\.local)\s*$') {
            Add-Finding $s 'HST-002' 'Custom hosts entry' 'low' $t '' 0 '' 'T1565.001'
        }
    }
}

# ---------------------------------------------------------------- 9. Persistence
function Check-Persistence {
    $s = 'Persistence'
    foreach ($key in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
                       'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
                       'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce')) {
        $props = Get-ItemProperty $key -ErrorAction SilentlyContinue
        if (-not $props) { continue }
        foreach ($n in ($props.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' })) {
            $exe = Get-ExePath ([string]$n.Value)
            if (Test-UserWritablePath $exe) { Add-Finding $s 'PER-001' 'Autorun entry runs from a user-writable location' 'medium' "$key $($n.Name) = $($n.Value)" '' 0 '' 'T1547.001' }
        }
    }
    # WMI event subscriptions (permanent) other than the default SCM consumer
    foreach ($c in (Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer)) {
        if ($c.Name -eq 'SCM Event Log Consumer') { continue }
        Add-Finding $s 'PER-002' 'WMI permanent event consumer present' 'high' "$($c.CimClass.CimClassName) $($c.Name) $($c.CommandLineTemplate) $($c.ScriptText)" 'WmiPersistence' 0 '' 'T1546.003'
    }
    # Image File Execution Options debuggers
    foreach ($k in (Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue)) {
        $d = Get-RegValue $k.PSPath 'Debugger'
        if ($d) { Add-Finding $s 'PER-003' 'IFEO debugger hijack' 'high' "$($k.PSChildName) -> $d" '' 0 '' 'T1546.012' }
    }
    $ai = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' 'AppInit_DLLs'
    if ($ai) { Add-Finding $s 'PER-004' 'AppInit_DLLs is set' 'high' "AppInit_DLLs = $ai" '' 0 '' 'T1546.010' }
    # Services running from user-writable paths
    foreach ($svc in (Get-CimInstance Win32_Service)) {
        $exe = Get-ExePath ([string]$svc.PathName)
        if (Test-UserWritablePath $exe) { Add-Finding $s 'PER-005' 'Service image in a user-writable location' 'high' "$($svc.Name): $($svc.PathName)" '' 0 '' 'T1543.003' }
    }
    # Scheduled tasks with actions in user-writable locations
    if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
        foreach ($t in (Get-ScheduledTask)) {
            foreach ($a in $t.Actions) {
                if ($a.Execute -and (Test-UserWritablePath (Get-ExePath ([string]$a.Execute)))) {
                    Add-Finding $s 'PER-006' 'Scheduled task runs from a user-writable location' 'medium' "$($t.TaskPath)$($t.TaskName): $($a.Execute) $($a.Arguments)" '' 0 '' 'T1053.005'
                }
            }
        }
    }
    foreach ($dir in @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup")) {
        foreach ($f in (Get-ChildItem $dir -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '\.(exe|bat|cmd|vbs|js|ps1|hta|scr)$' })) {
            Add-Finding $s 'PER-007' 'Script or executable in the Startup folder' 'medium' $f.FullName '' 0 '' 'T1547.001'
        }
    }
}

# ---------------------------------------------------------------- 10. Login history
function Check-LoginHistory {
    $s = 'Login history'
    $since = (Get-Date).AddHours(-24)
    $ok = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624; StartTime = $since } -MaxEvents 400 -ErrorAction SilentlyContinue
    $remote = @()
    foreach ($e in $ok) {
        $x = [xml]$e.ToXml()
        $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
        if (($d['LogonType'] -in @('3', '10')) -and $d['IpAddress'] -and $d['IpAddress'] -notin @('-', '::1', '127.0.0.1') -and $d['TargetUserName'] -notmatch '\$$|^ANONYMOUS') {
            $remote += "$($d['TargetUserName']) from $($d['IpAddress']) type $($d['LogonType'])"
        }
    }
    if ($remote.Count -gt 0) { Add-Finding $s 'LOG-001' 'Remote logons in the last 24 hours' 'medium' (($remote | Select-Object -Unique -First 8) -join ' | ') '' 0 '' 'T1078' }
    $fail = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $since } -MaxEvents 200 -ErrorAction SilentlyContinue)
    if ($fail.Count -ge 20) { Add-Finding $s 'LOG-002' 'Many failed logons in the last 24 hours' 'medium' "$($fail.Count) failures (capped at 200)" '' 0 '' 'T1110' }
}

# ---------------------------------------------------------------- 11. Defender
function Check-Defender {
    $s = 'Defender'
    if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) { return }
    $st = Get-MpComputerStatus
    if (-not $st) { return }
    if ($st.RealTimeProtectionEnabled -eq $false) { Add-Finding $s 'DEF-001' 'Defender real-time protection is off' 'high' 'RealTimeProtectionEnabled = False' '' 0 '' 'T1562.001' }
    if ($st.AntivirusEnabled -eq $false) { Add-Finding $s 'DEF-002' 'Defender antivirus is off' 'medium' 'AntivirusEnabled = False' '' 0 '' 'T1562.001' }
    if ($st.IsTamperProtected -eq $false) { Add-Finding $s 'DEF-003' 'Defender tamper protection is off' 'low' 'IsTamperProtected = False' '' 0 '' 'T1562.001' }
    if ($st.AntivirusSignatureAge -gt 7) { Add-Finding $s 'DEF-004' 'Defender signatures are stale' 'low' "AntivirusSignatureAge = $($st.AntivirusSignatureAge) days" '' 0 '' 'T1562.001' }
    foreach ($t in (Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddDays(-2) } | Select-Object -First 5)) {
        Add-Finding $s 'DEF-005' 'Recent Defender detection' 'medium' "ThreatID $($t.ThreatID) at $($t.InitialDetectionTime) resources: $($t.Resources -join ', ')" '' 0 '' 'T1204'
    }
}

# ---------------------------------------------------------------- 12. Drivers
function Check-Drivers {
    $s = 'Drivers'
    $byovd = '(?i)^(RTCore64|RTCore32|dbutil_2_3|gdrv|AsIO3?|AsrDrv\d*|cpuz\d*|WinRing0(x64)?|iqvw64e?|ene|PhyMem|speedfan|DBUtil|kprocesshacker|procexp\d*|mhyprot\d*|ncpl|zam64|TfSysMon|NSecKrnl|BS_Flash64|AsUpIO)$'
    foreach ($d in (Get-CimInstance Win32_SystemDriver | Where-Object { $_.State -eq 'Running' })) {
        $path = Get-ExePath ([string]$d.PathName)
        if ($d.Name -match $byovd) {
            Add-Finding $s 'DRV-001' 'Driver from a known vulnerable-driver family is loaded' 'high' "$($d.Name): $path" 'BYOVD' 0 '' 'T1068'
        } elseif ($path -and (Test-UserWritablePath $path)) {
            Add-Finding $s 'DRV-002' 'Running driver image in a user-writable location' 'high' "$($d.Name): $path" '' 0 '' 'T1068'
        }
    }
}

# ---------------------------------------------------------------- 13. DNS
function Check-Dns {
    $s = 'DNS'
    $known = '^(1\.1\.1\.1|1\.0\.0\.1|8\.8\.8\.8|8\.8\.4\.4|9\.9\.9\.9|149\.112\.112\.112|208\.67\.222\.222|208\.67\.220\.220)$'
    $private = '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|127\.|fe80:|fd|::1)'
    if (Get-Command Get-DnsClientServerAddress -ErrorAction SilentlyContinue) {
        foreach ($a in (Get-DnsClientServerAddress -AddressFamily IPv4)) {
            foreach ($ip in $a.ServerAddresses) {
                if ($ip -notmatch $known -and $ip -notmatch $private) {
                    Add-Finding $s 'DNS-001' 'Unfamiliar public DNS resolver configured' 'medium' "$($a.InterfaceAlias): $ip" '' 0 '' 'T1584.002'
                }
            }
        }
    }
}

# ---------------------------------------------------------------- 14. Account basics
function Check-Accounts {
    $s = 'Accounts'
    if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
        foreach ($u in (Get-LocalUser)) {
            if ($u.Name -like '*$') { Add-Finding $s 'ACC-001' 'Local account name ends with $ (hidden-account trick)' 'high' $u.Name '' 0 '' 'T1564.002' }
            if ($u.Name -eq 'Guest' -and $u.Enabled) { Add-Finding $s 'ACC-002' 'Guest account is enabled' 'medium' 'Guest enabled' '' 0 '' 'T1078.001' }
            if ($u.Enabled -and $u.PasswordRequired -eq $false) { Add-Finding $s 'ACC-003' 'Enabled account does not require a password' 'medium' $u.Name '' 0 '' 'T1078.003' }
        }
    }
    if (Get-Command Get-LocalGroupMember -ErrorAction SilentlyContinue) {
        $adm = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue)
        if ($adm.Count -gt 3) { Add-Finding $s 'ACC-004' 'Many members in the local Administrators group' 'low' (($adm | ForEach-Object { $_.Name }) -join ', ') '' 0 '' 'T1078.003' }
    }
}

# ---------------------------------------------------------------- 15. Fresh drops
function Check-FreshDrops {
    $s = 'Fresh drops'
    $cut = (Get-Date).AddHours(-24)
    $dirs = @("$env:SystemRoot\Temp", "$env:PUBLIC", "$env:ProgramData")
    foreach ($d in (Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue)) {
        $dirs += "$($d.FullName)\AppData\Local\Temp"; $dirs += "$($d.FullName)\AppData\Roaming"; $dirs += "$($d.FullName)\Downloads"
    }
    $hits = @()
    foreach ($dir in $dirs) {
        if ((Get-Date) -gt $script:Deadline) { break }
        $found = Get-ChildItem $dir -File -Recurse -Include *.exe, *.dll, *.scr, *.bat, *.cmd, *.ps1, *.vbs, *.js, *.hta -ErrorAction SilentlyContinue |
            Where-Object { $_.CreationTime -gt $cut } | Select-Object -First 25
        $hits += $found
    }
    if ($hits.Count -gt 0) {
        $sev = 'low'; if (@($hits | Where-Object { $_.DirectoryName -match '(?i)\\Public$|\\ProgramData$|\\Windows\\Temp$' }).Count -gt 0) { $sev = 'medium' }
        Add-Finding $s 'DRP-001' 'Executable or script files created in the last 24 hours in writable locations' $sev (($hits | Select-Object -First 8 | ForEach-Object { $_.FullName }) -join ' | ') '' 0 '' 'T1105'
    }
}

# ---------------------------------------------------------------- 16. Screen recorders and remote-access tools
function Check-Recorders {
    $s = 'Screen recorders'
    $remote = '^(anydesk|teamviewer|screenconnect|rustdesk|ultravnc|tightvnc|winvnc|radmin|ammyy|supremo|meshagent|atera|splashtop|remcos|netsupport|client32)'
    $rec = '^(obs64|obs32|bandicam|camtasia|screenpresso|sharex|snagit|fraps|ffmpeg)'
    foreach ($p in $Procs) {
        $n = ([string]$p.Name) -replace '\.exe$', ''
        $path = [string]$p.ExecutablePath
        if ($n -match $remote) {
            $sev = 'low'; if (Test-UserWritablePath $path) { $sev = 'high' }
            Add-Finding $s 'REC-001' 'Remote-access tool running' $sev "$($p.Name) (PID $($p.ProcessId)) $path" '' $p.ProcessId $p.Name 'T1219'
        } elseif ($n -match $rec) {
            $sev = 'low'; if ($path -and (Test-UserWritablePath $path) -and $n -eq 'ffmpeg') { $sev = 'medium' }
            Add-Finding $s 'REC-002' 'Screen recorder running' $sev "$($p.Name) (PID $($p.ProcessId)) $([string]$p.CommandLine)" '' $p.ProcessId $p.Name 'T1113'
        }
    }
}

# ---------------------------------------------------------------- 17. Defense configuration
function Check-DefenseConfig {
    $s = 'Defense configuration'
    if (Get-Command Get-NetFirewallProfile -ErrorAction SilentlyContinue) {
        foreach ($f in (Get-NetFirewallProfile)) { if ($f.Enabled -eq 'False' -or $f.Enabled -eq $false) { Add-Finding $s 'CFG-001' "Firewall profile $($f.Name) is off" 'high' "$($f.Name) disabled" '' 0 '' 'T1562.004' } }
    }
    if ((Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA') -eq 0) { Add-Finding $s 'CFG-002' 'UAC is disabled' 'high' 'EnableLUA = 0' '' 0 '' 'T1548.002' }
    if ((Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'ConsentPromptBehaviorAdmin') -eq 0) { Add-Finding $s 'CFG-003' 'UAC elevates without prompting' 'medium' 'ConsentPromptBehaviorAdmin = 0' '' 0 '' 'T1548.002' }
    if ((Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential') -eq 1) { Add-Finding $s 'CFG-004' 'WDigest stores plaintext credentials' 'high' 'UseLogonCredential = 1' '' 0 '' 'T1003.001' }
    if ((Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL') -ne 1) { Add-Finding $s 'CFG-005' 'LSASS is not configured as a protected process' 'low' 'RunAsPPL is not 1' '' 0 '' 'T1003.001' }
    if ((Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled') -eq 'Off') { Add-Finding $s 'CFG-006' 'SmartScreen is off' 'medium' 'SmartScreenEnabled = Off' '' 0 '' 'T1562.001' }
    if (Get-Command Confirm-SecureBootUEFI -ErrorAction SilentlyContinue) {
        $sb = $null; try { $sb = Confirm-SecureBootUEFI -ErrorAction Stop } catch { }
        if ($sb -eq $false) { Add-Finding $s 'CFG-007' 'Secure Boot is off' 'low' 'Confirm-SecureBootUEFI = False' '' 0 '' 'T1542' }
    }
}

# ---------------------------------------------------------------- 18. Sharing
function Check-Sharing {
    $s = 'Sharing'
    if (Get-Command Get-SmbShare -ErrorAction SilentlyContinue) {
        foreach ($sh in (Get-SmbShare | Where-Object { $_.Special -eq $false })) {
            Add-Finding $s 'SHR-001' 'Non-default SMB share' 'low' "$($sh.Name) -> $($sh.Path)" '' 0 '' 'T1021.002'
        }
        $cfg = Get-SmbServerConfiguration
        if ($cfg -and $cfg.EnableSMB1Protocol) { Add-Finding $s 'SHR-002' 'SMB1 server protocol is enabled' 'medium' 'EnableSMB1Protocol = True' '' 0 '' 'T1210' }
    }
}

# ---------------------------------------------------------------- 19. Recent changes
function Check-RecentChanges {
    $s = 'Recent changes'
    $since = (Get-Date).AddHours(-24)
    foreach ($e in (Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $since } -MaxEvents 30 -ErrorAction SilentlyContinue)) {
        $img = [string]$e.Properties[1].Value
        $sev = 'low'; if (Test-UserWritablePath (Get-ExePath $img)) { $sev = 'high' }
        Add-Finding $s 'CHG-001' 'New service installed' $sev "$($e.Properties[0].Value): $img" '' 0 '' 'T1543.003'
    }
    if (Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 1102; StartTime = $since } -MaxEvents 1 -ErrorAction SilentlyContinue) {
        Add-Finding $s 'CHG-002' 'Security audit log was cleared' 'high' 'Event 1102 in the last 24 hours' '' 0 '' 'T1070.001'
    }
    foreach ($e in (Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4720; StartTime = $since } -MaxEvents 10 -ErrorAction SilentlyContinue)) {
        Add-Finding $s 'CHG-003' 'Local account created' 'medium' (Cut $e.Message 200) '' 0 '' 'T1136.001'
    }
    foreach ($e in (Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4732; StartTime = $since } -MaxEvents 10 -ErrorAction SilentlyContinue)) {
        if ($e.Message -match 'Administrators') { Add-Finding $s 'CHG-004' 'Member added to Administrators' 'medium' (Cut $e.Message 200) '' 0 '' 'T1098' }
    }
}

# ---------------------------------------------------------------- 20. Office and script safety
function Check-OfficeScript {
    $s = 'Office and script safety'
    foreach ($v in @('14.0', '15.0', '16.0')) {
        foreach ($app in @('Word', 'Excel', 'PowerPoint', 'Outlook')) {
            $k = "HKCU:\SOFTWARE\Microsoft\Office\$v\$app\Security"
            if ((Get-RegValue $k 'VBAWarnings') -eq 1) { Add-Finding $s 'OFF-001' "$app macros run without warning" 'medium' "$k VBAWarnings = 1" '' 0 '' 'T1137' }
            if ((Get-RegValue $k 'AccessVBOM') -eq 1) { Add-Finding $s 'OFF-002' "$app trusts VBA project access" 'medium' "$k AccessVBOM = 1" '' 0 '' 'T1137' }
        }
    }
    if (Get-Command Get-WindowsOptionalFeature -ErrorAction SilentlyContinue) {
        $v2 = Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -ErrorAction SilentlyContinue
        if ($v2 -and $v2.State -eq 'Enabled') { Add-Finding $s 'OFF-003' 'PowerShell 2.0 is enabled (downgrade path)' 'low' 'MicrosoftWindowsPowerShellV2Root enabled' '' 0 '' 'T1059.001' }
    }
}

# ---------------------------------------------------------------- 21. Telemetry and logging policy
function Check-Telemetry {
    $s = 'Telemetry and logging'
    $t = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' 'AllowTelemetry'
    if ($null -ne $t -and $t -gt 1) { Add-Finding $s 'TEL-001' 'Windows diagnostic data level above Basic' 'low' "AllowTelemetry = $t" '' 0 '' '' }
    if ((Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging') -ne 1) {
        Add-Finding $s 'TEL-002' 'PowerShell script-block logging is not enabled' 'low' 'EnableScriptBlockLogging is not 1' '' 0 '' 'T1562.002'
    }
    $log = Get-WinEvent -ListLog Security -ErrorAction SilentlyContinue
    if ($log -and $log.MaximumSizeInBytes -lt 20MB) { Add-Finding $s 'TEL-003' 'Security event log is small' 'medium' "MaximumSizeInBytes = $($log.MaximumSizeInBytes)" '' 0 '' 'T1070.001' }
    $el = Get-Service EventLog -ErrorAction SilentlyContinue
    if ($el -and $el.Status -ne 'Running') { Add-Finding $s 'TEL-004' 'Windows Event Log service is not running' 'high' "EventLog status = $($el.Status)" '' 0 '' 'T1562.002' }
}

# ---------------------------------------------------------------- 22. Elite hiding spots
function Check-HidingSpots {
    $s = 'Elite hiding spots'
    # COM hijack in the per-user class registration
    foreach ($k in (Get-ChildItem 'HKCU:\Software\Classes\CLSID' -ErrorAction SilentlyContinue | Select-Object -First 400)) {
        $dll = (Get-ItemProperty (Join-Path $k.PSPath 'InprocServer32') -ErrorAction SilentlyContinue).'(default)'
        if ($dll -and (Test-UserWritablePath $dll)) { Add-Finding $s 'HID-001' 'Per-user COM registration loads a DLL from a user-writable location' 'high' "$($k.PSChildName) -> $dll" '' 0 '' 'T1546.015' }
    }
    # LSA packages
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $defaults = @{ 'Authentication Packages' = @('msv1_0'); 'Security Packages' = @('', 'kerberos', 'msv1_0', 'schannel', 'wdigest', 'tspkg', 'pku2u', 'cloudap', 'negoextender'); 'Notification Packages' = @('scecli', 'rassfm') }
    foreach ($n in $defaults.Keys) {
        foreach ($v in @(Get-RegValue $lsa $n)) {
            $name = ([string]$v).Trim().ToLowerInvariant()
            if ($name -and ($defaults[$n] -notcontains $name)) { Add-Finding $s 'HID-002' "Non-default LSA package in '$n'" 'high' "$n contains $v" 'CredentialDump' 0 '' 'T1547.002' }
        }
    }
    # Credential providers outside System32
    foreach ($k in (Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers' -ErrorAction SilentlyContinue)) {
        $clsid = $k.PSChildName
        $dll = (Get-ItemProperty "Registry::HKEY_CLASSES_ROOT\CLSID\$clsid\InprocServer32" -ErrorAction SilentlyContinue).'(default)'
        if ($dll -and $dll -notmatch '(?i)^(%systemroot%|[A-Z]:\\windows)\\system32\\') { Add-Finding $s 'HID-003' 'Credential provider DLL outside System32' 'medium' "$clsid -> $dll" '' 0 '' 'T1556' }
    }
    # CLR profiler hijack
    foreach ($where in @('HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'HKCU:\Environment')) {
        foreach ($n in @('COR_PROFILER', 'COR_PROFILER_PATH', 'CORECLR_PROFILER', 'CORECLR_PROFILER_PATH', 'COR_ENABLE_PROFILING')) {
            $v = Get-RegValue $where $n
            if ($v) { Add-Finding $s 'HID-004' 'CLR profiler environment variable is set' 'high' "$where $n = $v" '' 0 '' 'T1574.012' }
        }
    }
    # NRPT
    if (Get-Command Get-DnsClientNrptRule -ErrorAction SilentlyContinue) {
        foreach ($r in (Get-DnsClientNrptRule)) { Add-Finding $s 'HID-005' 'DNS name resolution policy (NRPT) rule present' 'medium' "$($r.Namespace) -> $($r.NameServers)" '' 0 '' 'T1565.001' }
    }
    # Defender exclusions
    if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) {
        $mp = Get-MpPreference
        foreach ($x in @($mp.ExclusionPath) + @($mp.ExclusionProcess) + @($mp.ExclusionExtension)) {
            if (-not $x) { continue }
            $sev = 'medium'; if ($x -match '(?i)^[A-Z]:\\?$|\\users\\?$|\\temp|\\appdata|\\downloads') { $sev = 'high' }
            Add-Finding $s 'HID-006' 'Defender exclusion' $sev ([string]$x) '' 0 '' 'T1562.001'
        }
    }
}

# ---------------------------------------------------------------- 23. Process masquerade
function Check-Masquerade {
    $s = 'Process masquerade'
    $sys32 = "$env:SystemRoot\System32\"
    $expected = @{
        'svchost.exe' = $sys32; 'lsass.exe' = $sys32; 'csrss.exe' = $sys32; 'services.exe' = $sys32; 'smss.exe' = $sys32
        'wininit.exe' = $sys32; 'winlogon.exe' = $sys32; 'spoolsv.exe' = $sys32; 'taskhostw.exe' = $sys32; 'dwm.exe' = $sys32
        'conhost.exe' = $sys32; 'explorer.exe' = "$env:SystemRoot\"; 'rundll32.exe' = $sys32; 'dllhost.exe' = $sys32
    }
    $lookalike = '^(svch0st|scvhost|svhost|svchosts|lsasss|lssas|lsas|iexplorer|expl0rer|explore|csrs|crss|winlog0n|servic3s|spoolsvc|taskhost64)\.exe$'
    foreach ($p in $Procs) {
        $n = ([string]$p.Name).ToLowerInvariant()
        $path = [string]$p.ExecutablePath
        if ($n -match $lookalike) {
            Add-Finding $s 'MSQ-001' 'Process name imitates a Windows process' 'high' "$($p.Name) (PID $($p.ProcessId)) $path" '' $p.ProcessId $p.Name 'T1036.005'
        } elseif ($expected.ContainsKey($n) -and $path -and ($path -notlike ($expected[$n] + '*')) -and ($path -notmatch '(?i)\\SysWOW64\\')) {
            Add-Finding $s 'MSQ-002' 'Windows process name running from an unexpected path' 'high' "$($p.Name) (PID $($p.ProcessId)) $path" '' $p.ProcessId $p.Name 'T1036.005'
        }
    }
}

# ---------------------------------------------------------------- 24. LOLBin abuse
function Check-LolBins {
    $s = 'LOLBin abuse'
    $lol = '^(certutil|mshta|regsvr32|rundll32|wscript|cscript|bitsadmin|msbuild|installutil|regasm|regsvcs|cmstp|forfiles|pcalua|odbcconf|ieexec|msiexec)\.exe$'
    $risky = '^(winword|excel|powerpnt|outlook|acrord32|acrobat|chrome|msedge|firefox|brave|teams|onenote)\.exe$'
    foreach ($p in $Procs) {
        if (([string]$p.Name) -notmatch $lol) { continue }
        $parent = $ProcById[[int]$p.ParentProcessId]
        if ($parent -and ([string]$parent.Name) -match $risky) {
            Add-Finding $s 'LOL-001' 'Living-off-the-land binary launched by a document or browser process' 'high' "$($parent.Name) -> $($p.Name) (PID $($p.ProcessId)): $([string]$p.CommandLine)" '' $p.ProcessId $p.Name 'T1218'
        } elseif (([string]$p.CommandLine) -match '(?i)https?://|\\\\[a-z0-9.\-]+\\') {
            Add-Finding $s 'LOL-002' 'Living-off-the-land binary with a remote target' 'medium' "$($p.Name) (PID $($p.ProcessId)): $([string]$p.CommandLine)" '' $p.ProcessId $p.Name 'T1218'
        }
    }
}

# ---------------------------------------------------------------- 25. Reflective memory implants
function Check-MemoryImplants {
    $s = 'Reflective memory implants'
    if (-not ('GnyidaCheckup.Mem' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace GnyidaCheckup {
  public static class Mem {
    [StructLayout(LayoutKind.Sequential)] public struct MBI { public IntPtr BaseAddress; public IntPtr AllocationBase; public uint AllocationProtect; public IntPtr RegionSize; public uint State; public uint Protect; public uint Type; }
    [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")] public static extern IntPtr VirtualQueryEx(IntPtr h, IntPtr addr, out MBI mbi, IntPtr len);
    [DllImport("kernel32.dll")] public static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr read);
    // Counts private RWX regions (>= 64 KB) that begin with an "MZ" header: a PE mapped by hand, not by the loader.
    public static int CountMappedPe(int pid) {
      IntPtr h = OpenProcess(0x0410, false, pid);
      if (h == IntPtr.Zero) return -1;
      int hits = 0;
      try {
        long addr = 0; int guard = 0;
        MBI m;
        while (guard++ < 20000 && VirtualQueryEx(h, new IntPtr(addr), out m, new IntPtr(Marshal.SizeOf(typeof(MBI)))) != IntPtr.Zero) {
          long size = m.RegionSize.ToInt64();
          if (m.State == 0x1000 && m.Type == 0x20000 && (m.Protect == 0x40 || m.Protect == 0x80) && size >= 0x10000) {
            byte[] b = new byte[2]; IntPtr rd;
            if (ReadProcessMemory(h, m.BaseAddress, b, new IntPtr(2), out rd) && b[0] == 0x4D && b[1] == 0x5A) hits++;
          }
          long next = addr + size;
          if (next <= addr) break;
          addr = next;
        }
      } finally { CloseHandle(h); }
      return hits;
    }
  }
}
'@
    }
    $scanned = 0
    foreach ($p in $Procs) {
        if ((Get-Date) -gt $script:Deadline -or $scanned -ge 700) { break }
        $id = [int]$p.ProcessId
        if ($id -le 4 -or $id -eq $PID) { continue }
        $scanned++
        $hits = [GnyidaCheckup.Mem]::CountMappedPe($id)
        if ($hits -gt 0) {
            Add-Finding $s 'MEM-001' 'Private executable memory holds a hand-mapped PE image' 'high' "$($p.Name) (PID $id) has $hits RWX private region(s) starting with an MZ header" 'Injection' $id $p.Name 'T1620'
        }
    }
}

# ---------------------------------------------------------------- 26. Dirty tricks
function Check-DirtyTricks {
    $s = 'Dirty tricks'
    # Unquoted service paths
    foreach ($svc in (Get-CimInstance Win32_Service)) {
        $pn = [string]$svc.PathName
        if ($pn -and -not $pn.StartsWith('"') -and $pn -match '^[A-Za-z]:\\[^"]*\s[^"]*\.exe' -and $pn -notmatch '(?i)^[A-Za-z]:\\windows\\') {
            Add-Finding $s 'DRT-001' 'Unquoted service path with a space' 'medium' "$($svc.Name): $pn" '' 0 '' 'T1574.009'
        }
    }
    # Autologon with a stored password
    $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    if ((Get-RegValue $wl 'AutoAdminLogon') -eq '1' -and (Get-RegValue $wl 'DefaultPassword')) {
        Add-Finding $s 'DRT-002' 'Autologon stores a plaintext password' 'high' 'Winlogon AutoAdminLogon=1 with DefaultPassword' '' 0 '' 'T1552.002'
    }
    # RDP shadowing without consent
    $sh = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'Shadow'
    if ($sh -in @(2, 4)) { Add-Finding $s 'DRT-003' 'RDP shadowing allowed without user consent' 'medium' "Shadow = $sh" '' 0 '' 'T1563.002' }
    # WPAD resolves locally
    if ((Get-RegValue 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections' 'DefaultConnectionSettings')) {
        try {
            $ips = [System.Net.Dns]::GetHostAddresses('wpad')
            if ($ips) { Add-Finding $s 'DRT-004' 'The name "wpad" resolves (proxy auto-discovery hijack path)' 'medium' (($ips | ForEach-Object { $_.ToString() }) -join ', ') '' 0 '' 'T1557' }
        } catch { }
    }
    # Command-and-control named pipes
    $pipeRx = '^(MSSE-\d+-server|msagent_[0-9a-f]+|postex_[0-9a-f]+|postex_ssh_[0-9a-f]+|status_\d+|mypipe-[fh]|ntsvcs_[0-9a-f]+|scerpc_[0-9a-f]+)$'
    try {
        foreach ($f in [System.IO.Directory]::GetFiles('\\.\pipe\')) {
            $n = $f.Substring($f.LastIndexOf('\') + 1)
            if ($n -match $pipeRx) { Add-Finding $s 'DRT-005' 'Named pipe matches a known C2 framework pattern' 'high' $n 'C2Beacon' 0 '' 'T1570' }
        }
    } catch { }
    # Security tooling kill switches
    foreach ($k in @('DisableAntiSpyware', 'DisableAntiVirus')) {
        if ((Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' $k) -eq 1) { Add-Finding $s 'DRT-006' "Defender policy $k is set" 'high' "$k = 1" '' 0 '' 'T1562.001' }
    }
    foreach ($tool in @('taskmgr.exe', 'procexp.exe', 'procexp64.exe', 'regedit.exe', 'cmd.exe', 'MsMpEng.exe', 'mmc.exe', 'autoruns.exe')) {
        $d = Get-RegValue "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$tool" 'Debugger'
        if ($d) { Add-Finding $s 'DRT-007' "Image hijack on $tool" 'high' "$tool -> $d" '' 0 '' 'T1546.012' }
    }
    # Phantom processes: visible to one enumeration, hidden from the other
    $net = @{}; foreach ($p in (Get-Process)) { $net[[int]$p.Id] = $p.ProcessName }
    foreach ($id in $net.Keys) {
        if ($id -gt 4 -and -not $ProcById.ContainsKey($id) -and $id -ne $PID) {
            Add-Finding $s 'DRT-008' 'Process is visible to one enumeration API but not the other' 'medium' "$($net[$id]) (PID $id)" '' $id $net[$id] 'T1564'
        }
    }
    # Executable-sized alternate data streams in common drop folders
    $roots = @("$env:PUBLIC", "$env:SystemRoot\Temp")
    foreach ($d in (Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue)) { $roots += "$($d.FullName)\Downloads"; $roots += "$($d.FullName)\Desktop"; $roots += "$($d.FullName)\AppData\Local\Temp" }
    foreach ($r in $roots) {
        foreach ($f in (Get-ChildItem $r -File -ErrorAction SilentlyContinue | Select-Object -First 150)) {
            foreach ($st in (Get-Item $f.FullName -Stream * -ErrorAction SilentlyContinue)) {
                if ($st.Stream -notin @(':$DATA', 'Zone.Identifier') -and $st.Length -gt 4096) {
                    Add-Finding $s 'DRT-009' 'Large hidden alternate data stream' 'medium' "$($f.FullName):$($st.Stream) ($($st.Length) bytes)" '' 0 '' 'T1564.004'
                }
            }
        }
    }
}

$sections = @(
    'Check-Sessions', 'Check-Listeners', 'Check-DebugChannels', 'Check-CaptureDevices', 'Check-CommandLines', 'Check-BrowserIntegrity',
    'Check-RootCerts', 'Check-ProxyHosts', 'Check-Persistence', 'Check-LoginHistory', 'Check-Defender', 'Check-Drivers', 'Check-Dns',
    'Check-Accounts', 'Check-FreshDrops', 'Check-Recorders', 'Check-DefenseConfig', 'Check-Sharing', 'Check-RecentChanges',
    'Check-OfficeScript', 'Check-Telemetry', 'Check-HidingSpots', 'Check-Masquerade', 'Check-LolBins', 'Check-MemoryImplants', 'Check-DirtyTricks'
)
foreach ($name in $sections) {
    if ((Get-Date) -gt $script:Deadline) { break }
    try { & $name } catch { }   # one failing section never stops the checkup
}

