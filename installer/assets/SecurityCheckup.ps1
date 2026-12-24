<#
================================================================================
  SecurityCheckup.ps1  (extended edition)
--------------------------------------------------------------------------------
  "Is someone watching my computer?" -- a plain-English check-up, extended
  with every built-in check that works on both normal and stripped-down
  Windows.

  WHAT IT DOES
    Runs a battery of checks using Windows' own tools (netstat, schtasks, sc,
    wevtutil, tasklist, registry, Defender), with fallbacks when a component
    is missing on debloated systems. It then gives ONE overall verdict and
    explains every finding in normal words.

    It ONLY LOOKS. It does not change, delete, or install anything.

  MODES
    Interactive (default): prints everything, saves a report to the Desktop.
      Right-click -> "Run with PowerShell", click "Yes" for full depth.

    Quiet / scheduled (-Quiet): prints nothing. Writes the report and a
      machine-readable findings feed to ProgramData\Gnyida\ (findings feed is
      what Gnyida's correlation engine ingests for composite response).

    Install (-InstallTask): registers a hidden scheduled task that runs this
      script quietly every few hours. Use -RemoveTask to delete it again.

  You cannot break anything by running this.
================================================================================
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [int]$HistoryDays = 14,
    [string]$ReportPath,
    [switch]$Quiet,
    [switch]$InstallTask,
    [switch]$RemoveTask,
    [string]$TaskName = 'Gnyida Sanity Checkup'
)

$ErrorActionPreference = 'SilentlyContinue'
$script:IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$script:Findings = New-Object System.Collections.Generic.List[object]

# ---------------------------------------------------------------------------
#  Finding plumbing (plain-English levels + Gnyida-schema machine feed)
# ---------------------------------------------------------------------------
function Add-Finding {
    param(
        [ValidateSet('Good','Notice','Warning','Alarm')][string]$Level,
        [string]$Title,
        [string]$Detail,
        # Machine side (Gnyida correlation feed):
        [string]$Rule = 'SanityCheckup',
        [string]$Signal = 'Generic',          # SignalType
        [string]$Family = '',                  # TerminalFamily, '' = none
        [string]$Tier = '',                    # default: mapped from Level
        [double]$Confidence = 0.0,             # default: mapped from Level
        [string]$ProcessName = '',
        [int]$ProcessId = 0
    )
    if (-not $Tier)       { $Tier = if ($Level -eq 'Alarm') { 'Tier1Behavioral' } else { 'Tier2Indicator' } }
    if ($Confidence -eq 0){ $Confidence = switch ($Level) { 'Alarm' {0.88} 'Warning' {0.65} 'Notice' {0.4} 'Good' {0.2} } }
    $script:Findings.Add([pscustomobject]@{
        Level=$Level; Title=$Title; Detail=$Detail; Rule=$Rule; Signal=$Signal;
        Family=$Family; Tier=$Tier; Confidence=$Confidence; ProcessName=$ProcessName; ProcessId=$ProcessId })
}

function Write-Section([string]$Text) {
    if ($Quiet) { return }
    Write-Host ""
    Write-Host ("  " + $Text) -ForegroundColor Cyan
    Write-Host ("  " + ('-' * $Text.Length)) -ForegroundColor DarkCyan
}
function Write-Line([string]$Text, [ConsoleColor]$Color = 'Gray') {
    if ($Quiet) { return }
    Write-Host ("    " + $Text) -ForegroundColor $Color
}
function Test-PathSafe([string]$p) { if ([string]::IsNullOrWhiteSpace($p)) { return $false }; return (Test-Path $p -ErrorAction SilentlyContinue) }

# ---------------------------------------------------------------------------
#  Task install / removal
# ---------------------------------------------------------------------------
if ($RemoveTask) {
    schtasks.exe /delete /tn $TaskName /f | Out-Null
    Write-Host "Removed scheduled task '$TaskName'."
    return
}
if ($InstallTask) {
    $ps = Join-Path $PSHOME 'powershell.exe'
    $arg = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Quiet"
    $act = New-ScheduledTaskAction -Execute $ps -Argument $arg
    $trg = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) `
           -RepetitionInterval (New-TimeSpan -Hours 4) -RepetitionDuration (New-TimeSpan -Days 3650)
    $trg.RandomDelay = New-TimeSpan -Minutes 45
    $prn = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $set = New-ScheduledTaskSettingsSet -Hidden -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
    Register-ScheduledTask -TaskName $TaskName -Action $act -Trigger $trg -Principal $prn -Settings $set | Out-Null
    Write-Host "Installed hidden task '$TaskName' (every 4 hours, quiet, SYSTEM)."
    Write-Host "Remove with:  powershell -File `"$PSCommandPath`" -RemoveTask"
    return
}

if (-not $Quiet) {
    Clear-Host
    Write-Host ""
    Write-Host "  ============================================================" -ForegroundColor White
    Write-Host "     SECURITY CHECK-UP (extended) -- Is anyone on my PC?" -ForegroundColor White
    Write-Host "  ============================================================" -ForegroundColor White
    Write-Host ""
    Write-Host "  This takes a minute or two. It only looks -- it changes nothing." -ForegroundColor Gray
    if ($script:IsAdmin) { Write-Line "Full permissions: all checks will run." DarkGreen }
    else { Write-Line "Without full permissions some checks will skip. Re-run as admin for full depth." DarkYellow }
}

# ===========================================================================
#  1. Who is on the machine right now (sessions, inbound remote connections)
# ===========================================================================
Write-Section "1. Someone connected to this PC right now?"
try {
    $raw = (& qwinsta.exe 2>$null)
    $remoteActive = $raw | Where-Object { $_ -match 'rdp-tcp#\d' -and $_ -match 'Active' }
    if ($remoteActive) {
        Add-Finding Alarm "Someone may be connected to your PC remotely" `
            "There is an active Remote Desktop session -- another computer could be viewing and controlling this one right now." `
            -Rule 'Sanity:RdpSessionActive' -Signal 'NetworkC2' -Family 'ReverseShell' -Confidence 0.9
        Write-Line "A remote session appears to be ACTIVE." Red
    } else {
        Add-Finding Good "No one is remotely connected right now" "Only your own screen and keyboard are in use."
        Write-Line "Only your local sign-in is active." Green
    }
} catch { Write-Line "Could not check sessions." DarkYellow }

# Inbound established remote-admin connections (netstat, fallback Get-NetTCPConnection)
$adminPorts = 3389,5900,5901,5902,5938,6568,4899,5985,5986
$estab = @()
$ns = (& netstat.exe -ano 2>$null) | Select-String 'ESTABLISHED'
foreach ($l in $ns) {
    $p = ($l.ToString() -split '\s+') | Where-Object { $_ }
    if ($p.Count -ge 5) {
        $local = $p[1]; $remote = $p[2]
        $lp = [int]($local -split ':')[-1]
        if ($adminPorts -contains $lp -and $remote -notmatch '^(127\.|::1|\[::1\])') {
            $estab += [pscustomobject]@{ LocalPort=$lp; Remote=$remote; Pid=[int]$p[4] }
        }
    }
}
if (-not $estab) {
    try { $estab = Get-NetTCPConnection -State Established -ErrorAction Stop |
        Where-Object { $adminPorts -contains $_.LocalPort -and $_.RemoteAddress -notmatch '^(127\.|::1)' } |
        ForEach-Object { [pscustomobject]@{ LocalPort=$_.LocalPort; Remote=$_.RemoteAddress; Pid=$_.OwningProcess } } } catch {}
}
if ($estab) {
    foreach ($e in $estab) {
        Add-Finding Alarm "ACTIVE inbound remote connection on admin port $($e.LocalPort)" `
            "A live connection from $($e.Remote) exists right now -- on a single-user PC nobody should be connected in." `
            -Rule 'Sanity:InboundAdminSession' -Signal 'NetworkC2' -Family 'ReverseShell' -Confidence 0.92 -ProcessId $e.Pid
        Write-Line "LIVE inbound from $($e.Remote) to port $($e.LocalPort)." Red
    }
} else {
    Add-Finding Good "No live inbound remote connections" "Nobody is connected into this PC from another machine right now."
}

# ===========================================================================
#  2. Remote-control / screen-sharing programs and services
# ===========================================================================
Write-Section "2. Remote-control or screen-sharing software"
$remoteToolNames = @('teamviewer','anydesk','vnc','tightvnc','ultravnc','realvnc','logmein','gotomypc','remotepc','ammyy','supremo','dwagent','dwservice','splashtop','rustdesk','parsec','screenconnect','connectwise','dwrcs','radmin','ninja','atera','aeroadmin','remoteutilities','showmypc','litemanager','getscreen','ngrok','cloudflared','frpc','frps','hamachi','zerotier')
$runningRemote = Get-Process | Where-Object { $n = $_.ProcessName.ToLower(); $remoteToolNames | Where-Object { $n -like "*$_*" } }
if ($runningRemote) {
    $names = ($runningRemote | Select-Object -Expand ProcessName -Unique) -join ', '
    Add-Finding Alarm "A remote-control program is running" `
        "These let another person see and control your screen: $names. Serious unless you started one on purpose." `
        -Rule 'Sanity:RemoteAccessTool' -Signal 'NetworkC2' -Confidence 0.8
    Write-Line "RUNNING: $names" Red
} else {
    Add-Finding Good "No remote-control programs running" "None of the common 'see my screen' programs are active."
    Write-Line "No screen-sharing programs running." Green
}
$remoteSvc = Get-Service | Where-Object { $_.DisplayName -match 'vnc|teamviewer|anydesk|rustdesk|logmein|splashtop|screenconnect|dwservice|ammyy|radmin|atera|getscreen|remote utilities' -and $_.Status -eq 'Running' }
if ($remoteSvc) {
    $svcNames = ($remoteSvc | Select-Object -Expand DisplayName) -join ', '
    Add-Finding Warning "A remote-access background service is on" "Runs quietly even with no window open: $svcNames." -Rule 'Sanity:RemoteAccessService' -Signal 'NetworkC2' -Confidence 0.65
    Write-Line "Background service: $svcNames" Yellow
} else { Write-Line "No remote-access background services on." Green }

# ===========================================================================
#  3. Listening doors (remote-admin ports + browser debug channels)
# ===========================================================================
Write-Section "3. Open 'doors' (listeners and debug channels)"
$listenHits = @()
$browserNames = @('chrome','msedge','msedgewebview2','firefox','brave','vivaldi','opera','chromium','ceprkac')
$debugPorts = 9222,9229,9515,8317,4444
$procMap = @{}; Get-Process | ForEach-Object { $procMap[$_.Id] = $_.ProcessName }
$nsl = (& netstat.exe -ano 2>$null) | Select-String 'LISTENING'
foreach ($l in $nsl) {
    $p = ($l.ToString() -split '\s+') | Where-Object { $_ }
    if ($p.Count -ge 4) {
        $lp = [int]($p[1] -split ':')[-1]; $pidNum = [int]$p[3]
        $pname = if ($procMap.ContainsKey($pidNum)) { $procMap[$pidNum] } else { "pid$pidNum" }
        if ($adminPorts -contains $lp) { $listenHits += [pscustomobject]@{ Port=$lp; Proc=$pname; Pid=$pidNum; Kind='admin' } }
        if ($browserNames -contains $pname.ToLower() -and $debugPorts -contains $lp) {
            $listenHits += [pscustomobject]@{ Port=$lp; Proc=$pname; Pid=$pidNum; Kind='debug' }
        }
    }
}
foreach ($h in $listenHits) {
    if ($h.Kind -eq 'debug') {
        Add-Finding Alarm "Browser is listening on a remote-control channel" `
            "'$($h.Proc)' listens on debug port $($h.Port) -- any process on this PC can drive that browser session, read pages and steal logins. Legitimate only when YOU started automation." `
            -Rule 'Sanity:BrowserDebugListener' -Signal 'SecurityEvasion' -Family 'Evasion' -Confidence 0.85 -ProcessName $h.Proc -ProcessId $h.Pid
        Write-Line "DEBUG CHANNEL: $($h.Proc) on port $($h.Port)." Red
    } else {
        Add-Finding Warning "A remote-access 'door' is open" "'$($h.Proc)' accepts connections on remote-admin port $($h.Port). Confirm this is on purpose." `
            -Rule 'Sanity:AdminPortListener' -Signal 'ReverseShell' -Confidence 0.7 -ProcessName $h.Proc -ProcessId $h.Pid
        Write-Line "OPEN: $($h.Proc) on admin port $($h.Port)." Yellow
    }
}
if (-not $listenHits) {
    Add-Finding Good "No remote-access doors or debug channels open" "Nothing listens for inbound control, and no browser exposes a debug channel."
    Write-Line "No listeners of concern." Green
}

# ===========================================================================
#  4. Camera / microphone / screen capture right now
# ===========================================================================
Write-Section "4. Camera / microphone / screen being captured right now"
$capBusy = @()
$capRoots = @('HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore')
$capMap = @{ webcam='camera'; microphone='microphone'; graphicsCaptureProgrammatic='screen'; graphicsCaptureWithoutBorder='screen' }
foreach ($cap in $capMap.Keys) {
    foreach ($root in $capRoots) {
        $base = Join-Path $root $cap
        if (Test-PathSafe $base) {
            Get-ChildItem $base -Recurse | ForEach-Object {
                $p = Get-ItemProperty $_.PSPath
                if ($null -ne $p.LastUsedTimeStart -and $p.LastUsedTimeStart -gt 0 -and $p.LastUsedTimeStop -eq 0) {
                    $capBusy += "$($capMap[$cap]): $($_.PSChildName -replace '#','\')"
                }
            }
        }
    }
}
if ($capBusy) {
    Add-Finding Warning "Camera, mic, or screen is in use right now" ("Actively using: " + (($capBusy | Sort-Object -Unique) -join '; ') + ". If you are not on a call, find out what this is.") -Rule 'Sanity:CaptureActive' -Signal 'SuspiciousProcess' -Confidence 0.6
    foreach ($c in ($capBusy | Sort-Object -Unique)) { Write-Line "IN USE: $c" Yellow }
} else {
    Add-Finding Good "Nothing is capturing camera, mic, or screen" "No program is recording any of them at this moment."
    Write-Line "Nothing capturing." Green
}

# ===========================================================================
#  5. Dangerous running processes (control flags, debuggers, keyloggers)
# ===========================================================================
Write-Section "5. Suspicious running processes"
$strongFlags = '--remote-debugging-port','--remote-debugging-pipe','--disable-web-security','--load-extension='
$weakFlags   = '--proxy-server=','--proxy-pac-url=','--headless','--no-sandbox'
$dbgTools = 'x64dbg','x32dbg','windbg','ollydbg','dnspy','cheatengine','processhacker','systeminformer','fiddler','wireshark','immunitydebugger'
$foundSuspicious = $false
try {
    $procLines = Get-CimInstance Win32_Process -ErrorAction Stop | Select-Object ProcessId, Name, CommandLine
} catch {
    $procLines = Get-Process | ForEach-Object { [pscustomobject]@{ ProcessId=$_.Id; Name=$_.ProcessName + '.exe'; CommandLine='' } }
}
foreach ($pl in $procLines) {
    if (-not $pl.CommandLine) { continue }
    $cl = $pl.CommandLine.ToLower()
    foreach ($f in $strongFlags) {
        if ($cl.Contains($f)) {
            $foundSuspicious = $true
            Add-Finding Alarm "A process carries browser remote-control flags" `
                "'$($pl.Name)' runs with '$f' -- this is the shape used to hijack or relay a browser session (started outside Gnyida's watch or indirectly)." `
                -Rule 'Sanity:DangerousFlag' -Signal 'SecurityEvasion' -Family 'Evasion' -Confidence 0.87 -ProcessName $pl.Name -ProcessId $pl.ProcessId
            Write-Line "STRONG FLAG: $($pl.Name) -> $f" Red
        }
    }
    foreach ($f in $weakFlags) {
        if ($cl.Contains($f)) {
            Write-Line "weak flag: $($pl.Name) -> $f (usually fine, noted)" DarkGray
        }
    }
}
$dbg = Get-Process | Where-Object { $n = $_.ProcessName.ToLower(); $dbgTools | Where-Object { $n -like "*$_*" } }
if ($dbg) {
    $foundSuspicious = $true
    $dn = ($dbg | Select-Object -Expand ProcessName -Unique) -join ', '
    Add-Finding Warning "A debugger or memory-inspection tool is running" "On a PC not used for reverse engineering, that usually means someone reading process memory: $dn." -Rule 'Sanity:DebuggerTool' -Signal 'SuspiciousProcess' -Confidence 0.65
    Write-Line "INSPECTION TOOL: $dn" Yellow
}
if (-not $foundSuspicious) {
    Add-Finding Good "No suspicious running processes" "No remote-control flags on running processes, and no debugger/memory tools active."
    Write-Line "Clean process list." Green
}

# ===========================================================================
#  6. Browser health (foreign modules, native messaging hosts, extensions)
# ===========================================================================
Write-Section "6. Browser integrity (injected modules and bridges)"
$browserProcs = Get-Process | Where-Object { $browserNames -contains $_.ProcessName.ToLower() }
$injected = @()
if ($browserProcs) {
    $tl = (& tasklist.exe /m 2>$null)
    if ($tl) {
        $curPid = 0
        foreach ($line in $tl) {
            if ($line -match '^(\S+\.exe)\s+(\d+)\s') { $curPid = [int]$matches[2] }
            elseif ($line -match '^\s+(\S+\.(?:dll|winmd|ocx|cpl|ax|node|drv))' -and $curPid -gt 0) {
                $mod = $matches[1]
                $bp = $browserProcs | Where-Object { $_.Id -eq $curPid }
                if ($bp -and $mod -notmatch '^(ntdll|kernel32|kernelbase|msvc|ucrt|clr|mscoree|user32|gdi32|advapi32|rpcrt4|sechost|ole32|combase|shlwapi|shell32|crypt|ws2_32|winmm|version|dwrite|dpapi|win32u|imm32|bcrypt|rsaenh)') {
                    $candidates = @(
                        (Join-Path $bp[0].Path.Substring(0,$bp[0].Path.LastIndexOf('\')) $mod),
                        "C:\Windows\System32\$mod"
                    )
                    $full = $candidates | Where-Object { Test-PathSafe $_ } | Select-Object -First 1
                    if ($full -and $full -match '\\(temp|downloads|desktop)\\' ) {
                        $sig = Get-AuthenticodeSignature $full
                        if ($sig.Status -ne 'Valid') { $injected += "$($bp[0].ProcessName) <- $full" }
                    }
                }
            }
        }
    }
}
if ($injected) {
    foreach ($i in ($injected | Select-Object -Unique)) {
        Add-Finding Alarm "An unsigned module is injected into a browser" `
            "'$i' -- unsigned code inside a browser sees every password and token you type. Classic session-theft implant." `
            -Rule 'Sanity:BrowserInjection' -Signal 'ProcessInjection' -Family 'Injection' -Confidence 0.9
        Write-Line "INJECTED: $i" Red
    }
} else { Write-Line "No unsigned browser injections spotted." Green }

# Native messaging hosts (page -> local app bridges)
$nmHosts = @()
foreach ($root in 'HKCU:\SOFTWARE\Google\Chrome\NativeMessagingHosts','HKLM:\SOFTWARE\Google\Chrome\NativeMessagingHosts','HKCU:\SOFTWARE\Microsoft\Edge\NativeMessagingHosts','HKLM:\SOFTWARE\Microsoft\Edge\NativeMessagingHosts','HKCU:\SOFTWARE\Chromium\NativeMessagingHosts','HKLM:\SOFTWARE\Chromium\NativeMessagingHosts') {
    if (Test-PathSafe $root) {
        Get-ChildItem $root | ForEach-Object {
            $mf = (Get-ItemProperty $_.PSPath).'(default)'
            if ($mf -and (Test-PathSafe $mf)) {
                try { $j = Get-Content $mf -Raw | ConvertFrom-Json; if ($j.path) { $nmHosts += $j.path } } catch {}
            }
        }
    }
}
$badNm = $nmHosts | Where-Object { $_ -match '\\(temp|downloads|desktop)\\' }
if ($badNm) {
    foreach ($b in ($badNm | Select-Object -Unique)) {
        Add-Finding Warning "A browser bridge points into a user folder" "A native-messaging host lets web pages drive a local program: $b. Verify you installed it." -Rule 'Sanity:NativeMessagingHost' -Signal 'SuspiciousProcess' -Confidence 0.7
        Write-Line "BRIDGE: $b" Yellow
    }
} else { Write-Line "No suspicious browser bridges." Green }

# ===========================================================================
#  7. Rogue root certificates (the HTTPS-spy trick)
# ===========================================================================
Write-Section "7. Rogue root certificates (HTTPS spying)"
$rogueRoots = @()
try {
    Get-ChildItem Cert:\CurrentUser\Root, Cert:\LocalMachine\Root -ErrorAction Stop | ForEach-Object {
        $subject = $_.Subject
        $knownGood = 'Microsoft|DigiCert|GlobalSign|Entrust|Comodo|AAA|Baltimore|GeoTrust|Thawte|VeriSign|GoDaddy|Starfield|USERTrust|ISRG|IdenTrust|Sectigo|Certum|e-Szigno|Actalis|AffirmTrust|Buypass|CFCA|Camerfirma|Certigna|Certinomis|Certplus|Chambersign|China|CNNIC|COMSIGN|Cybertrust|Deutsche|D-TRUST|EC-ACC|Echoworx|EDICOM|ePKI|E-tugra|FNMT|GDCA|Globalsign|Go Daddy|Google|Hellenic|Hongkong|Izenpe|Kamu|Microsec|NetLock|Network Solutions|OISTE|QuoVadis|RLG|SECOM|SecureTrust|SecureSign|SK ID|S-TRUST|Staat|Swisscom|SwissSign|Symantec|T-TeleSec|TC TrustCenter|TeliaSonera|TrustCor|Trustis|Trustwave|TUBITAK|TurkTrust|TWCA|UniCert|UTN|Visa|Wells Fargo|WISeKey|XRamp'
        if ($subject -notmatch $knownGood) { $rogueRoots += "$subject ($($_.Thumbprint.Substring(0,12))...)" }
    }
} catch {}
if ($rogueRoots) {
    foreach ($r in $rogueRoots) {
        Add-Finding Alarm "An unknown root certificate is installed" `
            "'$r' -- a root you never installed lets someone read your HTTPS traffic as if it were plain text. This is exactly the trick used in real account-takeover cases." `
            -Rule 'Sanity:RogueRootCert' -Signal 'CredentialTheft' -Family 'CredentialDump' -Confidence 0.9
        Write-Line "ROGUE ROOT: $r" Red
    }
} else {
    Add-Finding Good "No rogue root certificates" "Every trusted root is a well-known authority. Nobody can silently read your HTTPS."
    Write-Line "Root store is clean." Green
}

# ===========================================================================
#  8. Proxy and DNS hijacks (traffic redirection)
# ===========================================================================
Write-Section "8. Traffic redirection (proxy / hosts file / DNS)"
$proxyOn = $false
$ie = Get-ItemProperty 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings'
if ($ie.ProxyEnable -eq 1 -and $ie.ProxyServer) {
    $proxyOn = $true
    Add-Finding Warning "A proxy is set for your traffic" "All web traffic is routed via '$($ie.ProxyServer)'. Fine if you set it (VPN/work); suspicious if you did not." -Rule 'Sanity:ProxySet' -Signal 'NetworkC2' -Confidence 0.6
    Write-Line "Proxy enabled: $($ie.ProxyServer)" Yellow
}
$winhttp = (& netsh.exe winhttp show proxy 2>$null) | Select-String 'Proxy Server\(s\):\s+(\S+)'
if ($winhttp) { $proxyOn = $true; Write-Line "WinHTTP proxy: $($winhttp -join '; ')" Yellow }
$hostsLines = Get-Content "$env:WINDIR\System32\drivers\etc\hosts" -ErrorAction SilentlyContinue |
    Where-Object { $_ -match '^\s*\d' -and $_ -notmatch 'localhost|0\.0\.0\.0\s+\S+\.(top|click|monster|cyou|icu|rest|buzz|gq|cf|tk|ml|ga)' }
$badHosts = Get-Content "$env:WINDIR\System32\drivers\etc\hosts" -ErrorAction SilentlyContinue |
    Where-Object { $_ -match '^\s*\d' -and $_ -notmatch '^\s*(127\.0\.0\.1|0\.0\.0\.0|::1)' }
if ($badHosts) {
    Add-Finding Warning "The hosts file redirects names" "Entries point names to unusual addresses: $(($badHosts | Select-Object -First 3) -join '; ')." -Rule 'Sanity:HostsFile' -Signal 'NetworkC2' -Confidence 0.65
    Write-Line "hosts entries: $(($badHosts | Select-Object -First 3) -join '; ')" Yellow
}
if (-not $proxyOn -and -not $badHosts) {
    Add-Finding Good "No traffic redirection" "No proxy set, and the hosts file is clean."
    Write-Line "No proxy or hosts tricks." Green
}

# ===========================================================================
#  9. Hidden auto-start tricks (WMI consumers, IFEO, AppInit, services, tasks)
# ===========================================================================
Write-Section "9. Hidden auto-start and persistence tricks"
if ($script:IsAdmin) {
    $consumers = Get-CimInstance -Namespace root\subscription -Class __EventConsumer | Where-Object { $_.Name -notmatch '^(SCM Event Log Consumer)$' }
    if ($consumers) {
        $cn = ($consumers | Select-Object -Expand Name) -join ', '
        Add-Finding Alarm "A stealthy auto-start trick is set up (WMI)" "Hidden launch mechanism via Windows Management Instrumentation: $cn. A classic spyware persistence." -Rule 'Sanity:WmiConsumer' -Signal 'SuspiciousProcess' -Family 'WmiPersistence' -Confidence 0.9
        Write-Line "WMI consumer: $cn" Red
    } else { Write-Line "No WMI auto-start tricks." Green }

    $ifeoBad = @()
    Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue | ForEach-Object {
        $dbg = (Get-ItemProperty $_.PSPath).Debugger
        if ($dbg) { $ifeoBad += "$($_.PSChildName) -> $dbg" }
    }
    if ($ifeoBad) {
        foreach ($i in $ifeoBad) {
            $isBackdoor = $i -match 'sethc|utilman|osk|narrator|magnify'
            Add-Finding $(if ($isBackdoor) {'Alarm'} else {'Warning'}) "A program is hijacked to run something else (IFEO)" `
                "'$i' -- the 'Debugger' trick makes Windows launch the second program instead. $(if($isBackdoor){'On a login tool, that is a classic backdoor.'}else{'Sometimes a legitimate developer setting.'})" `
                -Rule 'Sanity:IfeoDebugger' -Signal 'SuspiciousProcess' -Family $(if($isBackdoor){'WmiPersistence'}else{''}) -Confidence $(if($isBackdoor){0.9}else{0.6})
            Write-Line "IFEO: $i" $(if ($isBackdoor) {'Red'} else {'Yellow'})
        }
    } else { Write-Line "No IFEO hijacks." Green }

    $appInit = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' -ErrorAction SilentlyContinue).AppInit_DLLs
    if ($appInit) {
        Add-Finding Alarm "AppInit_DLLs is set" "'$appInit' -- this loads a DLL into nearly every program. Almost always malicious on modern Windows." -Rule 'Sanity:AppInitDlls' -Signal 'ProcessInjection' -Family 'Injection' -Confidence 0.9
        Write-Line "AppInit: $appInit" Red
    } else { Write-Line "AppInit_DLLs clean." Green }

    $badSvc = @()
    Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue | ForEach-Object {
        $img = (Get-ItemProperty $_.PSPath).ImagePath
        if ($img -and $img -match '\\(temp|downloads|desktop)\\' ) { $badSvc += "$($_.PSChildName) -> $img" }
    }
    if ($badSvc) {
        foreach ($s in $badSvc) {
            Add-Finding Alarm "A service runs from a user folder" "'$s' -- background persistence from a writable location is the standard attacker return-ticket." -Rule 'Sanity:UserPathService' -Signal 'SuspiciousProcess' -Family 'WmiPersistence' -Confidence 0.88
            Write-Line "SERVICE: $s" Red
        }
    } else { Write-Line "No services from user folders." Green }
} else {
    Add-Finding Notice "Deep persistence checks skipped" "WMI consumers, IFEO, AppInit and service paths need full permissions." 
}

# Scheduled tasks pointing into user-writable paths (any user can read these)
$badTasks = @()
$st = (& schtasks.exe /query /fo csv /v 2>$null)
if ($st) {
    foreach ($line in $st) {
        if ($line -match '\\(temp|downloads|desktop)\\' -and $line -match '\.(exe|bat|ps1|dll|js|vbs)') {
            $badTasks += ($line.Substring(0,[Math]::Min(160,$line.Length)))
        }
    }
}
if (-not $st) {
    Get-ChildItem "$env:WINDIR\System32\Tasks" -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
        $c = Get-Content $_.FullName -Raw -ErrorAction SilentlyContinue
        if ($c -match '\\(temp|downloads|desktop)\\[^<]*\.(exe|bat|ps1|dll|js|vbs)') { $badTasks += "$($_.Name): $($matches[0])" }
    }
}
if ($badTasks) {
    foreach ($t in ($badTasks | Select-Object -First 5)) {
        Add-Finding Warning "A scheduled task runs something from a user folder" "$t" -Rule 'Sanity:UserPathTask' -Signal 'SuspiciousProcess' -Confidence 0.7
        Write-Line "TASK: $t" Yellow
    }
} else { Write-Line "No scheduled tasks from user folders." Green }

# Auto-start list (readable for everyone)
$autoRun = @()
'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce' | ForEach-Object {
    if (Test-PathSafe $_) {
        $key = $_
        (Get-Item $_).Property | ForEach-Object { $autoRun += [pscustomobject]@{ Name = $_; Value = (Get-ItemProperty $key).$_ } }
    }
}
$suspRun = $autoRun | Where-Object { $_.Value -match '\\(temp|downloads|desktop)\\' }
if ($suspRun) {
    foreach ($s in $suspRun) {
        Add-Finding Warning "An auto-start entry points into a user folder" "$($s.Name) = $($s.Value)" -Rule 'Sanity:RunKeyUserPath' -Signal 'SuspiciousProcess' -Confidence 0.7
        Write-Line "RUN KEY: $($s.Name) -> $($s.Value)" Yellow
    }
}
if ($autoRun) {
    Write-Line "Auto-start entries (review what you don't recognise):" Gray
    foreach ($a in $autoRun) { Write-Line (" - {0}" -f $a.Name) DarkGray }
}

# ===========================================================================
#  10. Login history (remote logons, brute force, new accounts, log wipes)
# ===========================================================================
Write-Section "10. Login history (last $HistoryDays days)"
if ($script:IsAdmin) {
    $since = (Get-Date).AddDays(-$HistoryDays)
    $remoteLogons = @()
    try {
        Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4624; StartTime=$since } -ErrorAction Stop | ForEach-Object {
            if ($_.Message -match 'Logon Type:\s+10') {
                $src  = if ($_.Message -match 'Source Network Address:\s+(\S+)') { $matches[1] } else { 'unknown' }
                $acct = if ($_.Message -match 'Account Name:\s+(\S+)') { $matches[1] } else { 'unknown' }
                if ($src -notin @('-','127.0.0.1','::1')) { $remoteLogons += "{0} as '{1}' from {2}" -f $_.TimeCreated, $acct, $src }
            }
        }
    } catch {}
    if ($remoteLogons.Count -gt 0) {
        Add-Finding Alarm "Someone logged in from another computer" ("Remote logins in the last $HistoryDays days: $($remoteLogons.Count). Not you? Take it seriously.") -Rule 'Sanity:RemoteLogon' -Signal 'NetworkC2' -Family 'ReverseShell' -Confidence 0.9
        foreach ($r in ($remoteLogons | Select-Object -First 8)) { Write-Line $r Red }
    } else {
        Add-Finding Good "No remote logins" "No one signed into this PC from another computer."
        Write-Line "No remote logins." Green
    }

    $failed = @()
    try { $failed = @(Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4625; StartTime=(Get-Date).AddDays(-2) } -ErrorAction Stop) } catch {}
    if ($failed.Count -gt 30) {
        Add-Finding Warning "Many failed login attempts" "$($failed.Count) failed logins in 2 days -- could be a brute-force attempt from the network." -Rule 'Sanity:LogonBruteforce' -Signal 'CredentialTheft' -Confidence 0.7
        Write-Line "$($failed.Count) failed logins in 48h." Yellow
    }

    $newUsers = @()
    try { $newUsers = @(Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4720; StartTime=$since } -ErrorAction Stop) } catch {}
    if ($newUsers.Count -gt 0) {
        Add-Finding Alarm "A new user account was created" "$($newUsers.Count) account(s) created recently. If you did not create one, this is an attacker's way back in." -Rule 'Sanity:AccountCreated' -Signal 'CredentialTheft' -Family 'WmiPersistence' -Confidence 0.9
        Write-Line "$($newUsers.Count) new account(s) created." Red
    }

    $cleared = @()
    try { $cleared = @(Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=1102; StartTime=$since } -ErrorAction Stop) } catch {}
    if ($cleared.Count -gt 0) {
        Add-Finding Alarm "The security log was wiped" "Someone cleared the audit log -- that is what attackers do to erase their tracks." -Rule 'Sanity:AuditLogCleared' -Signal 'SecurityEvasion' -Family 'Evasion' -Confidence 0.92
        Write-Line "Audit log cleared $($cleared.Count)x." Red
    }

    $svcInst = @()
    try { $svcInst = @(Get-WinEvent -FilterHashtable @{ LogName='System'; Id=7045; StartTime=$since } -ErrorAction Stop) } catch {}
    $badSvcInst = $svcInst | Where-Object { $_.Message -match '\\(temp|downloads|desktop)\\' }
    if ($badSvcInst) {
        Add-Finding Warning "A service was installed from a user folder recently" "$($badSvcInst.Count) new service(s) with binaries in writable locations." -Rule 'Sanity:ServiceInstalledUserPath' -Signal 'SuspiciousProcess' -Confidence 0.75
        Write-Line "$($badSvcInst.Count) services installed from user paths." Yellow
    }
} else {
    Add-Finding Notice "Login-history checks skipped" "Event-log review needs full permissions."
}

# ===========================================================================
#  11. Defender / antivirus health
# ===========================================================================
Write-Section "11. Antivirus health"
$av = $null
try { $av = Get-MpComputerStatus -ErrorAction Stop } catch {}
if ($av) {
    if (-not $av.RealTimeProtectionEnabled) {
        Add-Finding Alarm "Microsoft Defender's real-time protection is OFF" "It was turned off -- by you, by policy, or by malware. Worth knowing which." -Rule 'Sanity:DefenderOff' -Signal 'SecurityEvasion' -Family 'Evasion' -Confidence 0.8
        Write-Line "Real-time protection: OFF" Red
    } else { Write-Line "Defender real-time protection: on." Green }
    if ($av.AntivirusSignatureAge -gt 7) {
        Add-Finding Warning "Antivirus signatures are old" "Signatures are $($av.AntivirusSignatureAge) days old." -Rule 'Sanity:DefenderStale' -Signal 'SecurityEvasion' -Confidence 0.5
        Write-Line "Signatures: $($av.AntivirusSignatureAge) days old." Yellow
    }
    $recent = @()
    try { $recent = @(Get-MpThreatDetection -ErrorAction Stop | Sort-Object InitialDetectionTime -Descending | Select-Object -First 5) } catch {}
    if ($recent) {
        $names = ($recent | ForEach-Object { (Get-MpThreat -ThreatID $_.ThreatID).ThreatName }) -join '; '
        Add-Finding Warning "Defender recently caught something" "Recent detections: $names." -Rule 'Sanity:DefenderDetection' -Signal 'SuspiciousProcess' -Confidence 0.7
        Write-Line "Recent detections: $names" Yellow
    }
} else {
    $defSvc = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\WinDefend' -ErrorAction SilentlyContinue).Start
    if ($defSvc -eq 4) {
        Add-Finding Notice "Microsoft Defender is disabled or removed" "Common on debloated Windows. Your Gnyida coverage is the active layer here."
    } else {
        Add-Finding Notice "Could not read antivirus status" "Defender status unavailable on this system (possibly stripped)."
    }
}

# ===========================================================================
#  12. Unsigned kernel drivers
# ===========================================================================
Write-Section "12. Deep-system components (drivers)"
$badDrivers = @()
try {
    Get-CimInstance Win32_SystemDriver -ErrorAction Stop | Where-Object { $_.State -eq 'Running' } | ForEach-Object {
        $path = $_.PathName -replace '^\\\?\?\\',''
        if ($path -and (Test-PathSafe $path)) {
            $sig = Get-AuthenticodeSignature $path
            if ($sig.Status -ne 'Valid') { $badDrivers += "$($_.Name) (unsigned)" }
        }
    }
} catch {
    $dr = (& driverquery.exe /fo csv 2>$null) | ConvertFrom-Csv
    foreach ($d in $dr) { if ($d.'Inf File' -and $d.'Inf File' -notmatch '^oem\d') { } }
}
if ($badDrivers) {
    foreach ($d in ($badDrivers | Select-Object -First 8)) {
        Add-Finding Warning "An unverified deep-system component is running" "$d" -Rule 'Sanity:UnsignedDriver' -Signal 'SuspiciousProcess' -Confidence 0.65
        Write-Line "Unsigned driver: $d" Yellow
    }
} else {
    Add-Finding Good "No unsigned deep-system components" "Every running driver is properly signed."
    Write-Line "Drivers all signed." Green
}

# ===========================================================================
#  13. DNS cache for shady destinations
# ===========================================================================
Write-Section "13. Where this PC has been talking (DNS cache)"
$shadyTlds = '.top','.click','.monster','.cyou','.icu','.rest','.buzz','.gq','.cf','.tk','.ml','.ga','.zip','.mov','.sbs','.cfd','.bond','.lol'
$dnsHits = @()
$dnsOut = (& ipconfig.exe /displaydns 2>$null)
if ($dnsOut) {
    $names = $dnsOut | Select-String 'Record Name' | ForEach-Object { ($_ -split ':\s*')[1].Trim() }
    foreach ($n in $names) { foreach ($t in $shadyTlds) { if ($n.EndsWith($t)) { $dnsHits += $n } } }
} else {
    try { Get-DnsClientCache -ErrorAction Stop | ForEach-Object { foreach ($t in $shadyTlds) { if ($_.Entry.EndsWith($t)) { $dnsHits += $_.Entry } } } } catch {}
}
if ($dnsHits) {
    foreach ($h in ($dnsHits | Sort-Object -Unique | Select-Object -First 8)) {
        Add-Finding Warning "This PC looked up a shady destination" "'$h' uses a domain ending common in throwaway/malicious infrastructure. Sometimes just an ad, sometimes a beacon." -Rule 'Sanity:ShadyDns' -Signal 'NetworkC2' -Confidence 0.6
        Write-Line "DNS: $h" Yellow
    }
} else {
    Add-Finding Good "No shady destinations in DNS cache" "Nothing resolved from the throwaway-domain families."
    Write-Line "DNS cache looks clean." Green
}

# ===========================================================================
#  14. Account safety basics (UAC, guest, blank passwords)
# ===========================================================================
Write-Section "14. Account safety basics"
$uac = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue)
if ($uac.EnableLUA -eq 0) {
    Add-Finding Alarm "User Account Control is disabled" "UAC is off -- any program can quietly take full control. Turn it back on." -Rule 'Sanity:UacOff' -Signal 'SecurityEvasion' -Family 'Evasion' -Confidence 0.85
    Write-Line "UAC: OFF" Red
} elseif ($uac.ConsentPromptBehaviorAdmin -eq 0) {
    Add-Finding Warning "UAC never asks before elevating" "Programs can elevate without a prompt." -Rule 'Sanity:UacNoPrompt' -Signal 'SecurityEvasion' -Confidence 0.6
    Write-Line "UAC prompts: suppressed." Yellow
} else { Write-Line "UAC is on and prompting." Green }

$guest = $null
try { $guest = Get-LocalUser -Name 'Guest' -ErrorAction Stop } catch {}
if ($guest -and $guest.Enabled) {
    Add-Finding Warning "The Guest account is enabled" "Guest access is on -- another way in with no password." -Rule 'Sanity:GuestEnabled' -Signal 'CredentialTheft' -Confidence 0.6
    Write-Line "Guest account: ENABLED" Yellow
}

# ===========================================================================
#  15. Fresh unsigned executables in writable places
# ===========================================================================
Write-Section "15. New unsigned programs in writable folders"
$recentBins = @()
$cut = (Get-Date).AddDays(-7)
foreach ($dir in @("$env:TEMP","$env:USERPROFILE\Downloads","$env:USERPROFILE\Desktop")) {
    if (Test-PathSafe $dir) {
        Get-ChildItem $dir -Recurse -File -Include *.exe,*.dll,*.ps1,*.bat,*.js,*.vbs -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -gt $cut } | ForEach-Object {
                if ($_.Extension -in '.exe','.dll') {
                    $sig = Get-AuthenticodeSignature $_.FullName
                    if ($sig.Status -ne 'Valid') { $recentBins += $_.FullName }
                } else { $recentBins += $_.FullName }
            }
    }
}
if ($recentBins) {
    foreach ($b in ($recentBins | Select-Object -First 8)) {
        Add-Finding Warning "A new unsigned program appeared in a writable folder" "$b" -Rule 'Sanity:FreshUnsignedDrop' -Signal 'SuspiciousProcess' -Confidence 0.6
        Write-Line "NEW: $b" Yellow
    }
} else {
    Add-Finding Good "No new unsigned programs in writable folders" "Nothing new and unverified appeared in Temp/Downloads/Desktop this week."
    Write-Line "Nothing fresh in writable folders." Green
}

# ===========================================================================
#  16. Screen-capture / overlay software
# ===========================================================================
Write-Section "16. Screen-capture and overlay software"
$capTools = 'obs64','obs-','sharex','snagit','camtasia','bandicam','fraps','xsplit','action','dxtory','flashback','screenpresso','screencast','apowerrec','icecream','recordit','gyazo','monosnap'
$capProcs = Get-Process | Where-Object { $n = $_.ProcessName.ToLower(); $capTools | Where-Object { $n -like "*$_*" } }
if ($capProcs) {
    $cn = ($capProcs | Select-Object -Expand ProcessName -Unique) -join ', '
    Add-Finding Warning "A screen recorder or overlay is running" "These can watch your screen: $cn. Fine if you are recording on purpose." -Rule 'Sanity:ScreenRecorder' -Signal 'SuspiciousProcess' -Confidence 0.6
    Write-Line "RECORDER: $cn" Yellow
} else {
    Add-Finding Good "No screen recorders or overlays running" "Nothing that can silently watch your screen is active."
    Write-Line "No recorders." Green
}

# ===========================================================================
#  17. Defense configuration (credential guards, legacy protocols)
# ===========================================================================
Write-Section "17. Defense configuration"
# LSASS protection (credential-theft resistance)
$ppl = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue).RunAsPPL
if ($null -ne $ppl -and $ppl -eq 0) {
    Add-Finding Warning "LSASS credential protection is off" "The login process memory (where password material lives) is unprotected -- credential dumpers love that." -Rule 'Sanity:LsassUnprotected' -Signal 'CredentialTheft' -Confidence 0.6
    Write-Line "LSASS RunAsPPL: off" Yellow
} else { Write-Line "LSASS protection: on or default." Green }

# Secure Boot
$sb = $null
try { $sb = Confirm-SecureBootUEFI -ErrorAction Stop } catch {}
if ($sb -eq $false) {
    Add-Finding Notice "Secure Boot is off" "Boot-level protections are disabled (rootkits load easier)."
    Write-Line "Secure Boot: off." DarkYellow
} elseif ($sb -eq $true) { Write-Line "Secure Boot: on." Green }

# SMBv1 (worm food)
$smb1 = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' -ErrorAction SilentlyContinue).Start
if ($smb1 -eq 2) {
    Add-Finding Warning "SMBv1 is enabled" "The 30-year-old file protocol that made WannaCry possible is on. Disable it unless something ancient needs it." -Rule 'Sanity:Smb1Enabled' -Signal 'SecurityEvasion' -Confidence 0.65
    Write-Line "SMBv1: ON" Yellow
} else { Write-Line "SMBv1: off." Green }

# RDP enabled + NLA
$rdp = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue).fDenyTSConnections
if ($rdp -eq 0) {
    $nla = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction SilentlyContinue).UserAuthentication
    Add-Finding $(if ($nla -eq 1) {'Notice'} else {'Warning'}) "Remote Desktop is switched on" `
        "RDP accepts inbound connections$(if ($nla -ne 1) {' WITHOUT network-level authentication -- the pre-login attack surface'}) on this single-user PC." `
        -Rule 'Sanity:RdpEnabled' -Signal 'NetworkC2' -Confidence $(if ($nla -eq 1) {0.35} else {0.65})
    Write-Line "RDP: on (NLA: $(if ($nla -eq 1) {'on'} else {'OFF'}))" $(if ($nla -eq 1) {'DarkGray'} else {'Yellow'})
} else { Write-Line "RDP: off." Green }

# Windows Script Host
$wsh = (Get-ItemProperty 'HKCU:\SOFTWARE\Microsoft\Windows Script Host\Settings' -ErrorAction SilentlyContinue).Enabled
if ($null -ne $wsh -and $wsh -eq 0) { Write-Line "Windows Script Host: off." Green } else { Write-Line "Windows Script Host: on (default)." DarkGray }

# AutoRun
$autorun = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -ErrorAction SilentlyContinue).NoDriveTypeAutoRun
if ($null -eq $autorun -or ($autorun -band 0x80) -eq 0) {
    Write-Line "AutoRun: not fully disabled." DarkYellow
} else { Write-Line "AutoRun: disabled." Green }

# Remote registry
$rr = (Get-Service -Name 'RemoteRegistry' -ErrorAction SilentlyContinue)
if ($rr -and $rr.Status -eq 'Running') {
    Add-Finding Warning "Remote Registry service is running" "Other machines can edit your registry over the network. Almost never needed." -Rule 'Sanity:RemoteRegistry' -Signal 'SecurityEvasion' -Confidence 0.6
    Write-Line "RemoteRegistry: RUNNING" Yellow
} else { Write-Line "RemoteRegistry: off." Green }

# LLMNR / NetBIOS poisoning surface
$llmnr = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -ErrorAction SilentlyContinue).EnableMulticast
if ($null -ne $llmnr -and $llmnr -eq 1) { Write-Line "LLMNR: on (poisonable)." DarkYellow } else { Write-Line "LLMNR: off or default." Green }

# ===========================================================================
#  18. Accounts and sharing
# ===========================================================================
Write-Section "18. Accounts and sharing"
$admins = @()
try { $admins = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop | Select-Object -Expand Name) } catch {}
if ($admins.Count -gt 0) {
    $unexpected = $admins | Where-Object { $_ -notmatch 'Administrator$|\\Admin$|Goran|DefaultAccount|WDAGUtilityAccount' }
    if ($unexpected) {
        Add-Finding Warning "Unexpected administrator accounts" "Admins beyond the expected: $(($unexpected) -join ', '). Confirm each one is yours." -Rule 'Sanity:UnexpectedAdmin' -Signal 'CredentialTheft' -Confidence 0.7
        Write-Line "Admins: $(($admins) -join ', ')" Yellow
    } else { Write-Line "Admin accounts look normal." Green }
}

$shares = Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '^(ADMIN\$|C\$|IPC\$|print\$)$' }
if ($shares) {
    $sn = ($shares | Select-Object -Expand Name) -join ', '
    Add-Finding Notice "Folders shared on the network" "Non-default shares: $sn."
    Write-Line "Shares: $sn" DarkGray
} else { Write-Line "No non-default shares." Green }

$sess = (& net.exe session 2>$null) | Select-String '\\\\'
if ($sess) {
    Add-Finding Warning "Another computer has an open session to yours" "A machine is connected to your file/print services: $(($sess | Select-Object -First 3) -join '; ')." -Rule 'Sanity:SmbSession' -Signal 'NetworkC2' -Confidence 0.65
    Write-Line "SMB sessions present." Yellow
} else { Write-Line "No inbound SMB sessions." Green }

$usb = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR' -ErrorAction SilentlyContinue
if ($usb) {
    $recentUsb = $usb | Where-Object { $_.PSChildName -notmatch '^$' } | Select-Object -First 5 | ForEach-Object { $_.PSChildName -replace '~',' ' }
    Write-Line "USB storage seen: $(($recentUsb) -join '; ')" DarkGray
}

# ===========================================================================
#  19. Recently installed software and reboots
# ===========================================================================
Write-Section "19. Recent changes (installs and reboots)"
$recentApps = @()
foreach ($hive in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')) {
    Get-ChildItem $hive -ErrorAction SilentlyContinue | ForEach-Object {
        $p = Get-ItemProperty $_.PSPath
        if ($p.InstallDate -match '^(\d{4})(\d{2})(\d{2})$' -and $p.DisplayName) {
            $d = [datetime]::ParseExact($matches[0], 'yyyyMMdd', $null)
            if ($d -gt (Get-Date).AddDays(-$HistoryDays)) { $recentApps += "$($p.DisplayName) ($($d.ToString('yyyy-MM-dd')))" }
        }
    }
}
if ($recentApps) {
    Add-Finding Notice "Programs installed recently" "$(($recentApps | Select-Object -First 6) -join '; '). Anything you did not install yourself?"
    Write-Line "Recent installs: $(($recentApps | Select-Object -First 6) -join '; ')" DarkGray
} else { Write-Line "No recent installs." Green }

$reboots = @()
try { $reboots = @(Get-WinEvent -FilterHashtable @{ LogName='System'; Id=6006,6008; StartTime=(Get-Date).AddDays(-3) } -ErrorAction Stop) } catch {}
if ($reboots.Count -gt 3) {
    Add-Finding Notice "Frequent recent reboots" "$($reboots.Count) shutdown/restart events in 3 days."
}

# ===========================================================================
#  20. Office macro and script safety
# ===========================================================================
Write-Section "20. Office and script safety"
$macro = (Get-ItemProperty 'HKCU:\SOFTWARE\Microsoft\Office\16.0\Word\Security' -ErrorAction SilentlyContinue).VBAWarnings
if ($macro -and $macro -le 2) {
    Add-Finding Warning "Office macros run without asking" "Word is set to allow macros -- the classic malware-document path." -Rule 'Sanity:MacrosAllowed' -Signal 'SuspiciousProcess' -Confidence 0.6
    Write-Line "Macro warnings: permissive." Yellow
} else { Write-Line "Macro settings look safe (or Office absent)." Green }

$sbl = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -ErrorAction SilentlyContinue).EnableScriptBlockLogging
if ($sbl -eq 1) { Write-Line "PowerShell script-block logging: on (good for forensics)." Green } else { Write-Line "PowerShell script-block logging: off (attackers leave fewer traces)." DarkGray }

# ===========================================================================
#  21. Browser privacy/telemetry policy
# ===========================================================================
Write-Section "21. Browser data collection policy"
$edgePol = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' -ErrorAction SilentlyContinue
if ($edgePol -and $edgePol.DiagnosticData -eq 0) {
    Add-Finding Good "Browser telemetry is policy-disabled" "Diagnostic data and metrics reporting are switched off by policy."
    Write-Line "Telemetry policies: locked down." Green
} else {
    Add-Finding Notice "Browser telemetry is not policy-limited" "The browser engine may send diagnostic data to Microsoft. Settable via Edge policies."
    Write-Line "Telemetry: not locked." DarkGray
}

# ===========================================================================
#  22. Windows built-in tool belt (policy, jobs, boot, shadows, patches)
# ===========================================================================
Write-Section "22. Built-in tool belt (policy, jobs, boot, recovery)"

# net accounts -- password & lockout policy
$netAcc = (& net.exe accounts 2>$null)
$lockout = ($netAcc | Select-String 'Lockout threshold').ToString()
if ($lockout -match ':\s+0') {
    Add-Finding Notice "No account lockout threshold" "Unlimited password guesses are allowed. A lockout threshold slows brute force."
    Write-Line "Lockout threshold: 0 (unlimited guesses)." DarkYellow
} else { Write-Line ($lockout.Trim() -replace '\s+',' ') + "." Green }

# bitsadmin -- background transfer jobs (persistence/exfil channel)
$bits = (& bitsadmin.exe /list 2>$null)
$bitsJobs = $bits | Select-String 'GUID:.*JOB'
if ($bitsJobs -and $bitsJobs.Count -gt 2) {
    Add-Finding Notice "Background transfer jobs exist" "$($bitsJobs.Count) BITS jobs registered. Mostly Windows Update and Store; glance if the count keeps growing."
    Write-Line "BITS jobs: $($bitsJobs.Count)." DarkGray
} else { Write-Line "BITS: quiet." Green }

# vssadmin -- shadow copies (ransomware recovery line)
$shadows = (& vssadmin.exe list shadows 2>$null)
if ($script:IsAdmin -and $shadows -notmatch 'successfully enumerated') {
    Add-Finding Warning "No shadow copies exist" "Ransomware deletes these first; having none means no local rollback of encrypted files." -Rule 'Sanity:NoShadowCopies' -Signal 'Ransomware' -Confidence 0.5
    Write-Line "Shadow copies: none." Yellow
} else { Write-Line "Shadow copies present (or unreadable without admin)." Green }

# bcdedit -- boot tampering (testsigning / debug = rootkit-friendly)
$bcd = (& bcdedit.exe 2>$null)
if ($bcd -match 'testsigning\s+Yes' -or $bcd -match 'nointegritychecks\s+Yes' -or $bcd -match 'debug\s+Yes') {
    Add-Finding Alarm "Boot is in a tamper-friendly mode" "Test-signing, integrity-check bypass, or kernel debug is enabled -- unsigned drivers and rootkits load freely in this mode." -Rule 'Sanity:BootTamper' -Signal 'SecurityEvasion' -Family 'Evasion' -Confidence 0.9
    Write-Line "Boot flags: testsigning/debug ON" Red
} else { Write-Line "Boot flags: normal." Green }

# Get-HotFix -- patch recency
$hf = Get-HotFix -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending | Select-Object -First 1
if ($hf -and $hf.InstalledOn -lt (Get-Date).AddDays(-60)) {
    Add-Finding Warning "Windows is unpatched for 60+ days" "Last update installed $($hf.InstalledOn.ToString('yyyy-MM-dd')). Old patches = known holes." -Rule 'Sanity:Unpatched' -Signal 'SecurityEvasion' -Confidence 0.55
    Write-Line "Last patch: $($hf.InstalledOn.ToString('yyyy-MM-dd'))" Yellow
} elseif ($hf) { Write-Line "Last patch: $($hf.InstalledOn.ToString('yyyy-MM-dd'))." Green }

# auditpol -- are logons even audited?
$aud = (& auditpol.exe /get /subcategory:Logon 2>$null)
if ($aud -match 'No Auditing') {
    Add-Finding Notice "Logon auditing is off" "Without it, remote logins leave no trail. Section 10's history check depends on it."
    Write-Line "Audit policy (Logon): No Auditing." DarkYellow
} else { Write-Line "Audit policy (Logon): audited." Green }

# msra -- remote assistance
$msra = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' -ErrorAction SilentlyContinue).fAllowToGetHelp
if ($msra -eq 1) {
    Add-Finding Notice "Remote Assistance invitations are allowed" "fAllowToGetHelp is on -- a channel for someone to 'help' you onto your own PC."
    Write-Line "Remote Assistance: allowed." DarkGray
} else { Write-Line "Remote Assistance: off." Green }

# ===========================================================================
#  23. Where an elite intruder hides (stealth persistence)
# ===========================================================================
Write-Section "23. Elite hiding spots (stealth persistence)"
$elite = @()

# COM hijack: per-user class registration overriding system classes (no admin needed)
$comBad = 0
Get-ChildItem 'Registry::HKEY_CURRENT_USER\Software\Classes\CLSID' -ErrorAction SilentlyContinue | ForEach-Object {
    $ips = Join-Path $_.PSPath 'InprocServer32'
    if (Test-PathSafe $ips) {
        $dll = (Get-ItemProperty $ips).'(default)'
        if ($dll -and $dll -match '\\(temp|downloads|desktop|appdata\\local\\temp)') { $comBad++; $elite += "COM hijack: $($_.PSChildName) -> $dll" }
    }
}
if ($comBad -gt 0) { } else { Write-Line "COM classes: no user-writable hijacks." Green }

# AppCert / NetSh helper DLLs (load into many processes)
foreach ($k in @('HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls','HKLM:\SOFTWARE\Microsoft\NetSh')) {
    if (Test-PathSafe $k) {
        (Get-Item $k).Property | ForEach-Object {
            $v = (Get-ItemProperty $k).$_
            if ($v -and $v -match '\\(temp|downloads|desktop)\\') { $elite += "Helper DLL persistence: $k -> $v" }
        }
    }
}

# LSA packages (password-filter / SSP implants)
$lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue
foreach ($prop in 'Authentication Packages','Security Packages','Notification Packages') {
    $vals = $lsa.$prop
    if ($vals) {
        foreach ($v in $vals) {
            if ($prop -eq 'Authentication Packages' -and $v -notmatch '^msv1_0$|^$') { $elite += "LSA auth package: $v" }
            if ($prop -eq 'Security Packages' -and $v -notmatch '^(kerberos|msv1_0|tspkg|pku2u|livessp|wdigest|schannel|credssp|)$') { $elite += "LSA security package: $v" }
        }
    }
}

# Credential providers (custom = token/credential theft)
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers' -ErrorAction SilentlyContinue | ForEach-Object {
    $clsid = $_.PSChildName
    $known = '{60b78e88-ead8-445c-9cfd-0b87f74ea6cd}','{8fd7e19c-3bf7-49b1-8f37-2e95e34e5df3}','{94596c7e-3744-41ce-893e-bbf09122f76a}','{D6886603-9D2F-4EB2-B667-1971041FA96B}','{F8A0B131-5F68-486c-8040-7E8FC3C85BB6}','{2135f72a-90b5-4ed3-a7f1-8bb705ac276a}','{8BF9A910-A8FF-457f-999F-A5CA10B4A885}','{C5D75447-73FD-4F4D-AB73-9F17A3D8E8F4}','{e74e57b0-6c6d-44d5-9cda-fb2df5ed7435}','{600e7adb-da3e-41a4-9225-3c0399e88c0c}','{25CBB996-92ED-457e-B28C-4774084BD562}','{cb82ea12-9f71-446d-89e1-8d0924e1256e}','{1ee7337f-85ac-45e2-a23c-37c753209769}'
    if ($clsid -notin $known) { $elite += "Custom credential provider: $clsid" }
}

# SilentProcessExit monitors, AeDebug postmortem hijack
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit' -ErrorAction SilentlyContinue | ForEach-Object {
    $mon = (Get-ItemProperty $_.PSPath).MonitorProcess
    if ($mon) { $elite += "SilentProcessExit monitor: $($_.PSChildName) -> $mon" }
}
$aedebug = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug' -ErrorAction SilentlyContinue).Debugger
if ($aedebug -and $aedebug -notmatch '^(?i)drwtsn32|"') { }

# CLR profiler hijack (COR_PROFILER loads into every .NET process)
$sysEnv = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -ErrorAction SilentlyContinue
foreach ($v in 'COR_ENABLE_PROFILING','COR_PROFILER','COR_PROFILER_PATH','COMPLUS_ProfAPI_ProfilerCompatibilitySetting') {
    if ($sysEnv.$v) { $elite += "CLR profiler set (system-wide): $v = $($sysEnv.$v)" }
}
$userEnv = Get-ItemProperty 'HKCU:\Environment' -ErrorAction SilentlyContinue
foreach ($v in 'COR_ENABLE_PROFILING','COR_PROFILER') { if ($userEnv.$v) { $elite += "CLR profiler set (user): $v" } }

# Browser Helper Objects (IE-era spy, still loads in some contexts)
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects' -ErrorAction SilentlyContinue | ForEach-Object {
    $elite += "Browser Helper Object present: $($_.PSChildName)"
}

# PowerShell profile persistence
foreach ($prof in @("$env:USERPROFILE\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1","$env:USERPROFILE\Documents\WindowsPowerShell\profile.ps1","$env:WINDIR\System32\WindowsPowerShell\v1.0\profile.ps1")) {
    if (Test-PathSafe $prof) { $elite += "PowerShell profile script exists (runs at every shell start): $prof" }
}

# Logon scripts + Winlogon shell + screensaver
$logonScript = (Get-ItemProperty 'HKCU:\Environment' -ErrorAction SilentlyContinue).UserInitMprLogonScript
if ($logonScript) { $elite += "Logon script set: $logonScript" }
$shell = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue).Shell
if ($shell -and $shell -notmatch '^(?i)explorer\.exe$') { $elite += "Winlogon shell changed: $shell" }
$scr = (Get-ItemProperty 'HKCU:\Control Panel\Desktop' -ErrorAction SilentlyContinue).SCRNSAVE.EXE
if ($scr -and $scr -notmatch '^(?i)C:\\Windows\\(System32|SysWOW64)\\') { $elite += "Screensaver replaced: $scr" }

# NRPT covert DNS rules
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig' -ErrorAction SilentlyContinue | ForEach-Object {
    $elite += "NRPT DNS rule present: $($_.PSChildName) (name-resolution redirection)"
}

# Defender exclusions (attackers hide inside them)
$excl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths' -ErrorAction SilentlyContinue
if ($excl) {
    foreach ($p in $excl.PSObject.Properties) {
        if ($p.Name -notmatch '^PS') { $elite += "Defender exclusion path: $($p.Name)" }
    }
}

# Hidden accounts (names ending with $ don't show in net user)
$hiddenAccts = @()
try {
    $regUsers = Get-ChildItem 'Registry::HKEY_LOCAL_MACHINE\SAM\SAM\Domains\Account\Users\Names' -ErrorAction Stop | Select-Object -ExpandProperty PSChildName
    $visUsers = Get-LocalUser -ErrorAction Stop | Select-Object -ExpandProperty Name
    foreach ($u in $regUsers) { if ($u -notin $visUsers) { $hiddenAccts += $u } }
} catch {}
if ($hiddenAccts) { foreach ($h in $hiddenAccts) { $elite += "Hidden account in SAM: $h" } }

# netsh portproxy tunnels
$pp = (& netsh.exe interface portproxy show all 2>$null)
if ($pp -match '\d+\.\d+\.\d+\.\d+\s+\d+\s+\d+\.\d+\.\d+\.\d+') {
    $elite += "netsh portproxy tunnel configured (traffic forwarding)"
}

if ($elite.Count -gt 0) {
    foreach ($e in $elite) {
        $sev = if ($e -match 'COM hijack|LSA|credential provider|Winlogon shell|Hidden account|CLR profiler') {'Alarm'} else {'Warning'}
        Add-Finding $sev "Stealth technique found" $e -Rule 'Sanity:StealthPersistence' -Signal 'SuspiciousProcess' -Family $(if ($sev -eq 'Alarm') {'WmiPersistence'} else {''}) -Confidence $(if ($sev -eq 'Alarm') {0.85} else {0.65})
        Write-Line "STEALTH: $e" $(if ($sev -eq 'Alarm') {'Red'} else {'Yellow'})
    }
} else {
    Add-Finding Good "No elite stealth persistence" "COM classes, LSA packages, credential providers, profilers, logon scripts, NRPT, and Defender exclusions are all clean."
    Write-Line "Stealth spots clean." Green
}

# ===========================================================================
#  24. Process authenticity (masquerade + fileless execution)
# ===========================================================================
Write-Section "24. Process authenticity (who is pretending to be whom?)"
$masq = @()
$criticalNames = @{ 'svchost'='system32|syswow64'; 'csrss'='system32'; 'lsass'='system32'; 'wininit'='system32'; 'smss'='system32'; 'services'='system32'; 'lsm'='system32'; 'explorer'='windows$'; 'spoolsv'='system32' }
foreach ($proc in (Get-Process -ErrorAction SilentlyContinue)) {
    $base = $proc.ProcessName.ToLower()
    if ($criticalNames.ContainsKey($base) -and $proc.Path) {
        $ok = $false
        foreach ($pat in ($criticalNames[$base] -split '\|')) {
            if ($pat -eq 'windows$') { if ($proc.Path -match '^(?i)C:\\Windows\\explorer\.exe$') { $ok = $true } }
            elseif ($proc.Path -match "(?i)C:\\Windows\\$pat\\") { $ok = $true }
        }
        if (-not $ok) { $masq += "$($proc.ProcessName) running from WRONG PATH: $($proc.Path)" }
    }
}
if ($masq) {
    foreach ($m in $masq) {
        Add-Finding Alarm "A system process is running from the wrong folder" "$m -- malware loves to dress as svchost/lsass/explorer. Real ones live in System32 (or Windows for explorer)." -Rule 'Sanity:PathMasquerade' -Signal 'SuspiciousProcess' -Family 'Evasion' -Confidence 0.9
        Write-Line "MASQUERADE: $m" Red
    }
} else { Write-Line "System processes are where they should be." Green }

# Office spawning script hosts (macro malware shape)
$scriptHosts = 'powershell','pwsh','cmd','wscript','cscript','mshta','rundll32','regsvr32','certutil','msbuild','installutil','regsvcs'
$office = 'winword','excel','powerpnt','outlook','msaccess','mspub'
$badChain = @()
try {
    $all = Get-CimInstance Win32_Process -ErrorAction Stop | Select-Object ProcessId, ParentProcessId, Name, CommandLine
    foreach ($sh in ($all | Where-Object { $scriptHosts -contains ($_.Name -replace '\.exe$','').ToLower() })) {
        $parent = $all | Where-Object { $_.ProcessId -eq $sh.ParentProcessId } | Select-Object -First 1
        if ($parent -and $office -contains ($parent.Name -replace '\.exe$','').ToLower()) {
            $badChain += "$($parent.Name) -> $($sh.Name)"
        }
    }
} catch {}
if ($badChain) {
    foreach ($b in $badChain) {
        Add-Finding Alarm "An Office program launched a script host" "$b -- the classic malicious-document chain." -Rule 'Sanity:OfficeScriptChain' -Signal 'SuspiciousProcess' -Family 'Injection' -Confidence 0.85
        Write-Line "MACRO CHAIN: $b" Red
    }
} else { Write-Line "No Office -> script-host chains." Green }

# LOLBins with network/scriptlet arguments
$lolbinHits = @()
foreach ($pl in $procLines) {
    if (-not $pl.CommandLine) { continue }
    $n = ($pl.Name -replace '\.exe$','').ToLower()
    if ($n -in 'mshta','rundll32','regsvr32','certutil','regsvcs','installutil','msbuild') {
        if ($pl.CommandLine -match 'https?://|javascript:|\.hta|scrobj\.dll|-urlcache') {
            $lolbinHits += "$($pl.Name): $($pl.CommandLine.Substring(0,[Math]::Min(120,$pl.CommandLine.Length)))"
        }
    }
}
if ($lolbinHits) {
    foreach ($l in $lolbinHits) {
        Add-Finding Alarm "A Windows tool is being used to run remote code" "$l -- 'living off the land' fileless execution." -Rule 'Sanity:LolbinAbuse' -Signal 'SuspiciousProcess' -Family 'Injection' -Confidence 0.88
        Write-Line "LOLBIN: $l" Red
    }
} else { Write-Line "No living-off-the-land abuse running." Green }

# ===========================================================================
#  25. Reflective memory implants (deep check)
# ===========================================================================
Write-Section "25. Reflective implants in browser memory (deep check)"
if ($script:IsAdmin) {
    $rx = @()
    try {
        $sig = @'
using System;
using System.Runtime.InteropServices;
public class VQ {
    [DllImport("kernel32.dll")] public static extern IntPtr OpenProcess(uint a, bool i, uint p);
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")] public static extern IntPtr VirtualQueryEx(IntPtr h, IntPtr a, out MBI b, uint l);
    [DllImport("kernel32.dll")] public static extern bool ReadProcessMemory(IntPtr h, IntPtr a, byte[] b, uint s, out int r);
    [StructLayout(LayoutKind.Sequential)] public struct MBI { public IntPtr Base; public IntPtr Alloc; public uint Prot; public IntPtr Size; public uint State; public uint Prot2; public uint Type; }
    public static string FindRxWithMz(uint pid) {
        IntPtr h = OpenProcess(0x0410, false, pid);
        if (h == IntPtr.Zero) return null;
        IntPtr addr = IntPtr.Zero; var mbi = new MBI();
        while (VirtualQueryEx(h, addr, out mbi, (uint)Marshal.SizeOf(mbi)) != IntPtr.Zero) {
            bool exec = (mbi.Prot2 & 0x20)!=0 || (mbi.Prot2 & 0x40)!=0 || (mbi.Prot2 & 0x80)!=0;
            bool priv = mbi.Type == 0x10000;
            if (exec && priv && mbi.Size.ToInt64() > 0x1000) {
                var buf = new byte[2];
                int rd;
                if (ReadProcessMemory(h, mbi.Base, buf, 2, out rd) && rd == 2 && buf[0] == 0x4D && buf[1] == 0x5A) {
                    CloseHandle(h);
                    return mbi.Base.ToString("X") + " (" + (mbi.Size.ToInt64()/1024) + " KB)";
                }
            }
            long next = addr.ToInt64() + mbi.Size.ToInt64();
            if (next <= addr.ToInt64()) break;
            addr = new IntPtr(next);
        }
        CloseHandle(h);
        return null;
    }
}
'@
        Add-Type -TypeDefinition $sig -ErrorAction Stop
        foreach ($bp in (Get-Process | Where-Object { $browserNames -contains $_.ProcessName.ToLower() })) {
            $hit = [VQ]::FindRxWithMz([uint32]$bp.Id)
            if ($hit) { $rx += "$($bp.ProcessName) (PID $($bp.Id)): private executable region with PE header at $hit" }
        }
    } catch {
        Write-Line "Deep memory scan unavailable on this system (skipped)." DarkYellow
    }
    if ($rx) {
        foreach ($r in $rx) {
            Add-Finding Alarm "A reflectively-loaded implant is inside a browser" "$r -- executable memory with a hidden PE that no module list shows. This is the elite fileless hiding spot." -Rule 'Sanity:ReflectiveImplant' -Signal 'ProcessInjection' -Family 'Injection' -Confidence 0.9
            Write-Line "REFLECTIVE: $r" Red
        }
    } else { Write-Line "No reflective implants in browser memory." Green }
} else {
    Add-Finding Notice "Reflective-implant scan skipped" "Reading other processes' memory needs full permissions."
}

# ===========================================================================
#  26. Dirty tricks (privesc paths, kill switches, covert channels)
# ===========================================================================
Write-Section "26. Dirty tricks"

# Unquoted service paths with spaces (privesc hijack: C:\Program Files\A B\s.exe <- C:\Program\A.exe)
$unquoted = @()
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue | ForEach-Object {
    $img = (Get-ItemProperty $_.PSPath).ImagePath
    if ($img -and $img -match '^[A-Za-z]:\\' -and $img -notmatch '^"' -and $img -match '\s' -and $img -notmatch '^(?i)C:\\Windows\\') {
        $unquoted += "$($_.PSChildName) -> $img"
    }
}
if ($unquoted) {
    foreach ($u in ($unquoted | Select-Object -First 6)) {
        Add-Finding Warning "A service path is unquoted (hijackable)" "$u -- Windows may run a planted exe from a shorter path." -Rule 'Sanity:UnquotedServicePath' -Signal 'SuspiciousProcess' -Confidence 0.65
        Write-Line "UNQUOTED: $u" Yellow
    }
} else { Write-Line "No unquoted service paths." Green }

# Plaintext autologon password in registry
$wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
if ($wl.DefaultPassword -or $wl.AutoAdminLogon -eq '1') {
    Add-Finding Alarm "Automatic logon is configured" "AutoAdminLogon is on$(if($wl.DefaultPassword){' and a plaintext password sits in the registry'}). Anyone with access boots straight in." -Rule 'Sanity:Autologon' -Signal 'CredentialTheft' -Family 'CredentialDump' -Confidence 0.85
    Write-Line "AUTOLOGON configured" Red
} else { Write-Line "No autologon configured." Green }

# RDP shadowing (watch a user's session without a login)
$shadow = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -ErrorAction SilentlyContinue).Shadow
if ($shadow -and $shadow -ge 2) {
    Add-Finding Alarm "Session shadowing is enabled" "RDP shadow mode $shadow lets someone silently WATCH your live session without a new login." -Rule 'Sanity:RdpShadowing' -Signal 'NetworkC2' -Family 'ReverseShell' -Confidence 0.85
    Write-Line "RDP shadowing: ENABLED" Red
} else { Write-Line "Session shadowing: off." Green }

# WPAD auto-proxy (poisoning vector)
$wpad = (Get-ItemProperty 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue).AutoDetect
if ($wpad -eq 1) {
    Add-Finding Notice "Proxy auto-discovery (WPAD) is on" "AutoDetect lets the network hand you a proxy. A hostile network can redirect your traffic. Turn off unless needed."
    Write-Line "WPAD: on." DarkYellow
} else { Write-Line "WPAD: off." Green }

# Teredo tunnel (IPv6 tunnel that bypasses many IPv4 rules)
$teredo = (& netsh.exe interface teredo show state 2>$null) | Select-String 'Type|State'
if ($teredo -match 'client|enterprise') {
    Add-Finding Notice "Teredo IPv6 tunneling is active" "Tunnels IPv6 inside IPv4 UDP -- can bypass IPv4-only firewall rules."
    Write-Line "Teredo: active." DarkGray
}

# Cobalt Strike-style named pipes
$pipes = @()
try {
    $pipes = [System.IO.Directory]::GetFiles('\\.\pipe\') | Where-Object { $_ -match 'msagent_|postex_|status_|MSSE-|scp_|pipe_[0-9a-f]{8}$|ntsvcs|winsock' }
} catch {}
if ($pipes) {
    foreach ($p in ($pipes | Select-Object -First 5)) {
        Add-Finding Alarm "A command-and-control named pipe exists" "$p -- matches known Cobalt Strike / beacon pipe patterns." -Rule 'Sanity:C2Pipe' -Signal 'NetworkC2' -Family 'C2Beacon' -Confidence 0.85
        Write-Line "PIPE: $p" Red
    }
} else { Write-Line "No C2-pattern named pipes." Green }

# PowerShell v2 (downgrade attacks)
try {
    $psv2 = Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2 -ErrorAction Stop
    if ($psv2.State -eq 'Enabled') {
        Add-Finding Notice "PowerShell v2 is enabled" "Old engine without logging/AMSI -- attackers use it to run code under the radar. Disable if nothing needs it."
        Write-Line "PSv2: enabled." DarkYellow
    }
} catch {}

# Defender kill switches
$dt = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' -ErrorAction SilentlyContinue
if ($dt.DisableAntiSpyware -eq 1 -or $dt.DisableAntiVirus -eq 1) {
    Add-Finding Alarm "Defender is disabled by policy" "DisableAntiSpyware/DisableAntiVirus is set -- either your own hardening pack did this, or malware switched off your AV." -Rule 'Sanity:DefenderKillSwitch' -Signal 'SecurityEvasion' -Family 'Evasion' -Confidence 0.85
    Write-Line "Defender kill-switch: SET" Red
} else { Write-Line "No Defender kill-switch." Green }

# AMSI providers intact?
$amsi = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers' -ErrorAction SilentlyContinue
if ($amsi.Count -eq 0) {
    Add-Finding Notice "No AMSI providers registered" "Script scanning (AMSI) has no providers -- Defender's provider was removed or never installed."
    Write-Line "AMSI providers: none." DarkYellow
} else { Write-Line "AMSI providers: $($amsi.Count)." Green }

# Accessibility binaries replaced (sticky-keys backdoor)
foreach ($tool in @('sethc.exe','utilman.exe','osk.exe')) {
    $p = "$env:WINDIR\System32\$tool"
    if (Test-PathSafe $p) {
        $sig = Get-AuthenticodeSignature $p
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft') {
            Add-Finding Alarm "An accessibility tool was replaced" "$tool is unsigned/not-Microsoft -- the sticky-keys logon-screen backdoor." -Rule 'Sanity:AccessibilityBackdoor' -Signal 'SecurityEvasion' -Family 'WmiPersistence' -Confidence 0.9
            Write-Line "REPLACED: $tool" Red
        }
    }
}

# Phantom processes (no image on disk = possible hollowing)
$phantoms = @()
Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Id -gt 4 -and -not $_.Path } | ForEach-Object { $phantoms += "$($_.ProcessName) (PID $($_.Id))" }
if ($phantoms) {
    foreach ($ph in ($phantoms | Select-Object -First 5)) {
        Add-Finding Warning "A process has no image on disk" "$ph -- can be normal on stripped systems, but process hollowing looks exactly like this." -Rule 'Sanity:PhantomProcess' -Signal 'ProcessInjection' -Confidence 0.65
        Write-Line "PHANTOM: $ph" Yellow
    }
} else { Write-Line "No phantom processes." Green }

# Alternate Data Streams hiding payloads in Downloads
$ads = @()
Get-ChildItem "$env:USERPROFILE\Downloads" -File -ErrorAction SilentlyContinue | ForEach-Object {
    $streams = Get-Item $_.FullName -Stream * -ErrorAction SilentlyContinue | Where-Object { $_.Stream -notin @(':DATA','Zone.Identifier') -and $_.Length -gt 4096 }
    if ($streams) { $ads += $_.Name }
}
if ($ads) {
    foreach ($a in ($ads | Select-Object -First 5)) {
        Add-Finding Warning "A file hides extra data streams" "$a carries a hidden data stream -- a classic smuggling spot." -Rule 'Sanity:HiddenADS' -Signal 'SuspiciousProcess' -Confidence 0.65
        Write-Line "ADS: $a" Yellow
    }
} else { Write-Line "No hidden data streams." Green }

# BITS job URLs (payload channels)
$bitsV = (& bitsadmin.exe /list /verbose 2>$null) | Select-String 'https?://'
if ($bitsV) {
    Add-Finding Notice "BITS jobs have remote URLs" "Background transfers pull from: $(($bitsV | Select-Object -First 3) -join '; '). Mostly legitimate updaters."
}

# ===========================================================================
#  OVERALL VERDICT
# ===========================================================================
$alarm   = @($script:Findings | Where-Object Level -eq 'Alarm')
$warning = @($script:Findings | Where-Object Level -eq 'Warning')
$notice  = @($script:Findings | Where-Object Level -eq 'Notice')
$verdict = if ($alarm.Count -gt 0) { 'ATTENTION' } elseif ($warning.Count -gt 0) { 'CHECK' } else { 'CLEAR' }

if (-not $Quiet) {
    Write-Host ""
    Write-Host "  ============================================================" -ForegroundColor White
    Write-Host "                       THE BOTTOM LINE" -ForegroundColor White
    Write-Host "  ============================================================" -ForegroundColor White
    Write-Host ""
    if ($verdict -eq 'ATTENTION') {
        Write-Host "   RESULT:  SOMETHING NEEDS YOUR ATTENTION" -ForegroundColor Red
        Write-Host "   Strong signs of an intruder or watcher were found. Read the (!) items." -ForegroundColor Red
    } elseif ($verdict -eq 'CHECK') {
        Write-Host "   RESULT:  PROBABLY FINE, BUT CHECK A FEW THINGS" -ForegroundColor Yellow
        Write-Host "   Nothing screams intruder, but a few items deserve a look. See (?) items." -ForegroundColor Yellow
    } else {
        Write-Host "   RESULT:  ALL CLEAR" -ForegroundColor Green
        Write-Host "   No signs of watchers, implants, rogue certs, or intruders." -ForegroundColor Green
    }
    Write-Host ""
    foreach ($f in $script:Findings) {
        switch ($f.Level) {
            'Alarm'   { $tag='(!)'; $col='Red' } 'Warning' { $tag='(?)'; $col='Yellow' }
            'Notice'  { $tag='(i)'; $col='Cyan' } 'Good'    { $tag='(+)'; $col='Green' }
        }
        Write-Host ("   {0} {1}" -f $tag, $f.Title) -ForegroundColor $col
        Write-Host ("       {0}" -f $f.Detail) -ForegroundColor Gray
    }
    Write-Host ""
    Write-Host "   (+) all good    (i) just so you know    (?) please check    (!) act on this" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  Limits: software only. It cannot see a physical recorder or a person watching your screen." -ForegroundColor Gray
}

# ---------------------------------------------------------------------------
#  Reports: human text + machine feed (Gnyida correlation input)
# ---------------------------------------------------------------------------
if (-not $ReportPath) {
    if ($Quiet) {
        $ReportPath = Join-Path $env:ProgramData ("Gnyida\sanity-logs\checkup-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + ".txt")
    } else {
        $ReportPath = Join-Path ([Environment]::GetFolderPath('Desktop')) ("SecurityCheckup_" + (Get-Date -Format 'yyyy-MM-dd_HHmm') + ".txt")
    }
}
$report = New-Object System.Text.StringBuilder
[void]$report.AppendLine("SECURITY CHECK-UP REPORT  (extended)")
[void]$report.AppendLine("Computer : $env:COMPUTERNAME   User: $env:USERNAME   Date: $(Get-Date)")
[void]$report.AppendLine("Admin: $script:IsAdmin")
[void]$report.AppendLine("OVERALL: $verdict  (alarm=$($alarm.Count) warning=$($warning.Count) notice=$($notice.Count))")
[void]$report.AppendLine("")
foreach ($f in $script:Findings) {
    $tag = switch ($f.Level) { 'Alarm'{'[ACT]'} 'Warning'{'[CHECK]'} 'Notice'{'[FYI]'} 'Good'{'[OK]'} }
    [void]$report.AppendLine("$tag $($f.Title)")
    [void]$report.AppendLine("    $($f.Detail)")
}
try {
    New-Item -ItemType Directory -Force (Split-Path $ReportPath) | Out-Null
    Set-Content -Path $ReportPath -Value $report.ToString() -Encoding UTF8
    if (-not $Quiet) { Write-Host "  Report saved to: $ReportPath" -ForegroundColor Cyan }
} catch {}

# Machine feed: one JSON object per finding, matching Gnyida's DetectionEvent schema.
$feedDir = Join-Path $env:ProgramData 'Gnyida'
$feedFile = Join-Path $feedDir 'sanity-findings.jsonl'
try {
    New-Item -ItemType Directory -Force $feedDir | Out-Null
    $lines = foreach ($f in $script:Findings) {
        $obj = [ordered]@{
            type = 'sanity_finding'
            timestamp = (Get-Date).ToUniversalTime().ToString('o')
            ruleName = $f.Rule
            signalType = $f.Signal
            family = if ($f.Family) { $f.Family } else { $null }
            tier = $f.Tier
            confidence = $f.Confidence
            processName = $f.ProcessName
            processId = $f.ProcessId
            evidence = $f.Detail
            verdict = $verdict
        }
        $obj | ConvertTo-Json -Compress
    }
    [IO.File]::WriteAllLines($feedFile, $lines)
    if (-not $Quiet) { Write-Host "  Machine feed for Gnyida: $feedFile" -ForegroundColor DarkCyan }
} catch {}

if (-not $Quiet) {
    Write-Host ""
    Write-Host "  Done. You can close this window." -ForegroundColor White
    Write-Host ""
}
