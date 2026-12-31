# Fixed installed policy. The browser never supplies executable paths, hostnames or rule text.
function Get-ReviewedPrograms {
    $known = @{
        'ChatGPT.exe' = @('OpenAI OpCo, LLC','OpenAI, LLC')
        'codex.exe' = @('OpenAI OpCo, LLC','OpenAI, LLC')
        'msedgewebview2.exe' = @('Microsoft Corporation')
        'gh.exe' = @('GitHub, Inc.')
        'git-remote-https.exe' = @('Johannes Schindelin','Git for Windows')
        'git-remote-http.exe' = @('Johannes Schindelin','Git for Windows')
        'Code.exe' = @('Microsoft Corporation')
        'Teams.exe' = @('Microsoft Corporation')
        'ms-teams.exe' = @('Microsoft Corporation')
        'OUTLOOK.EXE' = @('Microsoft Corporation')
        'OneDrive.exe' = @('Microsoft Corporation')
        'openvpn.exe' = @('OpenVPN Inc.','OpenVPN Technologies, Inc.')
        'wireguard.exe' = @('WireGuard LLC')
    }
    $roots = @([Environment]::GetFolderPath('ProgramFiles'),[Environment]::GetFolderPath('ProgramFilesX86')) | Sort-Object -Unique
    $paths = @(
        foreach ($root in $roots) {
            if (!$root) { continue }
            foreach ($rel in @('GitHub CLI\gh.exe','Git\ucrt64\libexec\git-core\git-remote-https.exe','Git\mingw64\libexec\git-core\git-remote-https.exe','Git\ucrt64\libexec\git-core\git-remote-http.exe','Git\mingw64\libexec\git-core\git-remote-http.exe','Microsoft VS Code\Code.exe','OpenVPN\bin\openvpn.exe','WireGuard\wireguard.exe',
                'Microsoft Office\root\Office16\OUTLOOK.EXE','Microsoft OneDrive\OneDrive.exe')) { Join-Path $root $rel }
        }
        foreach ($p in Get-Process -Name @('ChatGPT','codex','msedgewebview2','ms-teams','Teams','OneDrive','Code') -ErrorAction SilentlyContinue) {
            if ($p.Path) { $p.Path }
        }
    ) | Sort-Object -Unique
    foreach ($path in $paths) {
        if ($path -notmatch '^[A-Za-z]:\\' -or [Management.Automation.WildcardPattern]::ContainsWildcardCharacters($path)) { continue }
        $name = [IO.Path]::GetFileName($path)
        if (!$known.ContainsKey($name) -or !(Test-Path -LiteralPath $path -PathType Leaf)) { continue }
        try {
            $signature = Get-AuthenticodeSignature -LiteralPath $path
            if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.GetNameInfo(
                [Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -notin $known[$name]) { continue }
            $protected = Test-BrowserLocation $path
            if (!$protected -and $path -notmatch '(?i)^[A-Z]:\\Users\\[^\\]+\\AppData\\Local\\(OpenAI\\Codex\\bin\\[a-f0-9]+\\codex|Microsoft\\EdgeWebView\\Application\\[0-9.]+\\msedgewebview2)\.exe$') { continue }
            [pscustomobject]@{Name=$name;Path=$path;Protected=$protected}
        } catch { Write-Verbose "Could not verify $path" }
    }
}

# GitHub web/API IPv4 prefixes from api.github.com/meta. Reject unrelated DNS answers.
function Get-GCenterPeers($Addresses) {
    foreach ($ip in $Addresses) {
        $b = $ip.GetAddressBytes()
        if ($b.Length -ne 4) { continue }
        if (($b[0] -eq 140 -and $b[1] -eq 82 -and $b[2] -ge 112 -and $b[2] -le 127) -or
            ($b[0] -eq 185 -and $b[1] -eq 199 -and $b[2] -ge 108 -and $b[2] -le 111) -or
            ($b[0] -eq 192 -and $b[1] -eq 30 -and $b[2] -ge 252) -or
            ($b[0] -eq 143 -and $b[1] -eq 55 -and $b[2] -ge 64 -and $b[2] -le 79)) { $ip.ToString() }
    }
}

function Get-GCenterClient {
    $desktop = [Environment]::GetFolderPath('DesktopDirectory')
    if ($desktop -notmatch '^[A-Za-z]:\\') { return }
    $path = Join-Path $desktop 'Extras\Store\GCenter.exe'
    if ([Management.Automation.WildcardPattern]::ContainsWildcardCharacters($path) -or $path.Contains('%')) { return }
    try {
        $item = Get-Item -LiteralPath $path -ErrorAction Stop
        if ($item.PSIsContainer) { return }
        while ($item) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
            if ($item.PSIsContainer) { $item=$item.Parent } else { $item=$item.Directory }
        }
        # Pinned GCenter 0.1.8 release. Never authorize by process name alone.
        if ((Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash -cne
            '67E0F9D3CE308E45E5D8CD63499D4E9D54A65FD23246E84320F0C7DCC826A1BA') { return }
        $peers = @(foreach ($site in 'github.com','api.github.com','raw.githubusercontent.com',
            'release-assets.githubusercontent.com','objects.githubusercontent.com') {
            try { Get-GCenterPeers ([Net.Dns]::GetHostAddresses($site)) } catch [Net.Sockets.SocketException] { continue }
        })
        if ($peers.Count) { [pscustomobject]@{Path=$path;Peers=@($peers | Sort-Object -Unique)} }
    } catch { Write-Verbose 'GCenter verification unavailable' }
}

# Pinned Gorstaks release assets. Package metadata selects a candidate, never a command or arbitrary path.
function Test-ManagedPath([string]$Path) {
    if ($Path -notmatch '^[A-Za-z]:\\' -or $Path.Contains('%') -or
        [Management.Automation.WildcardPattern]::ContainsWildcardCharacters($Path)) { return $false }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    while ($item) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
        if ($item.PSIsContainer) { $item=$item.Parent } else { $item=$item.Directory }
    }
    return $true
}

function Test-ManagedAsset($Path,$Digest) {
    if (!(Test-ManagedPath $Path)) { return $false }
    $file=Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($file.PSIsContainer -or $file.Length -gt 536870912) { return $false }
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash -eq $Digest
}

# Called with names from the embedded catalog only. Never fetch a URL supplied by a package.
function Get-ProjectRelease($Name,$Asset,$requestedVersion) {
    if (!$refreshContext -or $Asset -cnotmatch '\A[A-Za-z0-9_.-]{1,100}\z') { return }
    $key="Release-$Name"
    $cache=(Get-ItemProperty -LiteralPath $stateKey -Name $key -ErrorAction SilentlyContinue).$key
    if ($cache) {
        $known=$cache | ConvertFrom-Json
        if ($known.Asset -ceq $Asset -and $known.Version -ceq $requestedVersion) { return $known }
    }
    if ($refreshContext.Checked.ContainsKey($Name)) { return }
    $refreshContext.Checked[$Name]=$true
    if (!$refreshContext.Ready) { $refreshContext.Needed=$true; return }
    if ($refreshContext.Calls -ge 2) { $refreshContext.Needed=$true; return }
    $refreshContext.Calls++
    $request=[Net.HttpWebRequest]::Create("https://api.github.com/repos/Gorstaks/$Name/releases/latest")
    $request.UserAgent='Gnyida-Managed-Release-Check'
    $request.AllowAutoRedirect=$false
    $request.Proxy=$null
    $request.Timeout=5000
    $request.ReadWriteTimeout=5000
    $response=$request.GetResponse()
    try {
        if ([int]$response.StatusCode -ne 200) { return }
        $reader=[IO.StreamReader]::new($response.GetResponseStream())
        try {
            $buffer=New-Object 'char[]' 524288
            $count=$reader.ReadBlock($buffer,0,$buffer.Length)
            if ($count -eq $buffer.Length) { return }
            $release=[string]::new($buffer,0,$count) | ConvertFrom-Json
        } finally { $reader.Dispose() }
    } finally { $response.Dispose() }
    $verified=Convert-ProjectRelease $release $Asset $requestedVersion
    if ($verified) {
        Set-ItemProperty -LiteralPath $stateKey -Name $key -Value ($verified | ConvertTo-Json -Compress) -ErrorAction Stop
        return $verified
    }
}

function Convert-ProjectRelease($Release,$Asset,$Version) {
    if ($Release.draft -or $Release.prerelease -or $Release.tag_name -notmatch '^v?\d+\.\d+\.\d+$') { return }
    if ($Version -and ($Release.tag_name -replace '^v','') -cne $Version) { return }
    $result=[ordered]@{Version=$Version;Asset=$Asset}
    foreach ($field in 'Digest','Config') {
        $file=$Asset
        if ($field -eq 'Config') {
            if ($Asset -cne 'DriversGet.exe') { break }
            $file+='.config'
        }
        $matchesFound=@($Release.assets | Where-Object { $_.name -ceq $file -and $_.state -ceq 'uploaded' })
        if ($matchesFound.Count -ne 1 -or $matchesFound[0].digest -cnotmatch '\Asha256:[a-f0-9]{64}\z') { return }
        $result[$field]=$matchesFound[0].digest.Substring(7)
    }
    return [pscustomobject]$result
}

function Get-ManagedProjects($root=(Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'GCenter')) {
    try { if (!(Test-ManagedPath $root)) { return } } catch { return }
    $portable = @{
        Benchmark='0.0.7 0ba5a82d6cc122da73d0b5330cb23e1a7becf9fb2a04d6c0e73d51cefcca6bea'
        DriversGet='0.1.2 05727b868d2ed49e4181147e7f43d88016b485ffb523016d83f7adfce88bbde4'
        GGuard='0.0.2 3418b177df7ffdc430f2bc869c898ce5a1172db0064c8e6eca8dbfa34a8070a4'
        Guardian='0.0.1 dacfe0046d8006726191280f59f6be3538431bb6bf964bddac19439036c9010a'
        GVPN='0.0.7 dc957820c5f8e9121f6be37881daf919853cf389c7410fdb8f7aae917d72cbee'
        Harmony='0.0.1 3f992f70973ada5010003fdaae16fccea22274847cdaaae8e51608b7c305415c'
        NanoAV='0.0.5 1216ba5217a5504b893ed29c765a68eb55f20f0059e29ffa9f41663b3fbde169'
        PasswordRotator='0.0.2 0b342a4e43d0496862b83f52696fccc3ac523cc43229078dded5bcd27ac2097e'
        ScriptKiddieShield='0.0.4 e0325a7039866bcbed936d8929ccd012668251bf218b60447a5863f021806739'
        Sentinel='0.0.2 9831fb7cb4ff93baf0d5caae72c27039688c7d85fd9d18bd244456998fc7c4c7'
        SentinelTwo='0.0.2 3c9351c4cd5601398bf61e34c4f0b1450fb4b52e492dbcba56e1049dd54524a8'
    }
    foreach ($name in ($portable.Keys | Sort-Object)) {
        try {
            $folder=Join-Path $root "Apps\$name"
            $marker=Join-Path $folder 'current.txt'
            if (!(Test-ManagedPath $marker) -or (Get-Item -LiteralPath $marker).Length -gt 256) { continue }
            $lines=[IO.File]::ReadAllLines($marker)
            $version,$digest=$portable[$name].Split(' ')
            if ($lines.Count -ne 2 -or $lines[0] -cnotmatch '\A[a-f0-9]{32}\z' -or $lines[1] -notmatch '\A\d{1,6}\.\d{1,6}\.\d{1,6}\z') { continue }
            $configHash='734a0d0f3a57b978570b443d549d5a569de6245352f5f9ec98953a30f5a684db'
            if ($lines[1] -cne $version) {
                $latest=Get-ProjectRelease $name "$name.exe" $lines[1]
                if (!$latest) { continue }
                $digest=$latest.Digest
                $configHash=$latest.Config
            }
            $path=Join-Path $folder "$($lines[0])\$name.exe"
            if (!(Test-ManagedAsset $path $digest)) { continue }
            if ($name -eq 'DriversGet' -and !(Test-ManagedAsset "$path.config" $configHash)) { continue }
            [pscustomobject]@{Name=$name;Path=$path}
        } catch { Write-Verbose "No verified managed package for $name" }
    }
    $setup = @{
        Ceprkac='Ceprkac-1.1.6-Setup.exe 15a75eed2f05b8a372129a7d5a24abea5f8dcd819314af61f840a771045f0366'
        GBrowser='GBrowser-0.6.1-Setup.exe 5ff7eeafd3c03d3b07f1f279290fa6e98f7c69f79db82fa97b7ec7eb7bce5c22'
        GTalk='GTalk-Flutter-Setup.exe 37e34e53df5cbbbee0b8516f18727d880eb8a3dbd9579b5432b0aaecaedea2c9'
        Behavedr='Behavedr-Setup-0.4.5-win-x64.exe f9e05105505abb73b7e5534abe41e8060676551b70d194af63e6b25524ec1ca5'
        GIDE='GIDE-Setup-1.1.5.exe a12c904d14cb03ca434acb533f83128e778212e64ab73334b3353a07d0c8b685'
        Gnyida='GnyidaSetup-4.5.7.exe c6691c856e906b408ecdd7815adaf333401f8a0a8f39f58c5b6f49aa3f9f9cad'
    }
    try {
        $log=Join-Path $root 'history.log'
        if (!(Test-ManagedPath $log) -or (Get-Item -LiteralPath $log).Length -gt 4194304) { return }
        $history=[IO.File]::ReadAllLines($log)
    } catch { return }
    foreach ($name in ($setup.Keys | Sort-Object)) {
        try {
            $entry=$history -match "^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d  $name (automatic update|silent install/update|install/update): (Updated|Setup finished)$" | Select-Object -Last 1
            if (!$entry) { continue }
            $finish=[DateTime]::ParseExact($entry.Substring(0,19),'yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
            $asset,$digest=$setup[$name].Split(' ')
            $cache=Join-Path $root "Downloads\$name"
            if (!(Test-ManagedPath $cache)) { continue }
            $verified=$false
            foreach ($dir in (Get-ChildItem -LiteralPath $cache -Directory | Where-Object Name -CMatch '\A[a-f0-9]{32}\z' | Sort-Object LastWriteTime -Descending | Select-Object -First 16)) {
                if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
                $files=@(Get-ChildItem -LiteralPath $dir.FullName -File -Filter '*.exe' | Select-Object -First 2)
                if ($files.Count -ne 1 -or $files[0].Name -notlike '*Setup*.exe') { continue }
                $file=$files[0].FullName
                $start=$files[0].LastWriteTime
                if ($start -gt $finish.AddSeconds(1) -or $start -lt $finish.AddMinutes(-30)) { continue }
                if ($files[0].Name -ceq $asset -and (Test-ManagedAsset $file $digest)) { $verified=$true; break }
                if ($name -eq 'Gnyida' -and $files[0].Name -ceq 'GnyidaSetup-4.5.8.exe' -and
                    (Test-ManagedAsset $file 'a3066fee5c07ea283bd988d934423681d9fbe33fe22bbd4749d677398abc5602')) { $verified=$true; break }
                $latest=Get-ProjectRelease $name $files[0].Name ''
                if ($latest -and (Test-ManagedAsset $file $latest.Digest)) { $verified=$true; break }
            }
            if (!$verified) { continue }
            $subdir=if ($name -eq 'GTalk') { 'GTalk Flutter' } else { $name }
            $binaries=if ($name -eq 'Gnyida') { 'Gnyida.Agent','Gnyida.Service' } else { $name }
            foreach ($base in @([Environment]::GetFolderPath('ProgramFiles'),[Environment]::GetFolderPath('ProgramFilesX86')) | Sort-Object -Unique) {
                if (!$base) { continue }
                foreach ($binary in $binaries) {
                    $path=Join-Path $base "$subdir\$binary.exe"
                    if (![IO.File]::Exists($path) -or !(Test-BrowserLocation $path)) { continue }
                    $created=[IO.File]::GetCreationTime($path)
                    if ($created -ge $start -and $created -le $finish.AddSeconds(1)) {
                        [pscustomobject]@{Name=$binary;Path=$path}
                    }
                }
            }
        } catch { Write-Verbose "No verified managed setup for $name" }
    }
}

function New-InternetPermits($Choice,$Browsers,$Apps,$Gateway,$StoreClient=$null,$Projects=@()) {
    $hostPath = Join-Path ([Environment]::SystemDirectory) 'svchost.exe'
    function Permit($Id,$Program,$Protocol,$Ports,$Peers,$Service) {
        $p = [ordered]@{Id=$Id;Program=$Program;Protocol=$Protocol;RemotePort=@($Ports);RemoteAddress=@($Peers)}
        if ($Service) { $p.Service=$Service }
        [pscustomobject]$p
    }
    if ($Choice -in 'Balanced','Unrestricted' -and $StoreClient -and $StoreClient.Peers.Count) {
        Permit 'GCenter' $StoreClient.Path TCP 443 @(Get-ExactPeers $StoreClient.Peers) $null
    }
    if ($Choice -in 'Balanced','Restricted','Emergency') {
        if (!$Gateway) { throw 'Site gateway unavailable.' }
        Permit 'SiteGateway' $Gateway TCP 443 Internet $null
        return
    }
    if ($Choice -ne 'Unrestricted') { throw 'Unknown Internet mode' }
    $projectId=0
    foreach ($project in $Projects) {
        foreach ($protocol in 'TCP','UDP') {
            Permit "Managed-$projectId-$protocol" $project.Path $protocol Any Any $null
        }
        $projectId++
    }
    $ports = 80,443
    $i=0
    foreach ($b in $Browsers) { Permit "Browser-$i" $b.Path TCP $ports Any $null; $i++ }
    foreach ($svc in 'wuauserv','DoSvc','BITS','CryptSvc') {
        Permit "Windows-$svc" $hostPath TCP $ports Any $svc
    }
    Permit 'Push' $hostPath TCP 443 Any WpnService
    foreach ($app in $Apps) {
        Permit "App-$i" $app.Path TCP 443 Any $null
        if ($app.Name -eq 'openvpn.exe') { Permit "OpenVPN-$i" $app.Path UDP 1194 Any $null }
        if ($app.Name -eq 'wireguard.exe') { Permit "WireGuard-$i" $app.Path UDP 51820 Any $null }
        $i++
    }
}

function Get-InternetPlan($Choice) {
    $Mode='Audit'
    $Preset='Strict'
    $DnsServers=$TimeServers=$UpdateServers=$PushServers=$CommunicationServers=$DevelopmentServers=$VpnServers=$VerifiedTags=@()
    $report = Get-OutboundAudit
    # A regional/domain NTP peer may be outside the small preview catalog.
    # Limit the fallback to the Windows Time service and UDP 123.
    if (!$report.Plan.Proposed.Where({ $_.Id -eq 'Time' }).Count) {
        $report.Blockers = @($report.Blockers | Where-Object { $_ -ne 'Supply reviewed time server addresses' })
        $report.Plan.Proposed = @($report.Plan.Proposed) + [pscustomobject]@{
            Id='Time-Service'; Service='W32Time'; Program=(Join-Path ([Environment]::SystemDirectory) 'svchost.exe')
            Protocol='UDP'; RemotePort=123; RemoteAddress=@('Any')
        }
    }
    $resolver = $report.Plan.Proposed | Where-Object Id -eq 'DNS-TCP'
    if ($resolver) {
        $report.Plan.Proposed = @($report.Plan.Proposed) + [pscustomobject]@{
            Id='DNS-Encrypted'; Service='Dnscache'; Program=$resolver.Program
            Protocol='TCP'; RemotePort=@('443','853'); RemoteAddress=$resolver.RemoteAddress
        }
    }
    $browsers = @(Get-MachineBrowsers)
    $apps = @()
    if ($Choice -eq 'Unrestricted') { $apps=@(Get-ReviewedPrograms) }
    if ($Choice -in 'Balanced','Restricted','Emergency') {
        if (!@($browsers | Where-Object Product -in 'Google Chrome','Microsoft Edge').Count) { throw 'Site filtering requires verified Chrome or Edge.' }
    }
    $storeClient = $null
    if ($Choice -in 'Balanced','Unrestricted') { $storeClient = Get-GCenterClient }
    # Separate discovery prevents package data entering the generic signed-app list.
    $projects = @()
    if ($Choice -eq 'Unrestricted') { $projects = @(Get-ManagedProjects) }
    $rules = @(New-InternetPermits $Choice $browsers $apps $GatewayPath $storeClient $projects)
    $report.Plan.Proposed = @($report.Plan.Proposed) + $rules
    $report.Plan.Preset = $Choice
    $report.ReviewId = Get-PolicyDigest $report.Plan
    return $report
}

function Get-ManagedProfileProjects {
    # Never use the service account's LocalAppData or take paths from an IPC request.
    $profiles='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    foreach ($profile in Get-ChildItem -LiteralPath $profiles -ErrorAction Stop) {
        if ($profile.PSChildName -notmatch '^S-1-(5-21|12-1)-[0-9-]+$') { continue }
        $homeDir=$profile.GetValue('ProfileImagePath')
        if ($homeDir -notmatch '^[A-Za-z]:\\[^:]+$') { continue }
        Get-ManagedProjects (Join-Path $homeDir 'AppData\Local\GCenter')
    }
}

function Save-ManagedSnapshot($State) {
    $payload=ConvertTo-Json $State -Depth 8 -Compress
    Set-ItemProperty -LiteralPath $stateKey -Name Snapshot -Value $payload -ErrorAction Stop
    if ((Get-ItemPropertyValue -LiteralPath $stateKey -Name Snapshot) -cne $payload) { throw 'Managed snapshot verification failed' }
}

# Upgrade an active deployment under the same mode mutex, without reapplying unrelated rules.
function Suspend-BroadWiFiDirect($State) {
    $ids=@('WiFiDirect-KM-Driver-Out-TCP','WiFiDirect-KM-Driver-Out-UDP')
    $local=@(Get-NetFirewallRule -PolicyStore PersistentStore -Direction Outbound -ErrorAction Stop |
        Where-Object { $_.Name -in $ids -and "$($_.Enabled)" -eq 'True' -and "$($_.Action)" -eq 'Allow' })
    foreach ($rule in $local) {
        $entry=Get-RuleInventory $rule
        if (!(Test-BroadWiFiDirectPermit $entry)) { continue }
        $digest=Get-PolicyDigest $entry
        if ($rule.Name -in $State.Suspended) {
            $saved=$State.Existing | Where-Object Name -eq $rule.Name
            if (!$saved -or $saved.Fingerprint -cne $digest) { throw 'Wi-Fi Direct rule changed since backup' }
        } else {
            $State.Suspended=@($State.Suspended)+@($rule.Name)
            $State.Existing=@($State.Existing)+@([pscustomobject]@{Name=$rule.Name;Fingerprint=$digest})
            Save-ManagedSnapshot $State
        }
        $rule | Disable-NetFirewallRule -ErrorAction Stop
        $remaining=@(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound -ErrorAction Stop |
            Where-Object { $_.Name -eq $rule.Name -and "$($_.Enabled)" -eq 'True' -and "$($_.Action)" -eq 'Allow' })
        if ($remaining.Count) { throw 'Wi-Fi Direct permit still active' }
    }
}

function Sync-ManagedProjects($State) {
    if (!$State -or $State.Version -ne 1 -or $State.InternetMode -ne 'Unrestricted' -or
        $State.Prefix -cnotmatch '^OwnerEgress-[a-f0-9]{32}-$') { return }
    $prefix=$State.Prefix
    $record=Get-ItemProperty -LiteralPath $stateKey -ErrorAction Stop
    if ($record.Activated -cne $prefix) { return }
    $profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
    if ($profiles.Count -ne 3 -or @($profiles | Where-Object {
        "$($_.Enabled)" -ne 'True' -or "$($_.DefaultOutboundAction)" -ne 'Block' }).Count) { return }
    $managed=$prefix+'Managed-'
    $baseNames=@($State.Expected | Where-Object { !$_.StartsWith($managed,[StringComparison]::Ordinal) })
    if (!$baseNames.Count) { return }
    $before=@(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound -ErrorAction Stop |
        Where-Object { $_.Name.StartsWith($prefix,[StringComparison]::Ordinal) } | Sort-Object Name)
    if (!$before.Count -or @($before | Where-Object { $_.Name -notin $State.Expected -or
        "$($_.Enabled)" -ne 'True' -or "$($_.Action)" -ne 'Allow' }).Count) { return }
    $inventory=@(Get-RuleInventory $before | Sort-Object Name)
    $base=@($inventory | Where-Object Name -in $baseNames)
    if ($base.Count -ne $baseNames.Count) { return }
    $baseDigest=Get-PolicyDigest $base
    if ($State.ManagedPending) {
        if ($State.ManagedPending -cne $baseDigest) { throw 'Baseline changed during project refresh' }
    } elseif ($before.Count -ne $State.Expected.Count -or (Get-PolicyDigest $inventory) -cne $record.RuleDigest) { return }
    Suspend-BroadWiFiDirect $State
    $refreshContext=@{Checked=@{};Calls=0;Needed=$false;Ready=($before.Name -contains ($managed+'Metadata'))}
    $projects=@(Get-ManagedProfileProjects | Sort-Object Path -Unique)
    $desired=@(New-InternetPermits Unrestricted @() @() '' $null $projects | Where-Object Id -like 'Managed-*')
    if ($refreshContext.Needed -and $GatewayPath) {
        try {
            $api=@(Get-GCenterPeers ([Net.Dns]::GetHostAddresses('api.github.com')) | Sort-Object -Unique)
            if ($api.Count) {
                $desired+=[pscustomobject]@{Id='Managed-Metadata';Program=$GatewayPath;Protocol='TCP';RemotePort=@(443);RemoteAddress=$api}
            }
        } catch [Net.Sockets.SocketException] { Write-Verbose 'GitHub metadata unavailable' }
    }
    $prior=@($inventory | Where-Object { $_.Name.StartsWith($managed,[StringComparison]::Ordinal) })
    $changed=$State.ManagedPending -or $prior.Count -ne $desired.Count
    foreach ($rule in $desired) {
        $match=@($prior | Where-Object Name -eq ($prefix+$rule.Id))
        if ($match.Count -ne 1 -or !(Test-EffectivePermit $rule $match[0])) { $changed=$true; break }
    }
    if (!$changed) { return }

    # Journal the union before mutating so Restore and a retry can recover a partial refresh.
    $target=@($baseNames)+@($desired | ForEach-Object { $prefix+$_.Id })
    $State.Expected=@(($State.Expected+$target) | Sort-Object -Unique)
    $State | Add-Member -NotePropertyName ManagedPending -NotePropertyValue $baseDigest -Force
    Save-ManagedSnapshot $State
    $local=@(Get-NetFirewallRule -PolicyStore PersistentStore -Direction Outbound -ErrorAction Stop |
        Where-Object { $_.Name.StartsWith($managed,[StringComparison]::Ordinal) })
    foreach ($oldRule in $local) {
        if ($oldRule.Name -cnotin $State.Expected -or "$($oldRule.Action)" -ne 'Allow') { throw 'Unexpected managed rule' }
        $oldRule | Remove-NetFirewallRule -ErrorAction Stop
    }
    foreach ($rule in $desired) { New-PolicyRule $rule $prefix }
    $after=@(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound -ErrorAction Stop |
        Where-Object { $_.Name.StartsWith($prefix,[StringComparison]::Ordinal) } | Sort-Object Name)
    if ($after.Count -ne $target.Count -or @($after | Where-Object { $_.Name -notin $target -or
        "$($_.Enabled)" -ne 'True' -or "$($_.Action)" -ne 'Allow' -or "$($_.PrimaryStatus)" -eq 'Error' }).Count) {
        throw 'Managed permit count or status mismatch'
    }
    $result=@(Get-RuleInventory $after | Sort-Object Name)
    if ((Get-PolicyDigest @($result | Where-Object Name -in $baseNames)) -cne $baseDigest) { throw 'Baseline changed during refresh' }
    foreach ($rule in $desired) {
        $match=@($result | Where-Object Name -eq ($prefix+$rule.Id))
        if ($match.Count -ne 1 -or !(Test-EffectivePermit $rule $match[0])) { throw 'Managed permit scope mismatch' }
    }
    Set-ItemProperty -LiteralPath $stateKey -Name RuleDigest -Value (Get-PolicyDigest $result) -ErrorAction Stop
    $State.Expected=$target
    $State.PSObject.Properties.Remove('ManagedPending')
    Save-ManagedSnapshot $State
}

function Invoke-InternetMode($Choice) {
    $stateKey='HKLM:\SOFTWARE\GnyidaOwnerEgress'
    $gate=[Threading.Mutex]::new($false,'Global\GnyidaOwnerEgress')
    try {
        if (!$gate.WaitOne(0)) { throw 'Another Internet settings operation is in progress.' }
        try {
            $saved=$null
            $old=(Get-ItemProperty -LiteralPath $stateKey -ErrorAction SilentlyContinue).Snapshot
            if ($Choice -eq 'RefreshManagedProjects') {
                if ($old) { Sync-ManagedProjects ($old | ConvertFrom-Json) }
                return
            }
            if ($old) {
                $saved=$old | ConvertFrom-Json
                if (!$saved.InternetMode) {
                    if ($Choice -in 'Install','Uninstall') { return }
                    throw 'Separate owner policy present. Restore it first.'
                }
                if ($Choice -eq 'Install') { return }
            }
            if ($Choice -in 'Restore','Uninstall') {
                if ($old) { Restore-OutboundState $saved }
                return
            }
            if ($Choice -eq 'Install') {
                $Choice='Unrestricted'
                if (@(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { "$($_.DefaultOutboundAction)" -eq 'Block' }).Count) {
                    throw 'Pre-existing default-deny policy. Automatic replacement refused.'
                }
            }
            $review = Get-InternetPlan $Choice
            if ($review.Blockers.Count) { throw ($review.Blockers -join '; ') }
            if ($old) {
                if ($env:SESSIONNAME -like 'RDP*' -or $PSSenderInfo) { throw 'Use the local console.' }
                Restore-OutboundState $saved -KeepDeny
                $review = Get-InternetPlan $Choice
            }
            $Mode='Apply'
            $ReplaceReviewedLocalAllows=$true
            $ReviewId=$review.ReviewId
            Invoke-OutboundTransaction $review $Choice $saved
        } finally { $gate.ReleaseMutex() }
    } finally { $gate.Dispose() }
}
