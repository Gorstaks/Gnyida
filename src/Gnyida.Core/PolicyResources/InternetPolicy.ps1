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

function New-InternetPermits($Choice,$Browsers,$Apps,$Gateway) {
    $hostPath = Join-Path ([Environment]::SystemDirectory) 'svchost.exe'
    function Permit($Id,$Program,$Protocol,$Ports,$Peers,$Service) {
        $p = [ordered]@{Id=$Id;Program=$Program;Protocol=$Protocol;RemotePort=@($Ports);RemoteAddress=@($Peers)}
        if ($Service) { $p.Service=$Service }
        [pscustomobject]$p
    }
    if ($Choice -in 'Balanced','Restricted','Emergency') {
        if (!$Gateway) { throw 'Site gateway unavailable.' }
        Permit 'SiteGateway' $Gateway TCP 443 Internet $null
        return
    }
    if ($Choice -ne 'Unrestricted') { throw 'Unknown Internet mode' }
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
    $rules = @(New-InternetPermits $Choice $browsers $apps $GatewayPath)
    $report.Plan.Proposed = @($report.Plan.Proposed) + $rules
    $report.Plan.Preset = $Choice
    $report.ReviewId = Get-PolicyDigest $report.Plan
    return $report
}

function Invoke-InternetMode($Choice) {
    $stateKey='HKLM:\SOFTWARE\GnyidaOwnerEgress'
    $gate=[Threading.Mutex]::new($false,'Global\GnyidaOwnerEgress')
    try {
        if (!$gate.WaitOne(0)) { throw 'Another Internet settings operation is in progress.' }
        try {
            $saved=$null
            $old=(Get-ItemProperty -LiteralPath $stateKey -ErrorAction SilentlyContinue).Snapshot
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
