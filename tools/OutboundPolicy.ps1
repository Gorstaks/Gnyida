# Windows PowerShell 5.1 x64. No automatic installation, background policy learning or detection hook.
[CmdletBinding()]
param(
    [ValidateSet('Audit','Trial','Apply','Restore')][string]$Mode = 'Audit',
    [ValidateSet('Balanced','Strict','Isolation')][string]$Preset = 'Balanced',
    [string[]]$DnsServers = @(), [string[]]$TimeServers = @(),
    [string[]]$UpdateServers = @(), [string[]]$PushServers = @(),
    [string[]]$CommunicationServers = @(), [string[]]$DevelopmentServers = @(), [string[]]$VpnServers = @(),
    [ValidateRange(1,65535)][int]$VpnPort = 1194,
    [ValidateSet('TCP','UDP')][string]$VpnProtocol = 'UDP',
    [string]$AuditHtml,
    [string[]]$VerifiedTags = @(),
    [switch]$ReplaceReviewedLocalAllows,
    [string]$ReviewId
)
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot '..\src\Gnyida.Core\PolicyResources\OutboundAudit.ps1')

function Get-LocalProfiles {
    Get-NetFirewallProfile -PolicyStore PersistentStore | Sort-Object Name | ForEach-Object {
        [pscustomobject]@{Name=[string]$_.Name; Action=[string]$_.DefaultOutboundAction; Log=[string]$_.LogBlocked}
    }
}

function New-PolicyRule($Rule,$Prefix) {
    $id = $Prefix + $Rule.Id
    $argsMap = @{Name=$id; DisplayName=$id; Enabled='True'; Direction='Outbound'; Action='Allow'; Profile='Any'; PolicyStore='PersistentStore'}
    foreach ($attribute in @('Service','Program','PolicyAppId','Protocol','LocalPort','RemotePort','IcmpType','RemoteAddress')) {
        if ($Rule.PSObject.Properties[$attribute]) { $argsMap[$attribute]=$Rule.$attribute }
    }
    New-NetFirewallRule @argsMap | Out-Null
}

function Restore-OutboundState($State) {
    if ($State.Version -ne 1 -or $State.Prefix -notmatch '^OwnerEgress-[a-f0-9]{32}-$' -or
        $State.Profiles.Count -ne 3 -or ($State.Profiles.Name -join ',') -ne 'Domain,Private,Public') { throw 'Invalid recovery record' }
    $failures = @()
    foreach ($profile in $State.Profiles) {
        try {
            $current = Get-NetFirewallProfile -Name $profile.Name -PolicyStore PersistentStore
            $changes = @{Name=$profile.Name; PolicyStore='PersistentStore'}
            if ("$($current.DefaultOutboundAction)" -eq 'Block') { $changes.DefaultOutboundAction=$profile.Action }
            if ("$($current.LogBlocked)" -eq 'True') { $changes.LogBlocked=$profile.Log }
            if ($changes.Count -gt 2) { Set-NetFirewallProfile @changes }
        } catch { $failures += $_.Exception.Message }
    }
    $local = @(Get-NetFirewallRule -PolicyStore PersistentStore -Direction Outbound | Where-Object { "$($_.Action)" -eq 'Allow' })
    foreach ($rule in $local) {
        try {
            if ($rule.Name.StartsWith($State.Prefix,[StringComparison]::Ordinal)) {
                $rule | Remove-NetFirewallRule
            } elseif ($rule.Name -in $State.Suspended -and "$($rule.Enabled)" -eq 'False') {
                $entry = $State.Existing | Where-Object Name -eq $rule.Name
                if (!$entry -or (Get-PolicyDigest (Get-RuleInventory $rule)) -ne $entry.Fingerprint) { throw "Rule changed since backup: $($rule.Name)" }
                $rule | Enable-NetFirewallRule
            }
        } catch { $failures += $_.Exception.Message }
    }
    $remaining = @(Get-NetFirewallRule -PolicyStore PersistentStore -Direction Outbound)
    foreach ($name in $State.Suspended) {
        if (!@($remaining | Where-Object { $_.Name -eq $name -and "$($_.Enabled)" -eq 'True' }).Count) { $failures += "Permit not restored: $name" }
    }
    if (@($remaining | Where-Object { $_.Name.StartsWith($State.Prefix,[StringComparison]::Ordinal) }).Count) { $failures += 'Temporary rules remain' }
    foreach ($profile in Get-LocalProfiles) {
        $prior = $State.Profiles | Where-Object Name -eq $profile.Name
        if ($profile.Action -ne $prior.Action -or $profile.Log -ne $prior.Log) { $failures += "Profile differs from snapshot: $($profile.Name)" }
    }
    if ($failures.Count) { throw ($failures -join '; ') }
    Remove-ItemProperty -LiteralPath $stateKey -Name Snapshot
}

function Test-EffectivePermit($Expected,$Observed) {
    foreach ($key in @('Service','Program','Protocol','LocalPort','RemotePort','RemoteAddress','IcmpType','PolicyAppId')) {
        if (!$Expected.PSObject.Properties[$key]) { continue }
        $field = if ($key -eq 'PolicyAppId') { 'AppId' } else { $key }
        $wanted = @($Expected.$key | ForEach-Object { [string]$_ } | Sort-Object)
        $found = @($Observed.$field | ForEach-Object { ([string]$_) -replace ':Any$','' } | Sort-Object)
        if (($wanted -join ',') -ne ($found -join ',')) { return $false }
    }
    return $true
}

function Invoke-OutboundTransaction($Audit) {
    if (!$ReplaceReviewedLocalAllows) { throw 'Explicit acknowledgement of the local permit replacement is required.' }
    if (!$ReviewId -or $ReviewId -cne $Audit.ReviewId) { throw 'Run Audit and review the current policy first.' }
    if ($Audit.Blockers.Count) { throw ($Audit.Blockers -join '; ') }
    if ($env:SESSIONNAME -like 'RDP*' -or $PSSenderInfo) { throw 'Use the local console.' }
    if (Get-ItemProperty -LiteralPath $stateKey -Name Snapshot -ErrorAction SilentlyContinue) { throw 'Restore the previous deployment first.' }
    $prefix = 'OwnerEgress-' + [guid]::NewGuid().ToString('N') + '-'
    $local = @(Get-NetFirewallRule -PolicyStore PersistentStore -Direction Outbound | Where-Object { "$($_.Enabled)" -eq 'True' -and "$($_.Action)" -eq 'Allow' } | Sort-Object Name)
    if ($local.Count -ne $Audit.Plan.ExistingAllows.Count -or ($local.Count -and (Compare-Object @($local.Name) @($Audit.Plan.ExistingAllows.Name)))) { throw 'Active and local permit sets differ.' }
    $saved = @(Get-RuleInventory $local | ForEach-Object { [pscustomobject]@{Name=$_.Name;Fingerprint=Get-PolicyDigest $_} })
    $state = [pscustomobject]@{Version=1; Prefix=$prefix; ReviewId=$ReviewId; Profiles=@(Get-LocalProfiles)
        Existing=$saved; Suspended=@($local.Name); StartedUtc=[DateTime]::UtcNow.ToString('o'); Mode=$Mode}
    if (!(Test-Path -LiteralPath $stateKey)) { New-Item -Path $stateKey | Out-Null }
    $payload = ConvertTo-Json $state -Depth 8 -Compress
    New-ItemProperty -LiteralPath $stateKey -Name Snapshot -PropertyType String -Value $payload | Out-Null
    if ((Get-ItemPropertyValue -LiteralPath $stateKey -Name Snapshot) -cne $payload) { throw 'Recovery record verification failed' }
    $keep = $false
    try {
        # Suspend only the reviewed local allow set. Preserve all explicit blocks, inbound policy and IPsec.
        foreach ($rule in $local) { $rule | Disable-NetFirewallRule }
        $expected = @()
        foreach ($rule in $Audit.Plan.Proposed) {
            New-PolicyRule $rule $prefix
            $expected += $prefix + $rule.Id
        }
        Set-NetFirewallProfile -PolicyStore PersistentStore -Name Domain,Private,Public -DefaultOutboundAction Block -LogBlocked True
        $effective = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
        if ($effective.Count -ne 3 -or @($effective | Where-Object { "$($_.DefaultOutboundAction)" -ne 'Block' -or "$($_.Enabled)" -ne 'True' -or "$($_.LogBlocked)" -ne 'True' }).Count) {
            throw 'Effective profile verification failed'
        }
        $actual = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound | Where-Object { "$($_.Enabled)" -eq 'True' -and "$($_.Action)" -eq 'Allow' })
        if ($actual.Count -ne $expected.Count -or @($actual | Where-Object { $_.Name -notin $expected -or "$($_.PrimaryStatus)" -eq 'Error' }).Count) { throw 'Effective allow set differs from plan' }
        foreach ($permit in $Audit.Plan.Proposed) {
            $matching = @($actual | Where-Object Name -eq ($prefix + $permit.Id))
            if ($matching.Count -ne 1 -or !(Test-EffectivePermit $permit (Get-RuleInventory $matching))) {
                throw "Effective filters failed verification: $($permit.Id)"
            }
        }
        if ($Mode -eq 'Trial') {
            Write-Host 'Local trial active for 60 seconds. Keep this process open for automatic restore.'
            Start-Sleep -Seconds 60
        } else {
            Write-Host 'Owner policy applied. Run -Mode Restore to undo.'
            $keep = $true
        }
    } finally { if (!$keep) { Restore-OutboundState $state } }
}

function Write-ReviewPage($Report,[string]$Path) {
    if ([IO.Path]::GetExtension($Path) -ne '.html') { throw 'Expected an HTML output path' }
    function Escape-Text($Value) { [Net.WebUtility]::HtmlEncode([string]$Value) }
    $html = @(
        '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Gnyida outbound review</title>'
        '<style>body{margin:3rem auto;padding:0 5%;max-width:980px;color:#183748;background:#f7fafb;font:16px/1.5 Segoe UI,sans-serif}h1{font-size:2rem;margin:.5rem 0}h2{font-size:1.2rem;margin-top:2rem}small{color:#466071}details,section{background:white;border:1px solid #d6e4eb;border-radius:8px;margin:.6rem 0;padding:1rem}section{border-left:4px solid #ce7700}summary{cursor:pointer;font-weight:600}td,th{text-align:left;padding:.6rem;border-bottom:1px solid #d6e4eb}table{width:100%;font-size:14px}code{overflow-wrap:anywhere}b{color:#096952}main{overflow:auto}</style><main>'
        '<b>GNYIDA &nbsp; / &nbsp; READ-ONLY AUDIT</b><h1>Outbound access review</h1>'
        "<small>$(Escape-Text $Report.Plan.Computer) &middot; $(Escape-Text $Report.Plan.Preset) &middot; $([DateTime]::UtcNow.ToString('u'))</small>"
        '<p>Live rules unchanged. Proposed default for all three profiles: block unmatched outbound traffic.</p>'
        if ($Report.PreviewOnly) {
            '<section><strong>Audit candidates only</strong><p>Discovery cannot deploy tags or grant permissions. Enforcement requires a separate explicit review.</p>'
            foreach ($browser in $Report.BrowserEvidence) { "<p>$(Escape-Text $browser.Product) $(Escape-Text $browser.Version) &middot; $(Escape-Text $browser.Publisher) &middot; verified machine installation</p>" }
            "<p>Time: $(Escape-Text $Report.TimeSource). DNS: $(Escape-Text $Report.ResolverSource).</p></section>"
        }
        if ($Report.Blockers.Count) {
            '<section><strong>Before deployment</strong><ul>'
            foreach ($item in $Report.Blockers) { "<li>$(Escape-Text $item)</li>" }
            '</ul></section>'
        }
        "<p>No requested access for $(Escape-Text ($Report.MissingOptionalScopes -join ', ')).</p>"
        '<h2>Current TCP peers by application</h2><p>Names group the display only. They never authorize connections. Expand an application for individual owners.</p>'
        foreach ($group in $Report.PeerReview | Group-Object Process | Sort-Object Name) {
            $count = ($group.Group | Measure-Object Connections -Sum).Sum
            "<details><summary>$(Escape-Text $group.Name) &middot; $count connections</summary>"
            foreach ($row in $group.Group) {
                "<p>PID $($row.Owner) &middot; $(Escape-Text $row.Review)</p>"
                if ($row.HostedServices.Count) { "<p>Hosted services: $(Escape-Text ($row.HostedServices -join ', '))</p>" }
                "<code>$(Escape-Text ($row.Peers -join ', '))</code>"
            }
            '</details>'
        }
        foreach ($section in @('Proposed','ExistingAllows','PreservedBlocks')) {
            $rows = $Report.Plan.$section
            $label = @{Proposed='Proposed permissions';ExistingAllows='Existing allows that would be suspended';PreservedBlocks='Blocks that would remain'}[$section]
            "<details><summary>$label ($($rows.Count))</summary><table><tr><th>Rule</th><th>Identity</th><th>Transport</th><th>Destination</th></tr>"
            foreach ($row in $rows) {
                $identity = @($row.Program,$row.Service,$row.PolicyAppId,$row.AppId,$row.Package) | Where-Object { $_ -and $_ -ne 'Any' }
                if (!$identity) { $identity='See full rule filters' }
                "<tr><td>$(Escape-Text ($row.Id + $row.Label))</td><td>$(Escape-Text ($identity -join ' / '))</td><td>$(Escape-Text $row.Protocol) $(Escape-Text ($row.RemotePort -join ','))</td><td>$(Escape-Text ($row.RemoteAddress -join ', '))</td></tr>"
            }
            '</table></details>'
        }
        "<p>$(Escape-Text $Report.Limits)</p><small>Review ID <code>$(Escape-Text $Report.ReviewId)</code></small></main></html>"
    )
    $html | Set-Content -LiteralPath $Path -Encoding UTF8
}

function Invoke-OutboundTool {
    if ($Mode -eq 'Audit') {
        $report = Get-OutboundAudit
        if ($AuditHtml) { Write-ReviewPage $report $AuditHtml }
        return $report
    }
    if (![Environment]::Is64BitProcess -or !([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Requires a local 64-bit administrator console.'
    }
    $stateKey = 'HKLM:\SOFTWARE\GnyidaOwnerEgress'
    $gate = [Threading.Mutex]::new($false,'Global\GnyidaOwnerEgress')
    try {
        if (!$gate.WaitOne(0)) { throw 'Another policy operation is active' }
        try {
            if ($Mode -eq 'Restore') {
                $state = Get-ItemPropertyValue -LiteralPath $stateKey -Name Snapshot | ConvertFrom-Json
                Restore-OutboundState $state
            } else { Invoke-OutboundTransaction (Get-OutboundAudit) }
        } finally { $gate.ReleaseMutex() }
    } finally { $gate.Dispose() }
}

if ($MyInvocation.InvocationName -ne '.') { Invoke-OutboundTool }
