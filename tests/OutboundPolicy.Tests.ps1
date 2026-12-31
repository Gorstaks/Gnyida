# Run in a fresh PowerShell process. No native firewall or registry writes.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '..\tools\OutboundPolicy.ps1')
function Assert-Policy($Check,$Description) { if (!$Check) { throw $Description } }
function Assert-Rejection([scriptblock]$Operation,$Pattern) {
    try { & $Operation } catch { if ($_.Exception.Message -like $Pattern) { return }; throw }
    throw "Expected rejection: $Pattern"
}
foreach ($invalid in 'Any','*','10.0.0.0/8','::','0.0.0.0','1.2.3.4,8.8.8.8','example.com') {
    Assert-Rejection { Get-ExactPeers @($invalid) } '*exact IP*'
}
Assert-Policy (@(Get-TimeCandidates 'NTP' 'time.windows.com,0x9' @('20.101.57.9','192.0.2.1')).Count -eq 1) 'Unreviewed DNS data'
Assert-Policy (@(Get-TimeCandidates 'NT5DS' 'time.windows.com' @('20.101.57.9')).Count -eq 0) 'Domain time override'
Assert-Policy (@(Get-TimeCandidates 'NTP' 'time.windows.com.invalid' @('20.101.57.9')).Count -eq 0) 'Time suffix spoof'
Assert-Policy (@(Get-TimeCandidates 'NTP' 'time.windows.com' @('192.0.2.1')).Count -eq 0) 'Unrecognized NTP address'
$DnsServers=@('192.0.2.1','2001:db8::1')
$TimeServers=@('192.0.2.2')
$UpdateServers=@('192.0.2.3')
$CommunicationServers=@('2001:db8::5')
$plan = @(New-OutboundPlan)
$chat = $plan | Where-Object Id -eq Communication
Assert-Policy ($chat.PolicyAppId -eq 'Gnyida.Communication' -and $chat.RemotePort -eq 443 -and $chat.RemoteAddress[0] -eq '2001:db8::5') 'Communication scope'
Assert-Policy (@($plan | Where-Object Service -eq 'Dnscache').Count -eq 2) 'DNS TCP/UDP'
Assert-Policy (@($plan | Where-Object PolicyAppId -eq 'Gnyida.Browser').Count -eq 1) 'Balanced browser'
Assert-Policy (!@($plan | Where-Object Service -in 'WpnService','DiagTrack','RemoteRegistry','Winmgmt').Count) 'No optional service grant'
Assert-Policy (!@($plan | Where-Object { $_.Program -like '*svchost.exe' -and !$_.Service }).Count) 'Unscoped host'
Assert-Policy (!@($plan | Where-Object { $_.Service -eq 'DoSvc' -and $_.RemoteAddress -contains 'Any' }).Count) 'Delivery scope'
$Preset='Strict'
Assert-Policy (!@(New-OutboundPlan | Where-Object PolicyAppId -eq 'Gnyida.Browser').Count) 'Strict browser'
$Preset='Isolation'
Assert-Policy (@(New-OutboundPlan).Count -eq 0) 'Isolation'
$one = $plan | Where-Object Id -eq 'DNS-TCP'
$copy = $one | ConvertTo-Json | ConvertFrom-Json
Assert-Policy (Test-EffectivePermit $one $copy) 'Scope must match'
$copy.RemoteAddress='Any'
Assert-Policy (!(Test-EffectivePermit $one $copy)) 'Scope widened'
Assert-Policy ((Get-PolicyDigest $one) -ne (Get-PolicyDigest $copy)) 'Digest ignores scope'

# In-memory policy and journal. Exercise the actual transaction and recovery functions.
function Write-Host { }
$stateKey='fixture'
$script:snapshot=$null
$script:rules=@([pscustomobject]@{Name='Previous';Enabled='True';Action='Allow';Service='Existing'},
    [pscustomobject]@{Name='Deny';Enabled='True';Action='Block'})
$script:profiles=@('Domain','Private','Public') | ForEach-Object {
    [pscustomobject]@{Name=$_;Enabled='True';DefaultOutboundAction='Allow';LogBlocked='False'}
}
function Get-NetFirewallRule($PolicyStore,$Direction) { $script:rules }
function Get-RuleInventory($Rules) { foreach ($r in $Rules) { [pscustomobject]@{Name=$r.Name;Service=$r.Service;Program=$r.Program;Protocol=$r.Protocol;RemotePort=$r.RemotePort;RemoteAddress=$r.RemoteAddress} } }
function Get-NetFirewallProfile($Name,$PolicyStore) { $script:profiles | Where-Object { !$Name -or $_.Name -in $Name } }
function Set-NetFirewallProfile($Name,$PolicyStore,$DefaultOutboundAction,$LogBlocked) {
    foreach ($p in $script:profiles) { if ($p.Name -in $Name) {
        if ($DefaultOutboundAction) { $p.DefaultOutboundAction=$DefaultOutboundAction }
        if ($LogBlocked) { $p.LogBlocked=$LogBlocked }
    }}
}
function Disable-NetFirewallRule { process { $_.Enabled='False' } }
function Enable-NetFirewallRule { process { $_.Enabled='True' } }
function Remove-NetFirewallRule { process { $id=$_.Name; $script:rules=@($script:rules | Where-Object Name -ne $id) } }
function New-NetFirewallRule {
    if ($script:fail) { throw 'Fixture write failure' }
    $script:rules += [pscustomobject]$argsMap
}
function Test-Path { $true }
function Get-ItemProperty { $script:snapshot }
function New-ItemProperty($Value) { $script:snapshot=$Value }
function Get-ItemPropertyValue { $script:snapshot }
function Remove-ItemProperty { $script:snapshot=$null }
function Start-Sleep { Assert-Policy ($script:profiles[0].DefaultOutboundAction -eq 'Block') 'Trial missing default deny' }
$Mode='Trial'
$Audit=[pscustomobject]@{ReviewId='Reviewed';Blockers=@();Plan=[pscustomobject]@{ExistingAllows=@($script:rules[0]);Proposed=@($one)}}
Assert-Rejection { Invoke-OutboundTransaction $Audit } '*acknowledgement*'
$ReplaceReviewedLocalAllows=$true
Assert-Rejection { Invoke-OutboundTransaction $Audit } '*review the current*'
$ReviewId='Reviewed'
$Audit.Blockers=@('Missing identity')
Assert-Rejection { Invoke-OutboundTransaction $Audit } '*Missing identity*'
$Audit.Blockers=@()
$script:fail=$true
Assert-Rejection { Invoke-OutboundTransaction $Audit } '*Fixture write failure*'
Assert-Policy (!$script:snapshot -and $script:rules[0].Enabled -eq 'True') 'Partial failure recovery'
$script:fail=$false
Invoke-OutboundTransaction $Audit
Assert-Policy (!$script:snapshot -and $script:rules.Count -eq 2 -and $script:rules[1].Enabled -eq 'True') 'Trial recovery'
$Mode='Apply'
Invoke-OutboundTransaction $Audit
Assert-Policy ($script:snapshot -and $script:rules[0].Enabled -eq 'False') 'Missing durable state'
Restore-OutboundState ($script:snapshot | ConvertFrom-Json)
Assert-Policy (!$script:snapshot -and $script:profiles[2].DefaultOutboundAction -eq 'Allow') 'Restore failed'

. (Join-Path $PSScriptRoot '..\src\Gnyida.Core\PolicyResources\InternetPolicy.ps1')
$browser = [pscustomobject]@{Path='C:\Program Files\Chrome\chrome.exe'}
$client = [pscustomobject]@{Path='C:\Program Files\Example\ChatGPT.exe';Name='ChatGPT.exe'}
$balanced = @(New-InternetPermits Balanced @($browser) @($client) '' @())
$restricted = @(New-InternetPermits Restricted @($browser) @($client) '' @())
$emergency = @(New-InternetPermits Emergency @($browser) @($client) 'C:\Gateway.exe' @('192.0.2.1'))
Assert-Policy (@($balanced | Where-Object Program -eq $client.Path).Count -eq 1) 'Balanced app scope'
Assert-Policy (@($balanced | Where-Object Service -eq 'WpnService').Count -eq 1) 'Push scope'
Assert-Policy (!@($restricted | Where-Object { $_.Program -eq $client.Path -or $_.RemotePort -contains 80 }).Count) 'Restricted web scope'
Assert-Policy ($emergency.Count -eq 1 -and $emergency[0].Program -eq 'C:\Gateway.exe' -and $emergency[0].RemoteAddress[0] -eq '192.0.2.1') 'Emergency fallback'
Assert-Rejection { New-InternetPermits Emergency @() @() 'C:\Gateway.exe' @() } '*unavailable*'
function Set-ItemProperty($LiteralPath,$Name,$Value) {
    if ($Name -eq 'Activated') { $script:activated=$Value }
    if ($Name -eq 'RuleDigest') { $script:digest=$Value }
    if ($Name -eq 'Snapshot') { $script:snapshot=$Value }
}
function Get-ItemProperty { if ($script:snapshot) { [pscustomobject]@{Snapshot=$script:snapshot;Activated=$script:activated;RuleDigest=$script:digest} } }
Invoke-OutboundTransaction $Audit Unrestricted
Assert-Policy ($script:rules[0].Enabled -eq 'True' -and $script:profiles[0].DefaultOutboundAction -eq 'Block') 'Default did not preserve existing permits'
$current = [pscustomobject]@{Profiles=$script:profiles;ExistingAllows=@(Get-RuleInventory ($script:rules | Where-Object Action -eq Allow))}
Assert-Policy ((Get-InternetStatus $current).Active) 'Installed readback'
$previous = $script:snapshot | ConvertFrom-Json
Restore-OutboundState $previous -KeepDeny
Assert-Policy ($script:profiles[0].DefaultOutboundAction -eq 'Block') 'Default opened on switch'
Invoke-OutboundTransaction $Audit Restricted $previous
Assert-Policy ($script:rules[0].Enabled -eq 'False' -and $script:rules[1].Enabled -eq 'True') 'Existing rule handling'
Restore-OutboundState ($script:snapshot | ConvertFrom-Json)
Assert-Policy (!$script:snapshot -and $script:profiles[0].DefaultOutboundAction -eq 'Allow') 'Did not recover pre-install state'
Write-Output 'Outbound policy fixtures passed.'
