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
function Get-NetFirewallRule($PolicyStore,$Direction) {
    $script:rules
    if ($PolicyStore -eq 'ActiveStore' -and $script:stuck) { $script:stuck }
}
function Get-RuleInventory($Rules) { foreach ($r in $Rules) { [pscustomobject]@{Name=$r.Name;Service=$r.Service;Program=$r.Program;Protocol=$r.Protocol;LocalPort=$r.LocalPort;LocalAddress=$r.LocalAddress;RemotePort=$r.RemotePort;RemoteAddress=$r.RemoteAddress} } }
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
function Remove-ItemProperty($Name) {
    switch ($Name) {
        'Snapshot' { $script:snapshot=$null }
        'Activated' { $script:activated=$null }
        'RuleDigest' { $script:digest=$null }
        default { throw "Unexpected registry field $Name" }
    }
}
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
foreach ($choice in 'Balanced','Restricted','Emergency') {
    $permits = @(New-InternetPermits $choice @($browser) @($client) 'C:\Gateway.exe')
    Assert-Policy ($permits.Count -eq 1 -and $permits[0].Program -eq 'C:\Gateway.exe' -and $permits[0].RemoteAddress[0] -eq 'Internet' -and $permits[0].RemotePort[0] -eq 443) "$choice gateway only"
    Assert-Rejection { New-InternetPermits $choice @() @() '' } '*unavailable*'
}
& {
    $fixture=[IO.Path]::Combine([IO.Path]::GetTempPath(),[Guid]::NewGuid().ToString('N'))
    $folder=Join-Path $fixture 'Apps\DriversGet'
    $id='0123456789abcdef0123456789abcdef'
    $marker=Join-Path $folder 'current.txt'
    $exe=Join-Path $folder "$id\DriversGet.exe"
    try {
        [IO.Directory]::CreateDirectory((Split-Path $exe)) | Out-Null
        [IO.File]::WriteAllText($exe,'changed')
        [IO.File]::WriteAllLines($marker,[string[]]@($id,'0.1.2'))
        Assert-Policy (!@(Get-ManagedProjects $fixture).Count) 'Changed executable accepted'
        function Get-FileHash($LiteralPath,$Algorithm) {
            if ($LiteralPath -eq $exe) { return [pscustomobject]@{Hash='05727b868d2ed49e4181147e7f43d88016b485ffb523016d83f7adfce88bbde4'} }
            if ($LiteralPath -eq "$exe.config") { return [pscustomobject]@{Hash='734a0d0f3a57b978570b443d549d5a569de6245352f5f9ec98953a30f5a684db'} }
            throw 'Unexpected asset'
        }
        Assert-Policy (!@(Get-ManagedProjects $fixture).Count) 'Missing DriversGet configuration accepted'
        [IO.File]::WriteAllText("$exe.config",'fixture')
        $managed=@(Get-ManagedProjects $fixture)
        Assert-Policy ($managed.Count -eq 1 -and $managed[0].Path -eq $exe) 'Active DriversGet missing'
        foreach ($choice in 'Balanced','Emergency','Restricted','Unrestricted') {
            $items=@(New-InternetPermits $choice @() @() 'C:\Gateway.exe' $null $managed | Where-Object Program -eq $exe)
            if ($choice -eq 'Unrestricted') {
                Assert-Policy ($items.Count -eq 2 -and ($items.Protocol -join ',') -eq 'TCP,UDP') 'Managed project missing from default-deny permits'
            } else { Assert-Policy (!$items.Count) 'Managed project bypassed site filter' }
        }
        foreach ($bad in '..\manual',('a'*32),'bad') {
            [IO.File]::WriteAllLines($marker,[string[]]@($bad,'0.1.2'))
            Assert-Policy (!@(Get-ManagedProjects $fixture).Count) 'Stale package accepted'
        }
        [IO.File]::Delete($marker)
        Assert-Policy (!@(Get-ManagedProjects $fixture).Count) 'Manual copy accepted'
    } finally {
        foreach ($file in @($marker,$exe,"$exe.config")) { [IO.File]::Delete($file) }
        foreach ($directory in @((Split-Path $exe),$folder,(Split-Path $folder),$fixture)) {
            if ([IO.Directory]::Exists($directory)) { [IO.Directory]::Delete($directory) }
        }
    }
}
$releaseFixture=[pscustomobject]@{tag_name='v1.2.3';draft=$false;prerelease=$false;assets=@(
    [pscustomobject]@{name='DriversGet.exe';state='uploaded';digest=('sha256:'+('a'*64))},
    [pscustomobject]@{name='DriversGet.exe.config';state='uploaded';digest=('sha256:'+('b'*64))}
)}
Assert-Policy ((Convert-ProjectRelease $releaseFixture DriversGet.exe '1.2.3').Config -eq ('b'*64)) 'Valid release rejected'
Assert-Policy (!(Convert-ProjectRelease $releaseFixture DriversGet.exe '1.2.4')) 'Version mismatch accepted'
$releaseFixture.prerelease=$true
Assert-Policy (!(Convert-ProjectRelease $releaseFixture DriversGet.exe '1.2.3')) 'Preview release accepted'
$releaseFixture.prerelease=$false
$releaseFixture.assets[1].digest=$null
Assert-Policy (!(Convert-ProjectRelease $releaseFixture DriversGet.exe '1.2.3')) 'Missing config digest accepted'
$peers=@(Get-GCenterPeers ([Net.IPAddress[]]@('140.82.121.6','185.199.110.133','127.0.0.1','10.0.0.1','::1','185.199.112.1','140.82.128.1')))
Assert-Policy (($peers -join ',') -eq '140.82.121.6,185.199.110.133') 'GCenter peer boundaries'
$store=[pscustomobject]@{Path='C:\Fixture\GCenter.exe';Peers=$peers}
foreach ($choice in 'Balanced','Unrestricted','Restricted','Emergency') {
    $items=@(New-InternetPermits $choice @($browser) @($client) 'C:\Gateway.exe' $store | Where-Object Program -eq $store.Path)
    if ($choice -in 'Balanced','Unrestricted') {
        Assert-Policy ($items.Count -eq 1 -and $items[0].Protocol -eq 'TCP' -and ($items[0].RemotePort -join ',') -eq '443' -and ($items[0].RemoteAddress -join ',') -eq ($peers -join ',')) 'GCenter permit broadened'
    } else { Assert-Policy (!$items.Count) 'GCenter leaked to restricted mode' }
}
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
function Get-ManagedProfileProjects { $script:managedFixture }
$script:managedFixture=@([pscustomobject]@{Path='C:\Fixture\first\DriversGet.exe'})
Sync-ManagedProjects ($script:snapshot | ConvertFrom-Json)
Assert-Policy ($script:rules.Count -eq 5) 'Refresh missed new package'
$unchanged=$script:snapshot
$script:fail=$true
Sync-ManagedProjects ($script:snapshot | ConvertFrom-Json)
Assert-Policy ($unchanged -ceq $script:snapshot) 'Idle refresh changed policy'
$script:managedFixture[0].Path='C:\Fixture\updated\DriversGet.exe'
Assert-Rejection { Sync-ManagedProjects ($script:snapshot | ConvertFrom-Json) } '*Fixture write failure*'
Assert-Policy (($script:snapshot | ConvertFrom-Json).ManagedPending -and $script:rules.Count -eq 3) 'Interrupted update leaked old permits'
$script:fail=$false
Sync-ManagedProjects ($script:snapshot | ConvertFrom-Json)
Assert-Policy (@($script:rules | Where-Object Program -eq $script:managedFixture[0].Path).Count -eq 2) 'Refresh retry failed'
$current.ExistingAllows=@(Get-RuleInventory ($script:rules | Where-Object Action -eq Allow))
Assert-Policy ((Get-InternetStatus $current).Active) 'Refresh lost active status'
$script:managedFixture=@()
Sync-ManagedProjects ($script:snapshot | ConvertFrom-Json)
Assert-Policy ($script:rules.Count -eq 3) 'Removal left permits'
$script:managedFixture=@([pscustomobject]@{Path='C:\Fixture\updated\DriversGet.exe'})
Sync-ManagedProjects ($script:snapshot | ConvertFrom-Json)
$previous = $script:snapshot | ConvertFrom-Json
Restore-OutboundState $previous -KeepDeny
Assert-Policy ($script:profiles[0].DefaultOutboundAction -eq 'Block') 'Default opened on switch'
Invoke-OutboundTransaction $Audit Restricted $previous
Assert-Policy ($script:rules[0].Enabled -eq 'False' -and $script:rules[1].Enabled -eq 'True') 'Existing rule handling'
foreach ($choice in 'Emergency','Restricted','Balanced','Unrestricted') {
    $previous = $script:snapshot | ConvertFrom-Json
    if ($choice -eq 'Balanced') {
        $script:stuck = $script:rules[-1]
        Assert-Rejection { Restore-OutboundState $previous -KeepDeny } '*effective policy*'
        Assert-Policy ($script:snapshot -and !$script:activated -and !$script:digest) 'Failed cleanup lost recovery or retained activation'
        $script:stuck = $null
    }
    Restore-OutboundState $previous -KeepDeny
    Assert-Policy (!$script:activated -and !$script:digest -and $script:snapshot) 'Old gateway still active'
    Assert-Policy ($script:rules.Count -eq 2 -and $script:rules[0].Enabled -eq 'True' -and $script:rules[1].Action -eq 'Block') 'Old policy leaked or foreign rules changed'
    Invoke-OutboundTransaction $Audit $choice $previous
    if ($choice -ne 'Unrestricted') { Sync-ManagedProjects ($script:snapshot | ConvertFrom-Json) }
    Assert-Policy ($script:activated -ne $previous.Prefix -and $script:rules.Count -eq 3) 'Rules accumulated on mode switch'
}
# Manual Windows reset already removed all owned rules and restored profile defaults.
$script:rules = @($script:rules[0],$script:rules[1])
Set-NetFirewallProfile -Name Domain,Private,Public -DefaultOutboundAction Allow -LogBlocked False
Sync-ManagedProjects ($script:snapshot | ConvertFrom-Json)
Assert-Policy ($script:rules.Count -eq 2) 'Refresh reversed a manual reset'
Restore-OutboundState ($script:snapshot | ConvertFrom-Json)
Assert-Policy (!$script:activated -and !$script:digest) 'Stale activation after external restore'
Assert-Policy (!$script:snapshot -and $script:profiles[0].DefaultOutboundAction -eq 'Allow') 'Did not recover pre-install state'
# New and upgraded Unrestricted policies suspend just the two broad System permits.
$script:managedFixture=@()
$wifi=@(foreach ($proto in 'TCP','UDP') {
    [pscustomobject]@{Name="WiFiDirect-KM-Driver-Out-$proto";Program='System';Service='Any';Protocol=$proto;
        LocalPort=@('Any');RemotePort=@('Any');LocalAddress=@('Any');RemoteAddress=@('Any');Enabled='True';Action='Allow'}
})
$other=$wifi[0].PSObject.Copy()
$other.Name='Other-System-TCP'
Assert-Policy (!(Test-BroadWiFiDirectPermit $other)) 'Unrelated System rule targeted'
$narrow=$wifi[1].PSObject.Copy()
$narrow.RemoteAddress=@('LocalSubnet')
Assert-Policy (!(Test-BroadWiFiDirectPermit $narrow)) 'Scoped Wi-Fi Direct rule targeted'
$script:rules+=@($other)+$wifi
$Audit.Plan.ExistingAllows=@(Get-RuleInventory ($script:rules | Where-Object Action -eq Allow))
Invoke-OutboundTransaction $Audit Unrestricted
Assert-Policy (@($wifi | Where-Object Enabled -eq 'False').Count -eq 2 -and $other.Enabled -eq 'True') 'WFD suspension scope'
$state=$script:snapshot | ConvertFrom-Json
Assert-Policy ($state.Suspended.Count -eq 2) 'Missing WFD recovery data'
Restore-OutboundState $state
Assert-Policy (@($wifi | Where-Object Enabled -eq 'True').Count -eq 2) 'WFD restore failed'
$wifi[1].Enabled='False'
$script:rules=@($script:rules | Where-Object Name -ne $wifi[0].Name)
$Audit.Plan.ExistingAllows=@(Get-RuleInventory ($script:rules | Where-Object { $_.Action -eq 'Allow' -and $_.Enabled -eq 'True' }))
Invoke-OutboundTransaction $Audit Unrestricted
$script:rules+=$wifi[0]
$current.ExistingAllows=@(Get-RuleInventory ($script:rules | Where-Object { $_.Action -eq 'Allow' -and $_.Enabled -eq 'True' }))
Assert-Policy (!(Get-InternetStatus $current).Active) 'Broad System access marked active'
Sync-ManagedProjects ($script:snapshot | ConvertFrom-Json)
Assert-Policy ($wifi[0].Enabled -eq 'False') 'Existing deployment did not suspend new permit'
Restore-OutboundState ($script:snapshot | ConvertFrom-Json)
Assert-Policy ($wifi[0].Enabled -eq 'True' -and $wifi[1].Enabled -eq 'False') 'Restore changed originally disabled permit'
Write-Output 'Outbound policy fixtures passed.'
