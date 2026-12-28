param($RemoteSource, $ExpectedMarker, $ProbePassword, $AuditUser)
. "$PSScriptRoot\LiveReader.ps1"
$monitor = New-LiveReader ForwardedSignInMonitor
$subscription = 'GnyidaReaderProbe'
$marker = [guid]::NewGuid().ToString()
$xmlFile = Join-Path $env:RUNNER_TEMP 'GnyidaReaderProbe.xml'
$source = if ($RemoteSource) { $RemoteSource } else { "localhost" }
Set-Service WinRM -StartupType Manual
Start-Service WinRM
if (!(Get-ChildItem WSMan:\localhost\Listener)) {
    New-Item WSMan:\localhost\Listener -Address 'IP:127.0.0.1' -Transport HTTP -Force | Out-Null
}
wecutil qc /q
if ($LASTEXITCODE) { throw 'WEC setup failed' }
wevtutil sl ForwardedEvents /e:true
if ($LASTEXITCODE) { throw 'Cannot enable collector channel' }
if (!$RemoteSource) { New-EventLog -LogName Application -Source GnyidaLiveProbe } else { $marker = $ExpectedMarker }
@'
<Subscription xmlns="http://schemas.microsoft.com/2006/03/windows/events/subscription">
  <SubscriptionId>GnyidaReaderProbe</SubscriptionId>
  <SubscriptionType>CollectorInitiated</SubscriptionType>
  <Enabled>false</Enabled>
  <Uri>http://schemas.microsoft.com/wbem/wsman/1/windows/EventLog</Uri>
  <ConfigurationMode>Custom</ConfigurationMode>
  <Delivery Mode="Pull"><Batching><MaxItems>1</MaxItems><MaxLatencyTime>1000</MaxLatencyTime></Batching></Delivery>
  <Query><![CDATA[<QueryList><Query Id="0" Path="Application"><Select Path="Application">*[System[Provider[@Name='GnyidaLiveProbe'] and EventID=437]]</Select></Query></QueryList>]]></Query>
  <ReadExistingEvents>true</ReadExistingEvents>
  <TransportName>http</TransportName>
  <ContentFormat>Events</ContentFormat>
  <LogFile>ForwardedEvents</LogFile>
  <CredentialsType>Default</CredentialsType>
  <EventSources><EventSource Enabled="true"><Address>localhost</Address></EventSource></EventSources>
</Subscription>
'@ | Set-Content -Encoding UTF8 $xmlFile
if ($AuditUser) {
    if ($RemoteSource -or $AuditUser -notmatch "^ci[0-9a-f]{14}$") { throw "Unexpected audit fixture" }
    $filter = "*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4625] and EventData[Data[@Name='TargetUserName']='$AuditUser']]"
    $origin = Get-WinEvent -LogName Security -FilterXPath $filter -MaxEvents 1
    if (!$origin) { throw "No matching Security event at source" }
    $config = [xml](Get-Content $xmlFile -Raw)
    $config.Subscription.Query.InnerText = "<QueryList><Query Id='0' Path='Security'><Select Path='Security'>$filter</Select></Query></QueryList>"
    $config.Save($xmlFile)
}
$serviceSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-20')
$principal = $serviceSid.Translate([Security.Principal.NTAccount]).Value
$groups = @()
try {
    if (!$RemoteSource) {
        foreach ($sid in 'S-1-5-32-573','S-1-5-32-580') {
            if (!(Get-LocalGroupMember -SID $sid | Where-Object { $_.SID -eq $serviceSid })) {
                Add-LocalGroupMember -SID $sid -Member $principal
                $groups += $sid
            }
        }
        $endpoint = 'WSMan:\localhost\Plugin\Event Forwarding Plugin\Resources'
        $acl = Get-ChildItem -LiteralPath $endpoint -Recurse | Where-Object Name -eq Sddl | Select-Object -First 1
        if (!$acl) { throw 'WinRM EventLog resource security descriptor not found' }
        $original = $acl.Value
        $base = if ($original) { $original } else { (Get-Item WSMan:\localhost\Service\RootSDDL).Value }
        $descriptor = [Security.AccessControl.CommonSecurityDescriptor]::new($false,$false,$base)
        $descriptor.DiscretionaryAcl.AddAccess([Security.AccessControl.AccessControlType]::Allow,$serviceSid,268435456,
            [Security.AccessControl.InheritanceFlags]::None,[Security.AccessControl.PropagationFlags]::None)
        Set-Item -LiteralPath $acl.PSPath -Value $descriptor.GetSddlForm('All') -Force
        Stop-Service Wecsvc
        Restart-Service WinRM -Force
    } else {
        $config = [xml](Get-Content $xmlFile -Raw)
        $config.Subscription.EventSources.EventSource.Address = $source
        $config.Save($xmlFile)
    }
    Start-Service Wecsvc
    wecutil cs $xmlFile
    if ($LASTEXITCODE) { throw 'Subscription creation failed' }
    if ($RemoteSource) {
        wecutil ss $subscription /tp:5985 /ct:Negotiate
        if ($LASTEXITCODE) { throw "Cannot set remote WinRM transport" }
        wecutil ss $subscription /esa:$source /un:gnyidasource\EventProbe /up:$ProbePassword
        if ($LASTEXITCODE) { throw "Source credentials rejected" }
    }
    wecutil ss $subscription /e:true
    if ($LASTEXITCODE) { throw 'Cannot configure event source' }
    if (!$RemoteSource) { Write-EventLog -LogName Application -Source GnyidaLiveProbe -EventId 437 -EntryType Information -Message $marker }
    $initial = Invoke-LiveRead $monitor
    if ($initial.Scope -like 'Standby*') { throw 'Collector channel was not read' }
    $delivered = $false
    for ($i=0; $i -lt 24; $i++) {
        Start-Sleep 3
        if ($AuditUser) {
            $copy = Get-WinEvent -LogName ForwardedEvents -FilterXPath $filter -MaxEvents 1 -ErrorAction SilentlyContinue
            if ($copy -and $copy.MachineName -eq $origin.MachineName -and $copy.TimeCreated -eq $origin.TimeCreated) {
                $delivered = $true
                break
            }
            if ($i -eq 3) { wecutil gr $subscription }
            continue
        }
        $events = Get-WinEvent -FilterHashtable @{LogName='ForwardedEvents';Id=437} -MaxEvents 10 -ErrorAction SilentlyContinue
        if ($events | Where-Object { $_.ProviderName -eq 'GnyidaLiveProbe' -and (!$RemoteSource -or $_.MachineName -eq "gnyidasource") -and $_.ToXml().Contains($marker) }) { $delivered = $true; break }
        if ($i -eq 3) {
            wecutil gr $subscription
            if ($RemoteSource) {
                wecutil gs $subscription
                netstat -an | Select-String -SimpleMatch $source
            }
        }
    }
    wecutil gr $subscription
    if (!$delivered) {
        Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-WinRM/Operational';Level=@(2,3)} -MaxEvents 5 -ErrorAction SilentlyContinue |
            ForEach-Object { Write-Host "WinRM event $($_.Id): $($_.Message)" }
        throw 'Live marker did not reach ForwardedEvents'
    }
    if (!$AuditUser) { Write-Host "Unique marker delivered by Windows Event Collector" }
    $result = Invoke-LiveRead $monitor
    if ($result.Scope -notlike 'Reviewed*') { throw 'Delivered marker but runtime status was not healthy' }
    if ($result.Events.Count) { throw 'An unrelated event produced an alert' }
    if ($AuditUser) {
        if ($result.Scope -notlike "Reviewed 1 forwarded Security record(s)*4625: 1, 4771: 0*0 eligible*") { throw "Unexpected audit count or loopback classification" }
        Write-Host "Live Security 4625 delivered, identified and excluded from remote alerts"
        return
    }
    wecutil ss $subscription /esa:$source /ese:false
    if ($LASTEXITCODE) { throw 'Cannot disable test source' }
    Start-Sleep 3
    $gap = Invoke-LiveRead $monitor
    if ($gap.Scope -notlike 'Limited:*') { throw 'Disabled source was reported healthy' }
    wecutil ss $subscription /esa:$source /ese:true
    if ($LASTEXITCODE) { throw 'Cannot enable test source' }
    Stop-Service Wecsvc
    $stopped = Invoke-LiveRead $monitor
    if ($stopped.Events.RuleName -notcontains 'Event collector stopped') { throw 'Missing stopped collector warning' }
    Start-Service Wecsvc
    for ($i=0; $i -lt 12; $i++) {
        Start-Sleep 3
        $resumed = Invoke-LiveRead $monitor
        if ($resumed.Scope -like 'Reviewed*') { break }
    }
    if ($resumed.Scope -notlike 'Reviewed*') { throw 'Collector did not recover' }
}
finally {
    Start-Service Wecsvc
    wecutil ds $subscription
    if (!$RemoteSource -and $acl) { Set-Item -LiteralPath $acl.PSPath -Value $original -Force }
    foreach ($sid in $groups) { Remove-LocalGroupMember -SID $sid -Member $principal }
    $monitor.Dispose()
}
