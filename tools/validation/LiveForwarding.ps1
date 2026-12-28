. "$PSScriptRoot\LiveReader.ps1"
$monitor = New-LiveReader ForwardedSignInMonitor
$subscription = 'GnyidaLoopback'
$marker = [guid]::NewGuid().ToString()
$xmlFile = Join-Path $env:RUNNER_TEMP 'GnyidaLoopback.xml'
# The only source is this runner. No remote hosts, wildcard trust or credentials.
Set-Service WinRM -StartupType Manual
Start-Service WinRM
if (!(Get-ChildItem WSMan:\localhost\Listener)) {
    New-Item WSMan:\localhost\Listener -Address 'IP:127.0.0.1' -Transport HTTP -Force | Out-Null
}
wecutil qc /q
if ($LASTEXITCODE) { throw 'WEC setup failed' }
wevtutil sl ForwardedEvents /e:true
if ($LASTEXITCODE) { throw 'Cannot enable collector channel' }
New-EventLog -LogName Application -Source GnyidaLiveProbe
@'
<Subscription xmlns="http://schemas.microsoft.com/2006/03/windows/events/subscription">
  <SubscriptionId>GnyidaLoopback</SubscriptionId>
  <SubscriptionType>CollectorInitiated</SubscriptionType>
  <Enabled>true</Enabled>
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
try {
    wecutil cs $xmlFile
    if ($LASTEXITCODE) { throw 'Subscription creation failed' }
    Write-EventLog -LogName Application -Source GnyidaLiveProbe -EventId 437 -EntryType Information -Message $marker
    $initial = Invoke-LiveRead $monitor
    if ($initial.Scope -notlike 'Reviewed*') { throw 'Collector channel was not read' }
    $delivered = $false
    for ($i=0; $i -lt 24; $i++) {
        Start-Sleep 3
        $events = Get-WinEvent -FilterHashtable @{LogName='ForwardedEvents';Id=437} -MaxEvents 10 -ErrorAction SilentlyContinue
        if ($events | Where-Object { $_.ProviderName -eq 'GnyidaLiveProbe' -and $_.ToXml().Contains($marker) }) { $delivered = $true; break }
        if ($i -eq 3) { wecutil gr $subscription }
    }
    wecutil gr $subscription
    if (!$delivered) { throw 'Live marker did not reach ForwardedEvents' }
    Write-Host 'Unique marker delivered by Windows Event Collector'
    $result = Invoke-LiveRead $monitor
    if ($result.Events.Count) { throw 'An unrelated event produced an alert' }
    Stop-Service Wecsvc
    $stopped = Invoke-LiveRead $monitor
    if ($stopped.Events.RuleName -notcontains 'Event collector stopped') { throw 'Missing stopped collector warning' }
    Start-Service Wecsvc
    $resumed = Invoke-LiveRead $monitor
    if ($resumed.Scope -notlike 'Reviewed*') { throw 'Collector did not recover' }
}
finally {
    Start-Service Wecsvc
    wecutil ds $subscription
    $monitor.Dispose()
}
