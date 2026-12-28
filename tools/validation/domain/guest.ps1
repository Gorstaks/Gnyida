# Installed only by the disposable guest answer file.
$ErrorActionPreference = 'Stop'
$node = $env:COMPUTERNAME
if ($node -notin 'DC1','SOURCE1','COLLECT1' -or !(Get-Volume -FileSystemLabel GNYLAB)) { throw 'Wrong guest' }
$port = [IO.Ports.SerialPort]::new('COM1',115200)
$port.Open()
function Report($line) { $port.WriteLine("$node $line") }
function Wait-Probe($name, [scriptblock]$probe) {
    Report "Waiting for $name"
    for ($i=0; $i -lt 100; $i++) {
        try { if (& $probe) { return } } catch { if ($i -eq 40) { Report $_.Exception.GetType().Name } }
        Start-Sleep 5
    }
    throw "Timeout waiting for $name"
}
try {
    Report 'Started'
    $domain = 'gnyida.test'
    $dc = '192.168.56.11'
    $source = 'source1.gnyida.test'
    $secret = ConvertTo-SecureString 'LABPASS' -AsPlainText -Force
    if (!(Test-Path C:\joined)) {
        $adapter = Get-NetAdapter | Where-Object Status -eq Up | Select-Object -First 1
        if (!$adapter) { throw 'No working NIC' }
        $ip = @{DC1=$dc;SOURCE1='192.168.56.12';COLLECT1='192.168.56.13'}[$node]
        New-NetIPAddress -InterfaceIndex $adapter.ifIndex -IPAddress $ip -PrefixLength 24 | Out-Null
        Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses $dc
        if ($node -eq 'DC1') {
            Report 'Installing AD DS'
            Install-WindowsFeature AD-Domain-Services -IncludeManagementTools | Out-Null
            Install-ADDSForest -DomainName $domain -DomainNetbiosName GNYIDA -InstallDns -SafeModeAdministratorPassword $secret -Force -NoRebootOnCompletion
            Report 'Forest created'
        } else {
            if ($node -eq 'SOURCE1') { Install-WindowsFeature Web-Server,Web-Ftp-Service,Web-Scripting-Tools | Out-Null }
            Wait-Probe 'AD DNS' { Resolve-DnsName _ldap._tcp.dc._msdcs.gnyida.test -Type SRV -Server $dc -DnsOnly -QuickTimeout }
            $cred = [pscredential]::new('GNYIDA\Administrator',$secret)
            Wait-Probe 'domain join' { (Add-Computer -DomainName $domain -Credential $cred -PassThru -Force).HasSucceeded }
            Report 'Domain joined'
        }
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -File C:\guest.ps1'
        Register-ScheduledTask -TaskName Validate -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -User SYSTEM -RunLevel Highest | Out-Null
        New-Item C:\joined -ItemType File | Out-Null
        Restart-Computer -Force
        return
    }
    if ($node -eq 'DC1') {
        Wait-Probe 'directory service' { Get-ADDomain }
    } else {
        Wait-Probe 'secure channel' { Test-ComputerSecureChannel }
        Report 'Domain secure channel verified'
    }
    if ($node -ne 'COLLECT1') {
        Wait-Probe 'collector identity' { ([Security.Principal.NTAccount]::new('GNYIDA\COLLECT1$')).Translate([Security.Principal.SecurityIdentifier]) }
        $sid = ([Security.Principal.NTAccount]::new('GNYIDA\COLLECT1$')).Translate([Security.Principal.SecurityIdentifier])
        foreach ($group in 'Event Log Readers','Remote Management Users') {
            if ($node -eq 'DC1') { Add-ADGroupMember -Identity $group -Members (Get-ADComputer COLLECT1) }
            else { Add-LocalGroupMember -Group $group -Member 'GNYIDA\COLLECT1$' }
        }
        # Explicit Security-channel read access, confined to these two disposable source VMs.
        $channel = [Diagnostics.Eventing.Reader.EventLogConfiguration]::new('Security')
        try {
            $sd = [Security.AccessControl.CommonSecurityDescriptor]::new($false,$false,$channel.SecurityDescriptor)
            foreach ($readerSid in $sid,([Security.Principal.SecurityIdentifier]::new('S-1-5-20'))) {
                $sd.DiscretionaryAcl.AddAccess('Allow',$readerSid,1,'None','None')
            }
            $channel.SecurityDescriptor = $sd.GetSddlForm('All')
            $channel.SaveChanges()
        } finally { $channel.Dispose() }
        Report 'Security read permissions applied'
        Start-Service WinRM
        $acl = Get-ChildItem -LiteralPath 'WSMan:\localhost\Plugin\Event Forwarding Plugin\Resources' -Recurse | Where-Object Name -eq Sddl | Select-Object -First 1
        $base = if ($acl.Value) { $acl.Value } else { (Get-Item WSMan:\localhost\Service\RootSDDL).Value }
        $descriptor = [Security.AccessControl.CommonSecurityDescriptor]::new($false,$false,$base)
        $descriptor.DiscretionaryAcl.AddAccess('Allow',$sid,268435456,'None','None')
        Set-Item -LiteralPath $acl.PSPath -Value $descriptor.GetSddlForm('All') -Force
        Restart-Service WinRM -Force
        New-NetFirewallRule -DisplayName Collector -Direction Inbound -LocalPort 5985 -RemoteAddress 192.168.56.13 -Protocol TCP -Action Allow | Out-Null
        if ($node -eq 'DC1') {
            auditpol /set /subcategory:"Kerberos Authentication Service" /failure:enable
            if ($LASTEXITCODE) { throw 'Kerberos audit setup failed' }
            # Create an unprivileged, disposable fixture only in this freshly minted forest.
            New-ADUser -Name GnyidaAudit -SamAccountName GnyidaAudit -AccountPassword (ConvertTo-SecureString ([guid]::NewGuid().ToString()+'Aa!9') -AsPlainText -Force) -Enabled $true
            Report 'Audit fixture ready'
            Wait-Probe 'Kerberos audit' {
                Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4771] and EventData[Data[@Name='TargetUserName']='GnyidaAudit']]" -MaxEvents 1
            }
            $ticket = Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4771] and EventData[Data[@Name='TargetUserName']='GnyidaAudit']]" -MaxEvents 1
            Report "Source 4771 $($ticket.TimeCreated.ToUniversalTime().Ticks)"
            return
        }
        auditpol /set /subcategory:"Logon" /failure:enable
        if ($LASTEXITCODE) { throw 'Audit setup failed' }
        Report (auditpol /get /subcategory:"Logon" | Out-String)
        Start-Sleep 5
        Import-Module WebAdministration
        New-WebFtpSite -Name Probe -Id 438 -PhysicalPath C:\inetpub\wwwroot -IPAddress 127.0.0.1 -Port 18438 | Out-Null
        & "$env:windir\System32\inetsrv\appcmd.exe" set site Probe /ftpServer.security.authentication.basicAuthentication.enabled:true /ftpServer.security.ssl.controlChannelPolicy:SslAllow /ftpServer.security.ssl.dataChannelPolicy:SslAllow
        if ($LASTEXITCODE) { throw 'FTP fixture configuration failed' }
        Start-Service FTPSVC
        $request = [Net.FtpWebRequest]::Create('ftp://127.0.0.1:18438/')
        $request.Proxy = $null
        $request.Timeout = 10000
        $request.Method = [Net.WebRequestMethods+Ftp]::ListDirectory
        $request.Credentials = [Net.NetworkCredential]::new('SOURCE1\GnyidaLabProbe','invalid-fixture')
        try { $request.GetResponse().Dispose(); throw 'Unexpected FTP access' }
        catch [Net.WebException] {
            if ([int]$_.Exception.Response.StatusCode -ne 530) { throw }
            $_.Exception.Response.Dispose()
        }
        Stop-Service FTPSVC
        for ($i=0; $i -lt 15; $i++) {
            Start-Sleep 2
            $event = Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4625] and EventData[Data[@Name='TargetUserName']='GnyidaLabProbe']]" -MaxEvents 1 -ErrorAction SilentlyContinue
            if ($event) { break }
        }
        if (!$event) {
            $recent = Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625} -MaxEvents 4 -ErrorAction SilentlyContinue
            foreach ($r in $recent) {
                ([xml]$r.ToXml()).Event.EventData.Data | Where-Object Name -in 'TargetUserName','LogonType','Status','SubStatus' | ForEach-Object { Report "$($_.Name) $($_.InnerText)" }
            }
            throw 'No source audit event'
        }
        Report "Source 4625 $($event.TimeCreated.ToUniversalTime().Ticks)"
        Wait-Probe 'lab audit account' { ([Security.Principal.NTAccount]::new('GNYIDA\GnyidaAudit')).Translate([Security.Principal.SecurityIdentifier]) }
        # A single rejected request from the disposable member. No real identity or password.
        $fixture = [pscredential]::new('GNYIDA\GnyidaAudit',(ConvertTo-SecureString 'invalid-fixture' -AsPlainText -Force))
        try { Test-WSMan dc1.gnyida.test -Authentication Kerberos -Credential $fixture | Out-Null }
        catch { Report 'Kerberos fixture rejected' }
        return
    }
    Wait-Probe 'source WinRM' { Test-WSMan $source -Authentication Kerberos }
    Wait-Probe 'DC WinRM' { Test-WSMan dc1.gnyida.test -Authentication Kerberos }
    Start-Sleep 35
    wecutil qc /q
    wevtutil sl ForwardedEvents /e:true
    Start-Service Wecsvc
    @'
<Subscription xmlns="http://schemas.microsoft.com/2006/03/windows/events/subscription">
  <SubscriptionId>Lab</SubscriptionId><SubscriptionType>CollectorInitiated</SubscriptionType>
  <Enabled>false</Enabled><Uri>http://schemas.microsoft.com/wbem/wsman/1/windows/EventLog</Uri>
  <ConfigurationMode>Custom</ConfigurationMode>
  <Delivery Mode="Pull"><Batching><MaxItems>1</MaxItems><MaxLatencyTime>1000</MaxLatencyTime></Batching></Delivery>
  <Query><![CDATA[<QueryList><Query Id="0" Path="Security"><Select Path="Security">*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and (EventID=4625 or EventID=4771)] and EventData[Data[@Name='TargetUserName']='GnyidaLabProbe' or Data[@Name='TargetUserName']='GnyidaAudit']]</Select></Query></QueryList>]]></Query>
  <ReadExistingEvents>true</ReadExistingEvents><TransportName>http</TransportName>
  <ContentFormat>Events</ContentFormat><LogFile>ForwardedEvents</LogFile>
  <CredentialsType>Default</CredentialsType>
  <EventSources><EventSource Enabled="true"><Address>source1.gnyida.test</Address></EventSource><EventSource Enabled="true"><Address>dc1.gnyida.test</Address></EventSource></EventSources>
</Subscription>
'@ | Set-Content C:\lab.xml -Encoding UTF8
    wecutil cs C:\lab.xml
    if ($LASTEXITCODE) { throw 'Subscription create failed' }
    wecutil ss Lab /tp:5985 /ct:LocalMachine /e:true
    if ($LASTEXITCODE) { throw 'Subscription enable failed' }
    for ($i=0; $i -lt 45; $i++) {
        Start-Sleep 4
        $copy = Get-WinEvent -LogName ForwardedEvents -FilterXPath "*[System[EventID=4625] and EventData[Data[@Name='TargetUserName']='GnyidaLabProbe']]" -MaxEvents 1 -ErrorAction SilentlyContinue
        $ticket = Get-WinEvent -LogName ForwardedEvents -FilterXPath "*[System[EventID=4771] and EventData[Data[@Name='TargetUserName']='GnyidaAudit']]" -MaxEvents 1 -ErrorAction SilentlyContinue
        if ($copy -and $copy.MachineName -eq $source -and $ticket -and $ticket.MachineName -eq 'dc1.gnyida.test') { break }
        if ($i % 6 -eq 5) { Report (wecutil gr Lab | Out-String); wecutil rs Lab }
    }
    if (!$copy -or $copy.MachineName -ne $source) { throw 'Missing remote audit record' }
    Report "Forwarded 4625 $($copy.TimeCreated.ToUniversalTime().Ticks)"
    if (!$ticket -or $ticket.MachineName -ne 'dc1.gnyida.test') { throw 'Missing Kerberos record' }
    Report "Forwarded 4771 $($ticket.TimeCreated.ToUniversalTime().Ticks)"
    $drive = (Get-Volume -FileSystemLabel GNYLAB).DriveLetter
    $before = Get-MpComputerStatus
    Report "Defender initial signatures $($before.AntivirusSignatureVersion)"
    $update = Start-Process -FilePath ($drive + ':\reader\mpam-fe.exe') -ArgumentList '-q' -Wait -PassThru
    $after = Get-MpComputerStatus
    Report "Defender signatures $($after.AntivirusSignatureVersion), update exit $($update.ExitCode)"
    if (!$after.RealTimeProtectionEnabled -or !$after.AntivirusEnabled -or $update.ExitCode -ne 0) { throw 'Collector protection check failed' }
    Start-MpScan -ScanType CustomScan -ScanPath ($drive + ':\reader\Gnyida.Core.dll')
    if (Get-MpThreatDetection | Where-Object { $_.Resources -match 'Gnyida.Core.dll' }) { throw 'Reader flagged by Defender' }
    $assembly = [Reflection.Assembly]::LoadFrom($drive + ':\reader\Gnyida.Core.dll')
    $type = $assembly.GetType('Gnyida.Core.ForwardedSignInMonitor',$true)
    $monitor = [Activator]::CreateInstance($type,[object[]]@($null,$null))
    $flags = [Reflection.BindingFlags]'NonPublic,Instance'
    $events = $type.GetMethod('Read',$flags).Invoke($monitor,[object[]]@([datetime]::UtcNow,[Threading.CancellationToken]::None))
    $scope = $type.BaseType.GetProperty('Scope',$flags).GetValue($monitor)
    Report $scope
    if ($scope -notmatch '4625: 1, 4771: [1-9]\d*\). [1-9]\d* eligible failures from 1 computer' -or $events.Count) { throw 'Unexpected classification' }
    Report 'LAB PASSED'
} catch {
    $failure = $_
    Get-MpThreat -ErrorAction SilentlyContinue | ForEach-Object { Report "Defender finding $($_.ThreatName)" }
    Report "LAB FAILED line $($failure.InvocationInfo.ScriptLineNumber) $($failure.Exception.Message)"
} finally { $port.Close() }
