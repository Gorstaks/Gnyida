# Read-only transport check. The lab supplies its own harmless 4625 fixture.
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'self-hosted' -or $env:GITHUB_REF -ne 'refs/heads/main' -or
    $env:GITHUB_EVENT_NAME -ne 'workflow_dispatch' -or $env:LAB_SOURCE -notmatch '^[a-z0-9-]+(\.[a-z0-9-]+)+$') {
    throw 'Expected a private domain lab and a source FQDN'
}
$identity = {
    $pc = Get-CimInstance Win32_ComputerSystem
    if (!$pc.PartOfDomain -or $pc.DomainRole -notin 1,3 -or !(Test-ComputerSecureChannel)) {
        throw 'Expected a domain member with a working secure channel'
    }
    [pscustomobject]@{
        Name = $pc.Name
        Domain = $pc.Domain
        Machine = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography').MachineGuid
    }
}
$collector = & $identity
if (!$env:LAB_SOURCE.EndsWith('.' + $collector.Domain, [StringComparison]::OrdinalIgnoreCase)) { throw 'Unexpected source domain' }
$session = New-PSSession -ComputerName $env:LAB_SOURCE -Authentication Kerberos
try {
    $source = Invoke-Command -Session $session -ScriptBlock $identity
    if ($source.Domain -ne $collector.Domain -or $source.Name -eq $collector.Name -or
        !$source.Machine -or !$collector.Machine -or $source.Machine -eq $collector.Machine -or
        "$($source.Name).$($source.Domain)" -ne $env:LAB_SOURCE) { throw 'Expected distinct domain members' }
    if ((Get-Service Wecsvc).Status -ne 'Running') { throw 'Collector offline' }
    $start = [datetime]::UtcNow
    $deadline = $start.AddMinutes(5)
    $find = {
        param($channel, $since, $computer)
        $xpath = "*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4625 and TimeCreated[timediff(@SystemTime) <= 300000]] and EventData[Data[@Name='TargetUserName']='GnyidaLabProbe']]"
        try {
            Get-WinEvent -LogName $channel -FilterXPath $xpath -MaxEvents 64 | ForEach-Object {
                if ($_.MachineName -eq $computer -and $_.TimeCreated.ToUniversalTime() -ge $since) {
                    $_.TimeCreated.ToUniversalTime().Ticks
                }
            }
        } catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
    }
    Write-Host 'Waiting for the lab Security 4625 fixture'
    do {
        $times = @(Invoke-Command -Session $session -ScriptBlock $find -ArgumentList 'Security',$start,$env:LAB_SOURCE)
        if ($times.Count) {
            foreach ($copy in (& $find ForwardedEvents $start $env:LAB_SOURCE)) {
                if ($times -contains $copy) { Write-Host 'Matched Security 4625 across distinct domain members'; return }
            }
        }
        Start-Sleep 5
    } while ([datetime]::UtcNow -lt $deadline)
    if (!$times.Count) { throw 'Source did not log the lab event' }
    throw 'Source logged the event but no matching forwarded copy arrived'
} finally { Remove-PSSession $session }
