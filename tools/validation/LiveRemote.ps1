. "$PSScriptRoot\LiveReader.ps1"
$build = [Environment]::OSVersion.Version.Build
$tag = switch ($build) { 26100 {'ltsc2025'} 20348 {'ltsc2022'} default { throw "Unsupported host $build" } }
$name = 'gnyidasource'
$secret = 'Ci!' + [guid]::NewGuid().ToString('N')
Write-Host "::add-mask::$secret"
Start-Service docker
Start-Service WinRM
$trusted = (Get-Item WSMan:\localhost\Client\TrustedHosts).Value
$id = docker run -d --isolation process --network nat --hostname $name --name $name "mcr.microsoft.com/windows/servercore:$tag" powershell -NoProfile -Command 'Start-Sleep 750'
if ($LASTEXITCODE) { throw 'Server Core source unavailable' }
try {
    $address = docker inspect -f '{{.NetworkSettings.Networks.nat.IPAddress}}' $name
    $address = @($address | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })
    if ($address.Count -ne 1) { throw "Expected one private address" }
    $address = [string]$address[0]
    if ($LASTEXITCODE -or $address -notmatch '^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)') { throw 'Expected private container IP' }
    $setup = {
        $ErrorActionPreference = 'Stop'
        $account = New-LocalUser -Name EventProbe -Password (ConvertTo-SecureString $env:ProbeSecret -AsPlainText -Force)
        foreach ($group in 'Event Log Readers','Remote Management Users') { Add-LocalGroupMember -Group $group -Member $account }
        Start-Service WinRM
        if (!(Get-ChildItem WSMan:\localhost\Listener)) {
            New-Item WSMan:\localhost\Listener -Address * -Transport HTTP -Force | Out-Null
        }
        $acl = Get-ChildItem -LiteralPath 'WSMan:\localhost\Plugin\Event Forwarding Plugin\Resources' -Recurse | Where-Object Name -eq Sddl | Select-Object -First 1
        $base = if ($acl.Value) { $acl.Value } else { (Get-Item WSMan:\localhost\Service\RootSDDL).Value }
        $descriptor = [Security.AccessControl.CommonSecurityDescriptor]::new($false,$false,$base)
        $descriptor.DiscretionaryAcl.AddAccess('Allow',$account.SID,268435456,'None','None')
        Set-Item -LiteralPath $acl.PSPath -Value $descriptor.GetSddlForm('All') -Force
        Restart-Service WinRM -Force
        if ((Get-Service MpsSvc -ErrorAction SilentlyContinue).Status -eq "Running") {
            New-NetFirewallRule -DisplayName ProbeWinRM -Direction Inbound -LocalPort 5985 -RemoteAddress LocalSubnet -Protocol TCP -Action Allow | Out-Null
        }
        winrm enumerate winrm/config/listener
        netstat -an | Select-String "5985"
        New-EventLog -LogName Application -Source GnyidaLiveProbe
        Write-EventLog -LogName Application -Source GnyidaLiveProbe -EventId 437 -EntryType Information -Message $env:ProbeMarker
    }
    $token = [guid]::NewGuid().ToString()
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($setup.ToString()))
    docker exec -e "ProbeSecret=$secret" -e "ProbeMarker=$token" $name powershell -NoProfile -EncodedCommand $encoded
    if ($LASTEXITCODE) { throw 'Source provisioning failed' }
    Set-Item WSMan:\localhost\Client\TrustedHosts -Value $address -Force
    $credential = [pscredential]::new("gnyidasource\EventProbe",(ConvertTo-SecureString $secret -AsPlainText -Force))
    $ready = $false
    for ($i=0; $i -lt 3; $i++) {
        try {
            Test-WSMan -ComputerName $address -Authentication Negotiate -Credential $credential -ErrorAction Stop | Out-Null
            $ready = $true
            break
        } catch { Write-Host $_.Exception.Message; Start-Sleep 3 }
    }
    if (!$ready) {
        Test-NetConnection $address -Port 5985
        throw "Remote WinRM preflight failed"
    }
    Write-Host "Private WinRM endpoint ready"
    & "$PSScriptRoot\LiveForwarding.ps1" -RemoteSource $address -ExpectedMarker $token -ProbePassword $secret
}
catch {
    docker exec $name wevtutil qe Microsoft-Windows-WinRM/Operational /rd:true /c:10 /f:text
    throw
}
finally {
    docker rm -f $name
    Set-Item WSMan:\localhost\Client\TrustedHosts -Value ([string]$trusted) -Force
}
