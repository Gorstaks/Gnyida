. "$PSScriptRoot\LiveReader.ps1"
$features = Install-WindowsFeature Web-Server,Web-Asp-Net45,Web-Http-Logging,Web-IP-Security,Web-Ftp-Service
if (!$features.Success) { throw 'IIS feature setup failed' }
Import-Module WebAdministration
$nic = [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
    Where-Object { $_.OperationalStatus -eq "Up" -and $_.GetIPProperties().GatewayAddresses.Address.AddressFamily -contains "InterNetwork" } |
    Select-Object -First 1
$ip = $nic.GetIPProperties().UnicastAddresses.Address | Where-Object AddressFamily -eq InterNetwork |
    Select-Object -First 1 -ExpandProperty IPAddressToString
if (!$ip) { throw 'No local interface for testing' }
$dir = Join-Path $env:SystemDrive 'inetpub\GnyidaProbe'
New-Item $dir -ItemType Directory | Out-Null
# Emit controlled HTTP status codes. No credentials or password attempts.
@'
<%@ Page Language="C#" %>
<script runat="server">
protected void Page_Load(object sender, EventArgs e) {
    Response.TrySkipIisCustomErrors = true;
    Response.StatusCode = 401;
    Response.SubStatusCode = Request.QueryString["test"] == "failure" ? 1 : 0;
}
</script>
'@ | Set-Content -Encoding ASCII "$dir\probe.aspx"
$monitor = New-LiveReader IisSignInMonitor
try {
    New-Website -Name GnyidaProbe -Id 437 -PhysicalPath $dir -IPAddress $ip -Port 18437 -ApplicationPool 'DefaultAppPool' | Out-Null
    Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location GnyidaProbe -Filter 'system.webServer/security/ipSecurity' -Name 'allowUnlisted' -Value $false
    Add-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location GnyidaProbe -Filter 'system.webServer/security/ipSecurity' -Name '.' -Value @{ipAddress=$ip;allowed='true'}
    function Send-Probe([string]$kind) {
        $req = [Net.HttpWebRequest]::Create("http://"+$ip+":18437/probe.aspx?test="+$kind)
        $req.Proxy = $null
        try { $response = $req.GetResponse() }
        catch [Net.WebException] { $response = $_.Exception.Response }
        if (!$response -or [int]$response.StatusCode -ne 401) { throw "IIS status $($response.StatusCode) instead of 401" }
        $response.Dispose()
    }
    function Flush-Logs {
        netsh http flush logbuffer
        Start-Sleep 4
    }
    1..12 | ForEach-Object { Send-Probe challenge }
    Flush-Logs
    $baseline = Invoke-LiveRead $monitor
    if ($baseline.Events.Count -ne 0 -or $baseline.Scope -notlike 'Reviewed*') { throw 'Ordinary challenge check failed' }
    1..10 | ForEach-Object { Send-Probe failure }
    Flush-Logs
    $result = Invoke-LiveRead $monitor
    if ($result.Events.RuleName -notcontains 'Repeated sign-in failures on W3SVC437') { throw 'Live IIS 401.1 failures not detected' }
    Write-Host 'IIS challenge and failure checks passed'
    # Keep FTP on loopback. A greeting and QUIT must never count as a failed sign-in.
    New-WebFtpSite -Name GnyidaFtp -Id 438 -PhysicalPath $dir -IPAddress 127.0.0.1 -Port 18438 | Out-Null
    Start-Service FTPSVC
    $client = [Net.Sockets.TcpClient]::new('127.0.0.1',18438)
    try {
        $client.ReceiveTimeout = 5000
        $reader = [IO.StreamReader]::new($client.GetStream())
        $writer = [IO.StreamWriter]::new($client.GetStream())
        if ($reader.ReadLine() -notlike '220*') { throw 'IIS FTP greeting missing' }
        $writer.WriteLine('QUIT')
        $writer.Flush()
        if ($reader.ReadLine() -notlike '221*') { throw 'IIS FTP did not close the session' }
    } finally { $client.Dispose() }
    $appcmd = "$env:windir\System32\inetsrv\appcmd.exe"
    & $appcmd set site GnyidaFtp /ftpServer.security.authentication.basicAuthentication.enabled:true /ftpServer.security.ssl.controlChannelPolicy:SslAllow /ftpServer.security.ssl.dataChannelPolicy:SslAllow
    if ($LASTEXITCODE) { throw 'Loopback FTP configuration failed' }
    auditpol /set /subcategory:"Logon" /failure:enable
    if ($LASTEXITCODE) { throw "Cannot enable failure auditing on disposable runner" }
    # One deliberately nonexistent identity. Never submit an actual account or secret.
    $request = [Net.FtpWebRequest]::Create('ftp://127.0.0.1:18438/')
    $request.Proxy = $null
    $request.Timeout = 10000
    $request.Method = [Net.WebRequestMethods+Ftp]::ListDirectory
    $request.Credentials = [Net.NetworkCredential]::new(('ci' + [guid]::NewGuid().ToString('N').Substring(0,14)), 'invalid-fixture')
    try { $request.GetResponse().Dispose(); throw 'Unexpected FTP access' }
    catch [Net.WebException] {
        $reply = $_.Exception.Response
        if (!$reply -or [int]$reply.StatusCode -ne 530) { throw }
        $reply.Dispose()
    }
    Stop-Service FTPSVC
    $ftpDir = Join-Path $env:SystemDrive 'inetpub\logs\LogFiles\FTPSVC438'
    $file = Get-ChildItem $ftpDir -Filter '*.log' | Select-Object -First 1
    if (!$file -or !(Select-String -LiteralPath $file.FullName -Pattern 'QUIT|ControlChannelClosed')) { throw 'No FTP log evidence' }
    $ftpRead = Invoke-LiveRead $monitor
    if ($ftpRead.Scope -notlike 'Reviewed 2 *' -or $ftpRead.Events.RuleName -match 'FTPSVC') { throw 'FTP baseline failed' }
    $rows = Get-Content $file.FullName
    $header = $rows | Where-Object { $_ -like '#Fields:*' } | Select-Object -Last 1
    $failure = @($rows | Where-Object { $_ -match ' PASS ' -and $_ -match ' 530 ' })
    if ($failure.Count -ne 1 -or !$header) { throw 'Expected one rejected FTP PASS record' }
    # Replay only the observed row with a documentation address. Preserve loopback exclusion.
    $row = $failure[0].Replace(' 127.0.0.1 ', ' 192.0.2.45 ')
    $fixture = Join-Path $env:SystemDrive 'inetpub\logs\LogFiles\FTPSVC439'
    New-Item $fixture -ItemType Directory | Out-Null
    $path = Join-Path $fixture 'replay.log'
    @($header) + (@($row) * 9) | Set-Content -Encoding ASCII $path
    if ((Invoke-LiveRead $monitor).Events.RuleName -match 'FTPSVC') { throw 'Early FTP alert' }
    Add-Content -Encoding ASCII $path $row
    $replay = Invoke-LiveRead $monitor
    if ($replay.Scope -notlike "Reviewed *web 10, FTP 10.*" -or $replay.Events.RuleName -notcontains 'Repeated sign-in failures on FTPSVC439') {
        Write-Host $header
        Write-Host ($row -replace '[^ 0-9]+','x')
        throw 'Real IIS FTP failure format missed'
    }
    Write-Host "FTP rejection verified, loopback ignored, replay threshold passed"
    & "$PSScriptRoot\LiveForwarding.ps1" -AuditUser $request.Credentials.UserName
}
finally {
    if (Test-Path 'IIS:\Sites\GnyidaFtp') { Remove-Website -Name GnyidaFtp }
    if (Test-Path 'IIS:\Sites\GnyidaProbe') { Remove-Website -Name GnyidaProbe }
    $monitor.Dispose()
}
