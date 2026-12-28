. "$PSScriptRoot\LiveReader.ps1"
$features = Install-WindowsFeature Web-Server,Web-Asp-Net45,Web-Http-Logging,Web-IP-Security,Web-Ftp-Service
if (!$features.Success) { throw 'IIS feature setup failed' }
Import-Module WebAdministration
$ip = (Get-NetIPConfiguration | Where-Object IPv4DefaultGateway | Select-Object -First 1).IPv4Address.IPAddress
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
}
finally {
    if (Test-Path 'IIS:\Sites\GnyidaProbe') { Remove-Website -Name GnyidaProbe }
    $monitor.Dispose()
}
