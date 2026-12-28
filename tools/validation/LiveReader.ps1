$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Only run on a disposable GitHub-hosted Windows runner.'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Hosted runner administrator token required.'
}
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$assembly = [Reflection.Assembly]::LoadFrom((Join-Path $repo 'tests/Gnyida.Tests/bin/Release/net48-windows/Gnyida.Core.dll'))
function New-LiveReader([string]$name) {
    $type = $assembly.GetType("Gnyida.Core.$name", $true)
    return [Activator]::CreateInstance($type, [object[]]@($null, $null))
}
function Invoke-LiveRead($monitor) {
    $type = $monitor.GetType()
    $read = $type.GetMethod('Read', [Reflection.BindingFlags]'NonPublic,Instance')
    $events = $read.Invoke($monitor, [object[]]@([datetime]::UtcNow, [Threading.CancellationToken]::None))
    $scope = $type.BaseType.GetProperty('Scope', [Reflection.BindingFlags]'NonPublic,Instance').GetValue($monitor)
    Write-Host "$($type.Name) - $scope"
    foreach ($event in $events) {
        if ($event.Tier.ToString() -ne 'Tier2Indicator' -or $event.AuthorizedResponse.ToString() -ne 'LogOnly') { throw 'Unexpected action' }
        Write-Host $event.RuleName
    }
    return [pscustomobject]@{ Events=$events; Scope=$scope }
}
