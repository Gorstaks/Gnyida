[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('clean','upgrade')][string]$Scenario)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $env:GITHUB_REPOSITORY -ne 'Gorstaks/Gnyida' -or $env:GITHUB_REF -ne 'refs/heads/main' -or
    $env:GITHUB_EVENT_NAME -ne 'push' -or $env:RUNNER_OS -ne 'Windows') {
    throw 'Only run on a disposable GitHub-hosted Windows main push runner.'
}
$version = (Get-Content version.txt -Raw).Trim()
if ($version -notmatch '^\d+\.\d+\.\d+$') { throw 'Invalid version' }
$installer = (Resolve-Path "installer\GnyidaSetup-$version.exe").Path
$roots = @("$env:ProgramFiles\Gnyida", "$([Environment]::GetFolderPath('ProgramFilesX86'))\Gnyida")
$vault = Join-Path $env:LOCALAPPDATA 'GnyidaDocumentVersions'
$services = 'Gnyida','GnyidaGuard'
if ((Get-Service -Name $services -ErrorAction SilentlyContinue) -or ($roots | Where-Object { Test-Path $_ }) -or
    (Test-Path $vault)) { throw 'Expected a fresh runner' }

function Invoke-Setup([string]$Path, [string]$Phase) {
    $log = Join-Path $env:RUNNER_TEMP "$Phase.log"
    $options = @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-',('/LOG="' + $log + '"'))
    if ($Phase -ne 'uninstall') { $options += '/TASKS=""' }
    $process = Start-Process -FilePath $Path -ArgumentList $options -WindowStyle Hidden -PassThru
    if (!$process.WaitForExit(240000)) { throw "$Phase timed out" }
    if ($process.ExitCode -ne 0) {
        Get-Content -LiteralPath $log -Tail 18
        throw "$Phase failed with exit code $($process.ExitCode)"
    }
}

function Assert-Installation([string]$Expected) {
    $dirs = @($roots | Where-Object { Test-Path "$_\Gnyida.Service.exe" })
    if ($dirs.Count -ne 1) { throw 'Expected one installation directory' }
    $dir = $dirs[0]
    foreach ($name in 'Gnyida.Service.exe','Gnyida.Agent.exe','Gnyida.Core.dll') {
        $info = (Get-Item -LiteralPath (Join-Path $dir $name)).VersionInfo
        if ($info.FileVersion -ne "$Expected.0") { throw "$name has unexpected version $($info.FileVersion)" }
    }
    foreach ($name in $services) {
        $service = Get-Service -Name $name
        $service.WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
        $service.Dispose()
    }
    Write-Host "Verified $Expected files and running services"
    return $dir
}

$marker = [guid]::NewGuid().ToString()
$null = New-Item -ItemType Directory -Path $vault
$sentinel = Join-Path $vault 'preserve.txt'
Set-Content -LiteralPath $sentinel -Value $marker
if ($Scenario -eq 'upgrade') {
    $old = Join-Path $env:RUNNER_TEMP 'GnyidaSetup-4.2.9.exe'
    Invoke-WebRequest 'https://github.com/Gorstaks/Gnyida/releases/download/v4.2.9/GnyidaSetup-4.2.9.exe' -OutFile $old
    if ((Get-FileHash $old).Hash -ne 'aff9c0f92cb668be056f26448583c5f5bb49d9274718b46aa9b9b34553dfda23') {
        throw 'Prior release hash mismatch'
    }
    Invoke-Setup $old 'previous'
    $original = Assert-Installation '4.2.9'
}
Invoke-Setup $installer $Scenario
$dir = Assert-Installation $version
Get-Content -LiteralPath (Join-Path $env:RUNNER_TEMP "$Scenario.log") |
    Select-String 'provision-yara|YARA-X|Gnyida.Core.YaraUpdates|Exception|Process exit code' |
    ForEach-Object { Write-Host $_.Line }
$yara = Join-Path $dir 'Yara'
if ((Get-FileHash -LiteralPath "$yara\yr.exe").Hash -ne '0BCBC58048BEF61B7A6A37602D68FDF2D23780BC1CF35ABC25AAA3E4678979EC') {
    throw 'Installer did not provision the pinned YARA-X executable'
}
foreach ($source in 'Elastic','Forge') {
    $id = [IO.File]::ReadAllText("$yara\$source.current")
    if ($id -notmatch '^[A-F0-9]{64}$' -or (Get-FileHash -LiteralPath "$yara\$id.yarc").Hash -ne $id) {
        throw "Invalid installed $source rules"
    }
    $probe = & "$yara\yr.exe" scan -C --timeout 8 --output-format=ndjson "$yara\$id.yarc" "$yara\probe.txt"
    if ($LASTEXITCODE -or ($probe | ConvertFrom-Json).rules.identifier -notcontains 'GnyidaCompatibilityProbe') {
        throw "Installed $source failed the YARA-X compatibility check"
    }
    Write-Host "Verified installed $source bundle $id"
}
if ($original -and $original -ne $dir) { throw 'Install path changed during upgrade' }
$uninstaller = Get-Item -LiteralPath "$dir\unins000.exe"
Invoke-Setup $uninstaller.FullName 'uninstall'
for ($i=0; $i -lt 45; $i++) {
    $left = @(Get-Service -Name $services -ErrorAction SilentlyContinue)
    $files = @('Gnyida.Agent.exe','Gnyida.Service.exe','Gnyida.Core.dll' | Where-Object { Test-Path "$dir\$_" })
    if (!$left.Count -and !$files.Count) { break }
    Start-Sleep -Seconds 1
}
if ($left.Count -or $files.Count) { throw "Uninstall left services or application files: $($left.Name) $files" }
if (Test-Path -LiteralPath $yara) { throw 'Uninstall left the managed YARA directory' }
if ((Get-Content -LiteralPath $sentinel -Raw).Trim() -ne $marker) { throw 'Document vault changed' }
Write-Host "Passed $Scenario, uninstall and vault preservation checks"
