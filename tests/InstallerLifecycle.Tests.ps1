# Source checks only. The real lifecycle test requires a disposable Windows installation.
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..").Path
$setup = [IO.File]::ReadAllText("$root\installer\setup.iss")
$agent = [IO.File]::ReadAllText("$root\src\Gnyida.Agent\DocumentVersions.cs")
$version = (Get-Content "$root\version.txt" -Raw).Trim()
if (!$setup.Contains("AppVersion=$version") -or !$setup.Contains("OutputBaseFilename=GnyidaSetup-$version")) {
    throw 'Installer version does not match version.txt'
}
if ([regex]::Matches($setup,'--provision-yara').Count -ne 1 -or
    $setup.IndexOf('--provision-yara') -gt $setup.IndexOf('Parameters: "--install"')) {
    throw 'YARA provisioning must run exactly once before service installation'
}
$upgrade = $setup.IndexOf("'--prepare-upgrade'", [StringComparison]::Ordinal)
$guard = $setup.IndexOf("'stop GnyidaGuard'", $upgrade, [StringComparison]::Ordinal)
$main = $setup.IndexOf("'stop Gnyida'", $upgrade, [StringComparison]::Ordinal)
if ($upgrade -lt 0 -or $guard -lt $upgrade -or $main -lt $guard) { throw 'Upgrade watchdog shutdown order changed' }
$uninstall = $setup.IndexOf('if CurUninstallStep = usUninstall', [StringComparison]::Ordinal)
if ($uninstall -lt 0 -or $setup.Substring($uninstall) -notmatch "(?s)'--uninstall-cleanup'.*UninstallFallbackCleanup") {
    throw 'Expected managed and fallback cleanup paths'
}
if (!$agent.Contains('SpecialFolder.LocalApplicationData), "GnyidaDocumentVersions"') -or
    $setup -match '(?i)GnyidaDocumentVersions|\{localappdata\}\\Gnyida\*') {
    throw 'Document vault must stay outside installer cleanup'
}
Write-Host 'Installer metadata, upgrade order, uninstall fallback and document vault locations checked.'
