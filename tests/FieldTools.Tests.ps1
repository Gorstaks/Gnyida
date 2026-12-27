$ErrorActionPreference = 'Stop'
$tool = "$PSScriptRoot\..\tools\DocumentRecovery.ps1"
function Assert-Rejection([scriptblock]$Operation,[string]$Expected) {
    try { & $Operation } catch {
        if ($_.Exception.Message -like "*$Expected*") { return }
        throw
    }
    throw "Expected rejection: $Expected"
}
$work = Join-Path ([IO.Path]::GetTempPath()) ('GnyidaTest-' + [guid]::NewGuid())
$null = New-Item -ItemType Directory -Path "$work\source\sub","$work\vault"
try {
    # Synthetic OS providers keep runner-specific data out of test output.
    function Get-ItemProperty { [pscustomobject]@{DisplayName='Fixture';DisplayVersion='1'} }
    function Get-CimInstance($ClassName) {
        if ($ClassName -eq 'Win32_Service') { [pscustomobject]@{Name='Example';StartMode=$mode;PathName='fixture.exe'} }
    }
    function Get-NetTCPConnection {}
    function Get-ScheduledTask {}
    $audit = "$PSScriptRoot\..\tools\FieldAudit.ps1"
    $mode = 'Manual'
    $null = & $audit -Save "$work\baseline.csv"
    $mode = 'Auto'
    $diff = @(& $audit -Baseline "$work\baseline.csv")
    if ($diff.Count -ne 2 -or @($diff | Where-Object { $_.Tier -ne 'Tier2Indicator' -or $_.Action -ne 'LogOnly' }).Count) {
        throw 'Service change must produce only log-only differences'
    }
    $source = "$work\source\sub\example.txt"
    Set-Content -LiteralPath $source -Value 'original'
    $argsBackup = @{Folder="$work\source";Vault="$work\vault"}
    $first = & $tool @argsBackup
    Set-Content -LiteralPath $source -Value 'changed'
    $second = & $tool @argsBackup
    if ($first.Archive -eq $second.Archive) { throw 'Expected independent versions' }
    $preview = & $tool -Archive $first.Archive -Sha256 $first.SHA256
    if ($preview.FullName -ne 'sub\example.txt') { throw 'Missing entry' }
    Assert-Rejection { & $tool -Archive $first.Archive -Sha256 ('0'*64) } 'integrity'
    Assert-Rejection { & $tool -Archive $first.Archive -Sha256 $first.SHA256 -IncidentUtc ([datetime]::UtcNow.AddDays(-1)) } 'older'
    Assert-Rejection { & $tool -Archive $first.Archive -Sha256 $first.SHA256 -RestoreTo "$work\source" } 'new directory'
    $null = & $tool -Archive $first.Archive -Sha256 $first.SHA256 -RestoreTo "$work\restored"
    if ((Get-Content "$work\restored\sub\example.txt") -ne 'original' -or (Get-Content $source) -ne 'changed') { throw 'Restore mismatch' }
    Set-Content -LiteralPath $source -Value ('x'*1MB)
    Assert-Rejection { & $tool @argsBackup -QuotaMiB 1 } 'quota'
    Assert-Rejection { & $tool -Folder "$work\source" -Vault "$work\source\sub" } 'inside source'
} finally {
    $resolved = (Resolve-Path -LiteralPath $work).Path
    if ($resolved -eq $work -and (Split-Path $resolved -Leaf) -match '^GnyidaTest-[a-f0-9-]{36}$') {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
