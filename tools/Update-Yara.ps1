# Windows PowerShell 5.1. Run elevated for deployment. No service or task is installed.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Elastic','Forge')][string]$Source,
    [switch]$ValidateOnly,
    [switch]$ScheduleDaily
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($ScheduleDaily -and $ValidateOnly) { throw 'Validation cannot schedule deployment' }
Add-Type -AssemblyName System.IO.Compression.FileSystem
$root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) GnyidaYara
if ($ValidateOnly) {
    $root = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
} elseif (![Environment]::Is64BitProcess -or !([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')) {
    throw 'Deployment requires elevated 64-bit PowerShell'
}
[void][IO.Directory]::CreateDirectory($root)
if ((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected junction' }
$work = Join-Path $root ([guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($work)
$rules = Join-Path $work rules
[void][IO.Directory]::CreateDirectory($rules)
$engine = Join-Path $work yr.exe
function Get-VerifiedArchive($Url, $Expected, $File) {
    if ($Expected -notmatch '^[a-f0-9]{64}$') { throw 'Missing release digest' }
    Invoke-WebRequest $Url -UseBasicParsing -TimeoutSec 180 -OutFile $File
    if ((Get-FileHash -LiteralPath $File).Hash -ne $Expected) { throw 'Release digest mismatch' }
}
function Publish-VerifiedFile($File, $Destination) {
    if ([IO.File]::Exists($Destination)) {
        if ((Get-FileHash -LiteralPath $File).Hash -eq (Get-FileHash -LiteralPath $Destination).Hash) { return }
        [IO.File]::Replace($File,$Destination,[IO.Path]::ChangeExtension($Destination,'previous'))
    } else { [IO.File]::Move($File,$Destination) }
}
try {
    $zip = Join-Path $work engine.zip
    Get-VerifiedArchive 'https://github.com/VirusTotal/yara-x/releases/download/v1.25.0/yara-x-v1.25.0-x86_64-pc-windows-msvc.zip' '9798c3bcb81652df005f00b9b72e92732c998e925a2973dbd2558ad6f5ccc0ea' $zip
    $archive = [IO.Compression.ZipFile]::OpenRead($zip)
    try { [IO.Compression.ZipFileExtensions]::ExtractToFile($archive.GetEntry('yr.exe'),$engine) }
    finally { $archive.Dispose() }
    if ((Get-FileHash $engine).Hash -ne '0BCBC58048BEF61B7A6A37602D68FDF2D23780BC1CF35ABC25AAA3E4678979EC') { throw 'Engine mismatch' }
    $zip = Join-Path $work rules.zip
    if ($Source -eq 'Forge') {
        $release = Invoke-RestMethod https://api.github.com/repos/YARAHQ/yara-forge/releases/latest -TimeoutSec 30
        $asset = @($release.assets | Where-Object name -eq 'yara-forge-rules-core.zip')
        if ($asset.Count -ne 1 -or $asset[0].browser_download_url -notmatch '^https://github\.com/YARAHQ/yara-forge/releases/download/') { throw 'Unexpected Forge release' }
        Get-VerifiedArchive $asset[0].browser_download_url ($asset[0].digest -replace '^sha256:','') $zip
        $pattern = '\.yara?$'
    } else {
        $api = 'https://api.github.com/repos/elastic/protections-artifacts'
        $sha = (Invoke-RestMethod "$api/commits/main" -TimeoutSec 30).sha
        if ($sha -notmatch '^[a-f0-9]{40}$') { throw 'Invalid Elastic revision' }
        $tree = Invoke-RestMethod "$api/git/trees/${sha}?recursive=1" -TimeoutSec 60
        $expected = @{}
        foreach ($item in $tree.tree) {
            if ($item.path -match '^yara/rules/([^/]+\.yar)$') { $expected[$Matches[1]] = $item.sha }
        }
        if ($tree.truncated -or !$expected.Count) { throw 'Incomplete Elastic tree' }
        Invoke-WebRequest "https://codeload.github.com/elastic/protections-artifacts/zip/$sha" -UseBasicParsing -OutFile $zip -TimeoutSec 180
        $pattern = '/yara/rules/[^/]+\.yar$'
    }
    $archive = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        $count = 0
        $size = 0
        foreach ($entry in $archive.Entries) {
            if ($entry.FullName -notmatch $pattern) { continue }
            $size += $entry.Length
            if ($size -gt 64MB -or ++$count -gt 10000) { throw 'Rule archive too large' }
            $file = Join-Path $rules "$count.yar"
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$file)
            if ($Source -eq 'Elastic') {
                $hash = [Security.Cryptography.SHA1]::Create()
                try {
                    $prefix = [Text.Encoding]::ASCII.GetBytes("blob $($entry.Length)$([char]0)")
                    [void]$hash.TransformBlock($prefix,0,$prefix.Length,$prefix,0)
                    [void]$hash.TransformFinalBlock([IO.File]::ReadAllBytes($file),0,$entry.Length)
                    if ([BitConverter]::ToString($hash.Hash).Replace('-','') -ne $expected[$entry.Name]) { throw 'Elastic blob mismatch' }
                    $expected.Remove($entry.Name)
                } finally { $hash.Dispose() }
            }
        }
        if (!$count -or ($Source -eq 'Elastic' -and $expected.Count)) { throw 'Incomplete rule set' }
    } finally { $archive.Dispose() }
    $probe = Join-Path $work probe.txt
    [IO.File]::WriteAllText($probe,'GnyidaProbe2026')
    [IO.File]::WriteAllText((Join-Path $rules probe.yar),'rule GnyidaCompatibilityProbe { strings: $a = "GnyidaProbe2026" condition: filesize == 15 and $a }')
    $compiled = Join-Path $work compiled.yarc
    & $engine compile --disable-warnings -o $compiled $rules
    if ($LASTEXITCODE -or (Get-Item $compiled).Length -gt 256MB) { throw 'Rule compilation failed' }
    $output = & $engine scan -C --timeout 8 --output-format=ndjson $compiled $probe
    if ($LASTEXITCODE -or ($output | ConvertFrom-Json).rules.identifier -notcontains 'GnyidaCompatibilityProbe') { throw 'Probe failed' }
    $id = (Get-FileHash $compiled).Hash
    Write-Output "Validated $Source ($count files) $id"
    if (!$ValidateOnly) {
        Publish-VerifiedFile $engine (Join-Path $root yr.exe)
        Publish-VerifiedFile $probe (Join-Path $root probe.txt)
        Publish-VerifiedFile $compiled (Join-Path $root "$id.yarc")
        $pointer = Join-Path $work pointer
        [IO.File]::WriteAllText($pointer,$id)
        Publish-VerifiedFile $pointer (Join-Path $root "$Source.current")
        # Only retire old content-addressed bundles after the service has had time to reload.
        $keep = foreach ($name in 'Elastic.current','Elastic.previous','Forge.current','Forge.previous') {
            $ref = Join-Path $root $name
            if (Test-Path -LiteralPath $ref) { [IO.File]::ReadAllText($ref).Trim() }
        }
        foreach ($bundle in Get-ChildItem -LiteralPath $root -File -Filter '*.yarc') {
            if ($bundle.BaseName -match '^[A-F0-9]{64}$' -and $bundle.BaseName -notin $keep -and
                $bundle.LastWriteTimeUtc -lt [DateTime]::UtcNow.AddDays(-2) -and
                !($bundle.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                Remove-Item -LiteralPath $bundle.FullName
            }
        }
        if ($ScheduleDaily) {
            $copy = Join-Path $work Update-Yara.ps1
            Copy-Item -LiteralPath $PSCommandPath -Destination $copy
            $installed = Join-Path $root Update-Yara.ps1
            Publish-VerifiedFile $copy $installed
            $time = if ($Source -eq 'Forge') { '04:30' } else { '04:00' }
            $arguments = '-NoProfile -NonInteractive -File "{0}" -Source {1}' -f $installed,$Source
            $action = New-ScheduledTaskAction -Execute (Join-Path $PSHOME powershell.exe) -Argument $arguments
            $trigger = New-ScheduledTaskTrigger -Daily -At $time
            $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 15)
            $principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Highest
            Register-ScheduledTask -TaskName "Gnyida YARA $Source" -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force
        }
    }
} finally {
    $cleanup = if ($ValidateOnly) { $root } else { $work }
    if ((Split-Path $cleanup -Leaf) -match '^[0-9a-f]{32}$' -and (Resolve-Path -LiteralPath $cleanup).Path -eq $cleanup) {
        Remove-Item -LiteralPath $cleanup -Recurse -Force
    }
}
