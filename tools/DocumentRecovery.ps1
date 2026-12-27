# Run as the document owner. Store versions on a separate trusted volume.
[CmdletBinding(DefaultParameterSetName='Preview')]
param(
    [Parameter(Mandatory,ParameterSetName='Backup')][string]$Folder,
    [Parameter(Mandatory,ParameterSetName='Backup')][string]$Vault,
    [ValidateRange(1,1048576)][int]$QuotaMiB=2048,
    [ValidateRange(1,3650)][int]$RetentionDays=30,
    [Parameter(Mandatory,ParameterSetName='Preview')]
    [Parameter(Mandatory,ParameterSetName='Restore')][string]$Archive,
    [Parameter(Mandatory,ParameterSetName='Preview')]
    [Parameter(Mandatory,ParameterSetName='Restore')][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$Sha256,
    [Parameter(Mandatory,ParameterSetName='Restore')][string]$RestoreTo,
    [datetime]$IncidentUtc
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
function Get-SafeItem($Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSProvider.Name -ne 'FileSystem') { throw 'Expected a filesystem path' }
    $part = $item
    while ($part) {
        if ($part.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Link refused: $part" }
        $part = if ($part.PSIsContainer) { $part.Parent } else { $part.Directory }
    }
    return $item
}
function Get-Documents($Directory) {
    foreach ($item in (Get-ChildItem -LiteralPath $Directory -Force)) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Link refused: $item" }
        if ($item.PSIsContainer) { Get-Documents $item.FullName }
        elseif ($item.Extension -match '^\.(docx?|xlsx?|pptx?|odt|ods|pdf|txt|rtf|csv|md)$') { $item }
    }
}
if ($Folder) {
    $source = Get-SafeItem $Folder
    $store = Get-SafeItem $Vault
    if (!$source.PSIsContainer -or !$store.PSIsContainer) { throw 'Expected existing directories' }
    $prefix = $source.FullName.TrimEnd('\') + '\'
    if (($store.FullName + '\').StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)) { throw 'Vault inside source' }
    $versions = @(Get-ChildItem -LiteralPath $store.FullName -Filter 'gnyida-*.zip' -File -Force)
    $used = ($versions | Measure-Object Length -Sum).Sum
    $files = @(Get-Documents $prefix)
    if (!$files.Count) { throw 'No supported documents' }
    $limit = $QuotaMiB * 1MB
    if ($used + ($files | Measure-Object Length -Sum).Sum -gt $limit) { throw 'Snapshot quota exceeded' }
    $name = 'gnyida-' + [datetime]::UtcNow.ToString('yyyyMMddTHHmmssZ') + '-' + [guid]::NewGuid() + '.zip'
    $path = Join-Path $store.FullName $name
    $stream = [IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    try {
        $zip = [IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Create,$true)
        try {
            foreach ($file in $files) {
                $null = Get-SafeItem $file.FullName
                $null = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,$file.FullName,$file.FullName.Substring($prefix.Length))
            }
        } finally { $zip.Dispose() }
        if ($used + $stream.Length -gt $limit) { throw 'Archive exceeds quota' }
        $stream.Position = 0
        $digest = (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash
    } catch {
        $stream.Dispose()
        [IO.File]::Delete($path)
        throw
    } finally { $stream.Dispose() }
    return [pscustomobject]@{Archive=$path;SHA256=$digest;Documents=$files.Count
        ReviewForExpiry=@($versions | Where-Object LastWriteTimeUtc -lt ([datetime]::UtcNow.AddDays(-$RetentionDays)) | Select-Object -ExpandProperty FullName)}
}
$file = Get-SafeItem $Archive
if ($IncidentUtc -and $file.LastWriteTimeUtc -ge $IncidentUtc.ToUniversalTime()) { throw 'Select a version older than the incident' }
$stream = [IO.File]::OpenRead($file.FullName)
try {
    if ((Get-FileHash -InputStream $stream -Algorithm SHA256).Hash -ne $Sha256) { throw 'Snapshot integrity check failed' }
    $stream.Position = 0
    $zip = [IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Read)
    try {
        $total = 0L
        foreach ($entry in $zip.Entries) {
            $total += $entry.Length
            if ($total -gt $QuotaMiB * 1MB) { throw 'Restore quota exceeded' }
            foreach ($part in ($entry.FullName -split '[\\/]')) {
                if (!$part -or $part -match '[:. ]$|:|^(CON|PRN|AUX|NUL|COM\d|LPT\d)(\.|$)') { throw 'Unsafe entry' }
            }
        }
        if ($RestoreTo) {
            if (Test-Path -LiteralPath $RestoreTo) { throw 'Restore requires a new directory' }
            $root = (Get-SafeItem (New-Item -ItemType Directory -Path $RestoreTo).FullName).FullName + '\'
        }
        foreach ($entry in $zip.Entries) {
            if ($RestoreTo) {
                $target = [IO.Path]::GetFullPath([IO.Path]::Combine($root,$entry.FullName))
                if (!$target.StartsWith($root,[StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe path' }
                $null = Get-SafeItem ([IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target))).FullName
                [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$target,$false)
            }
            $entry | Select-Object FullName,Length,LastWriteTime
        }
    } finally { $zip.Dispose() }
} finally { $stream.Dispose() }
