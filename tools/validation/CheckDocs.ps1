$ErrorActionPreference='Stop'
$root = (Resolve-Path "$PSScriptRoot\..\..").Path
$version = (Get-Content "$root\version.txt" -Raw).Trim()
if ($version -notmatch '^\d+\.\d+\.\d+$') { throw 'Invalid version.txt' }
if (!(Select-String -LiteralPath "$root\docs\CHANGELOG.md" -SimpleMatch "## [$version]")) { throw "Missing changelog entry for $version" }
foreach ($doc in 'README.md','docs/CAPABILITY_MATRIX.md','docs/INVESTIGATION.md','docs/CHANGELOG.md','SIGNING.md','docs/constraints.md') {
    $content = Get-Content -LiteralPath "$root\$doc" -Raw
    $link = if ($doc -eq 'README.md') { '[version.txt](version.txt)' } else { '[version.txt](../version.txt)' }
    if (($doc -in @("README.md","docs/CAPABILITY_MATRIX.md") -and !$content.Contains($link)) -or $content -match '(?im)^(?:\*\*Version:\*\*|#+ Current|# Standalone protection scope [^\r\n]*?)\s*\d+\.\d+\.\d+') {
        throw "$doc must reference version.txt instead of a fixed current version"
    }
    foreach ($match in [regex]::Matches($content,'\]\(([^)#]+)(?:#[^)]*)?\)')) {
        $target = $match.Groups[1].Value
        if ($target -match '^https?://') { continue }
        $path = Join-Path (Split-Path "$root\$doc" -Parent) $target
        if (!(Test-Path -LiteralPath $path)) { throw "$doc has a broken link to $target" }
    }
}
