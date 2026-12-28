# Build script for GnyidaUI (.NET Framework 4.8 WinForms, animated dashboard).
# Compiles with csc.exe directly, matching the DriversGet build model.
param([string]$OutDir)
$ErrorActionPreference = "Stop"
$root   = Split-Path -Parent $MyInvocation.MyCommand.Definition
$srcDir = Join-Path $root "src"
$outDir = if ($OutDir) { $OutDir } else { Join-Path $root "bin" }
$exePath = Join-Path $outDir "GnyidaUI.exe"

$cscCandidates = @(
    "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
    "C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe"
)
$csc = $cscCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $csc) { throw "Could not find csc.exe (.NET Framework 4.x compiler)." }
Write-Host "Using compiler: $csc"

if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir | Out-Null }

$sources = Get-ChildItem -Path $srcDir -Recurse -Filter *.cs | ForEach-Object { $_.FullName }
Write-Host "Compiling $($sources.Count) source file(s)..."

$refs = @(
    "System.dll",
    "System.Core.dll",
    "System.Drawing.dll",
    "System.Windows.Forms.dll"
)

$args = @(
    "/nologo",
    "/target:winexe",
    "/out:$exePath",
    "/optimize+",
    "/platform:x64"
) + ($refs | ForEach-Object { "/reference:$_" }) + $sources

& $csc @args
if ($LASTEXITCODE -ne 0) { throw "Compilation failed." }
Write-Host "Built: $exePath"
