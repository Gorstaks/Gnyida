# Gnyida Installer Build Script
# Minimum framework-dependent installer for net48-windows.
# Requires .NET Framework 4.8 on the target machine (installer offers download if missing).
# Usage: .\build.ps1
# Upgrade ACLs / stop / rename live in setup.iss (ResetInstallDirAcls + --prepare-upgrade).

param([switch]$StampOnly, [switch]$LocalOnly)

$ErrorActionPreference = "Stop"

Write-Host "==============================================" -ForegroundColor Cyan
Write-Host "   Gnyida - Building Minimum Installer      " -ForegroundColor Cyan
Write-Host "   (net48-windows, framework-dependent)       " -ForegroundColor Cyan
Write-Host "==============================================" -ForegroundColor Cyan

# 0. Read version from single source of truth
$VersionFile = Join-Path $PSScriptRoot "..\version.txt"
$Version = (Get-Content $VersionFile -Raw).Trim()
Write-Host "Version: $Version" -ForegroundColor Green

# 0.1 Stamp all .csproj files with the version
$CsprojFiles = Get-ChildItem (Join-Path $PSScriptRoot "..") -Recurse -Filter "*.csproj" |
    Where-Object { $_.FullName -notmatch '[\\/]tools[\\/]' }
# Set-Content truncates the file before writing. If another process (an MSBuild/dotnet build
# server node, an IDE language server, AV or file monitoring) holds the file, the write fails
# after the truncate and leaves a 0-byte .csproj ("Root element is missing"). So: never touch a
# file whose version is already current, write the new content to a temp file and swap it in
# with File.Replace (the original stays intact if anything fails), and retry briefly on a lock.
function Write-FileSafely([string]$Path, [string]$Content) {
    $temp = "$Path.stamp.tmp"
    $backup = "$Path.stamp.bak"
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    for ($attempt = 1; $attempt -le 10; $attempt++) {
        try {
            [System.IO.File]::WriteAllText($temp, $Content, $utf8NoBom)
            [System.IO.File]::Replace($temp, $Path, $backup)
            Remove-Item $backup -Force -ErrorAction SilentlyContinue
            return
        }
        catch {
            Remove-Item $temp -Force -ErrorAction SilentlyContinue
            if ($attempt -eq 10) { throw "Could not update $Path (file is locked by another process): $($_.Exception.Message)" }
            Start-Sleep -Milliseconds 500
        }
    }
}

$stamped = 0
foreach ($csproj in $CsprojFiles) {
    $content = [System.IO.File]::ReadAllText($csproj.FullName)
    if ([string]::IsNullOrWhiteSpace($content)) {
        throw "$($csproj.FullName) is empty. Restore it (git checkout -- <file>) before building."
    }
    if ($content -match '<Version>') {
        $updated = $content -replace '<Version>[^<]+</Version>', "<Version>$Version</Version>"
        if ($updated -ne $content) {
            Write-FileSafely $csproj.FullName $updated
            $stamped++
        }
    }
}
Write-Host "Stamped project versions to $Version ($stamped file(s) changed)" -ForegroundColor Yellow

# 0.2 Stamp Inno Setup script
$SetupScript = Join-Path $PSScriptRoot "setup.iss"
$issContent = [System.IO.File]::ReadAllText($SetupScript)
$issContent = $issContent -replace 'AppVersion=.*', "AppVersion=$Version"
$issContent = $issContent -replace 'VersionInfoVersion=.*', "VersionInfoVersion=$Version.0"
$issContent = $issContent -replace 'VersionInfoProductVersion=.*', "VersionInfoProductVersion=$Version.0"
$issContent = $issContent -replace 'VersionInfoOriginalFileName=.*', "VersionInfoOriginalFileName=GnyidaSetup-$Version.exe"
$issContent = $issContent -replace 'OutputBaseFilename=GnyidaSetup-.*', "OutputBaseFilename=GnyidaSetup-$Version"
[System.IO.File]::WriteAllText($SetupScript, $issContent)

if ($StampOnly) {
    Write-Host "Version metadata stamped; installer build deferred to Windows." -ForegroundColor Yellow
    return
}

# 1. Clean previous publish folder + leftover Setup EXEs from older versions
$PublishDir = Join-Path $PSScriptRoot "..\publish"
$SrcDir = Join-Path $PSScriptRoot "..\src"
Write-Host "Cleaning publish outputs..." -ForegroundColor Yellow
if (Test-Path $PublishDir) {
    Remove-Item -Path $PublishDir -Recurse -Force -ErrorAction SilentlyContinue
}
Get-ChildItem $PSScriptRoot -Filter "GnyidaSetup-*.exe" -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -ne "GnyidaSetup-$Version.exe" } |
    ForEach-Object {
        Write-Host "Removing old installer $($_.Name)" -ForegroundColor Yellow
        Remove-Item $_.FullName -Force
    }
Get-ChildItem $PSScriptRoot -Filter "*.old" -ErrorAction SilentlyContinue |
    ForEach-Object { Remove-Item $_.FullName -Force }

$Dotnet = "C:\Program Files\dotnet\dotnet.exe"
if (-not (Test-Path $Dotnet)) { $Dotnet = "dotnet" }

# 2. Publish Service - framework-dependent net48 (small; uses installed .NET 4.8)
Write-Host "Publishing Gnyida Service (net48-windows, framework-dependent)..." -ForegroundColor Yellow
$ServiceProj = Join-Path $PSScriptRoot "..\src\Gnyida.Service\Gnyida.Service.csproj"
$ServiceOut = Join-Path $PublishDir "service"
& $Dotnet publish $ServiceProj -c Release -f net48-windows -o $ServiceOut
if ($LASTEXITCODE -ne 0) { throw "Service publish failed" }

# 3. Publish Agent - framework-dependent net48
Write-Host "Publishing Gnyida Agent (net48-windows, framework-dependent)..." -ForegroundColor Yellow
$AgentProj = Join-Path $PSScriptRoot "..\src\Gnyida.Agent\Gnyida.Agent.csproj"
$AgentOut = Join-Path $PublishDir "agent"
# Agent is published for the win-x64 RID (framework-dependent, NOT self-contained) so the
# SDK resolves the x64 WebView2Loader.dll to the publish root. The Agent process is x64
# (its ML.NET natives are x64); a no-RID publish would drop the x86 loader at the root -
# wrong bitness - and WebView2 would silently fall back to the legacy IE11 WebBrowser forever.
# AgentDashboardForm still degrades gracefully if the Edge WebView2 *Runtime* is absent.
& $Dotnet publish $AgentProj -c Release -f net48-windows -r win-x64 --self-contained false -o $AgentOut
if ($LASTEXITCODE -ne 0) { throw "Agent publish failed" }

# 3-WebView2. Verify the correct-bitness native loader reached the publish root.
$WebView2Root = Join-Path $AgentOut "WebView2Loader.dll"
if (Test-Path $WebView2Root) {
    Write-Host "x64 WebView2Loader.dll present at Agent root" -ForegroundColor Yellow
} else {
    # Last-resort copy from the RID native folder if the SDK layout changes.
    $WebView2X64 = Join-Path $AgentOut "runtimes\win-x64\native\WebView2Loader.dll"
    if (Test-Path $WebView2X64) {
        Copy-Item $WebView2X64 -Destination $WebView2Root -Force
        Write-Host "Copied x64 WebView2Loader.dll to Agent root" -ForegroundColor Yellow
    } else {
        Write-Host "WARNING: WebView2Loader.dll missing - dashboard will use legacy WebBrowser" -ForegroundColor Red
    }
}

# 3-AutoRotate. Publish standalone GnyidaAutoRotate tool - framework-dependent net48
Write-Host "Publishing Gnyida AutoRotate (net48-windows, framework-dependent)..." -ForegroundColor Yellow
$AutoRotateProj = Join-Path $PSScriptRoot "..\tools\Gnyida.AutoRotate\Gnyida.AutoRotate.csproj"
$AutoRotateOut = Join-Path $PublishDir "autorotate"
& $Dotnet publish $AutoRotateProj -c Release -f net48-windows -o $AutoRotateOut
if ($LASTEXITCODE -ne 0) { throw "AutoRotate publish failed" }

# Online CVE/PoC companion; monitoring executables retain their offline policy.
$ExploitShieldProj = Join-Path $PSScriptRoot "..\tools\Gnyida.ExploitShield\Gnyida.ExploitShield.csproj"
$ExploitShieldOut = Join-Path $PublishDir "exploitshield"
& $Dotnet publish $ExploitShieldProj -c Release -f net48-windows -o $ExploitShieldOut
if ($LASTEXITCODE -ne 0) { throw "ExploitShield publish failed" }
# Optional script-blocking companion (installer task, off by default).
$ScriptKiddieShieldProj = Join-Path $PSScriptRoot "..\tools\Gnyida.ScriptKiddieShield\Gnyida.ScriptKiddieShield.csproj"
$ScriptKiddieShieldOut = Join-Path $PublishDir "scriptkiddieshield"
& $Dotnet publish $ScriptKiddieShieldProj -c Release -f net48-windows -o $ScriptKiddieShieldOut
if ($LASTEXITCODE -ne 0) { throw "ScriptKiddieShield publish failed" }


# 3a. Icon + version.txt
Write-Host "Deploying Gnyida.ico and version.txt..." -ForegroundColor Yellow
$IconSource = Join-Path $PSScriptRoot "assets\Gnyida.ico"
if (-not (Test-Path $IconSource)) {
    $IconSource = Join-Path $PSScriptRoot "..\assets\Gnyida.ico"
}
if (Test-Path $IconSource) {
    Copy-Item $IconSource -Destination (Join-Path $AgentOut "Gnyida.ico") -Force
    Copy-Item $IconSource -Destination (Join-Path $ServiceOut "Gnyida.ico") -Force
}
Copy-Item $VersionFile -Destination (Join-Path $AgentOut "version.txt") -Force
Copy-Item $VersionFile -Destination (Join-Path $ServiceOut "version.txt") -Force

# 3b. Offline PE/URL ML models
$MlModelsSrc = Join-Path $PSScriptRoot "..\src\Gnyida.Core\MlModels"
foreach ($target in @("service", "agent")) {
    $dest = Join-Path $PublishDir "$target\MlModels"
    if (Test-Path $MlModelsSrc) {
        New-Item -ItemType Directory -Path $dest -Force | Out-Null
        Get-ChildItem $MlModelsSrc -Filter "*.zip" -ErrorAction SilentlyContinue | ForEach-Object {
            Copy-Item $_.FullName -Destination $dest -Force
            Write-Host "Copied ML model $($_.Name) -> $target\MlModels" -ForegroundColor Yellow
        }
    }
}

# 3c. LGPO.exe and GSecurity.inf - shipped as plain files, NOT embedded in the assembly.
#     Embedding a PE inside a DLL triggers AV dropper heuristics. These files are
#     placed beside the service/agent EXE and loaded at runtime from the install directory.
$HardeningResourcesSrc = Join-Path $PSScriptRoot "..\src\Gnyida.Core\HardeningResources"
foreach ($target in @("service", "agent")) {
    $dest = Join-Path $PublishDir $target
    foreach ($hardeningFile in @("LGPO.exe", "GSecurity.inf")) {
        $src = Join-Path $HardeningResourcesSrc $hardeningFile
        if (Test-Path $src) {
            Copy-Item $src -Destination $dest -Force
            Write-Host "Copied $hardeningFile -> $target\" -ForegroundColor Yellow
        }
    }
}

# 3d. Trim shipped bloat from each publish tree (~2 MB off the installer).
#     Two things leaked into the published payload over time:
#       * A duplicate HardeningResources\ subfolder (LGPO.exe + GSecurity.inf again) that
#         dotnet publish emits as content. The runtime loads LGPO/GSecurity from the install
#         ROOT (AppContext.BaseDirectory, see HardeningModule.ApplyLgpoSecurityPolicy), never
#         from HardeningResources\, so that whole subfolder is dead weight (~0.9 MB x2 trees).
#       * *.pdb debug symbols, which framework-dependent publish includes by default and which
#         have no place in an end-user release installer (~1 MB).
#     Removing them is loss-free: the root LGPO.exe/GSecurity.inf the code actually reads are
#     kept by the copy step above.
foreach ($target in @("service", "agent")) {
    $dest = Join-Path $PublishDir $target

    $hrDir = Join-Path $dest "HardeningResources"
    if (Test-Path $hrDir) {
        Remove-Item -Path $hrDir -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "Pruned unused HardeningResources\ from $target\" -ForegroundColor Yellow
    }

    Get-ChildItem $dest -Filter "*.pdb" -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
        Remove-Item -Path $_.FullName -Force -ErrorAction SilentlyContinue
    }
    Write-Host "Pruned *.pdb from $target\" -ForegroundColor Yellow
}

# GVPN is a separate project (its own repository and installer). Gnyida no longer builds,
# bundles or installs it; setup only migrates a previously bundled copy out of {app}\GVPN.
# Remove a stale staging folder so an old GVPN payload can never ship inside this installer.
$GvpnOut = Join-Path $PublishDir "gvpn"
if (Test-Path $GvpnOut) { Remove-Item $GvpnOut -Recurse -Force }

# 3e. Sign published binaries with Authenticode
Write-Host "Signing published binaries..." -ForegroundColor Yellow
$SignScript = Join-Path $PSScriptRoot "..\tools\sign-binaries.ps1"
# Signing used to be skipped silently when this script was missing. It now always runs and
# prints a prominent UNSIGNED BUILD warning (or fails with GNYIDA_REQUIRE_SIGNING=1).
if (-not (Test-Path $SignScript)) { throw "Signing script missing: $SignScript" }
& $SignScript -TargetDirectory $PublishDir
if ($LASTEXITCODE -ne 0) { throw "Binary signing failed (GNYIDA_REQUIRE_SIGNING is set)" }

# 4. Locate Inno Setup Compiler
Write-Host "Locating Inno Setup compiler..." -ForegroundColor Yellow
$DefaultIsccPaths = @(
    # Prefer Inno 6 stub (often quieter on ML AV than Inno 7); user-local install first
    (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe"),
    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
    "C:\Program Files\Inno Setup 6\ISCC.exe",
    "C:\Program Files (x86)\Inno Setup 7\ISCC.exe",
    "C:\Program Files\Inno Setup 7\ISCC.exe"
)

$IsccPath = $null
# 3.7.1: an explicitly verified compiler (release CI sets this after hash + signature checks) wins.
if ($env:GNYIDA_ISCC) {
    if (-not (Test-Path -LiteralPath $env:GNYIDA_ISCC)) { throw "GNYIDA_ISCC points to a missing file: $env:GNYIDA_ISCC" }
    $IsccPath = $env:GNYIDA_ISCC
}
foreach ($Path in $DefaultIsccPaths) {
    if ($IsccPath) { break }
    if (Test-Path $Path) {
        $IsccPath = $Path
        break
    }
}
if (-not $IsccPath) {
    $IsccPath = Get-Command ISCC.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
}
if (-not $IsccPath) {
    Write-Host "ERROR: Inno Setup compiler (ISCC.exe) was not found." -ForegroundColor Red
    Write-Host "Install Inno Setup 6: https://jrsoftware.org/isdl.php" -ForegroundColor Red
    Exit 1
}
Write-Host "Found Inno Setup at: $IsccPath" -ForegroundColor Green

# 5. Compile installer
Write-Host "Compiling installer with Inno Setup..." -ForegroundColor Yellow
# Inno Setup 7 quirk: if the output exe already exists, icon embedding may be skipped.
# Always delete the previous output before compiling.
$PreviousInstaller = Join-Path $PSScriptRoot "GnyidaSetup-$Version.exe"
if (Test-Path $PreviousInstaller) { Remove-Item $PreviousInstaller -Force }
# Windows PowerShell treats redirected native stderr (including translation
# fallback warnings) as terminating errors. Preserve diagnostics and check ISCC's exit code.
$compilerLog = [IO.Path]::GetTempFileName()
try {
    $compiler = Start-Process -FilePath $IsccPath -ArgumentList ('"' + $SetupScript + '"') -Wait -PassThru -WindowStyle Hidden -RedirectStandardError $compilerLog
    if ((Get-Item -LiteralPath $compilerLog).Length) { Get-Content -LiteralPath $compilerLog | Write-Warning }
    if ($compiler.ExitCode -ne 0) { throw "ISCC failed with exit code $($compiler.ExitCode)" }
} finally {
    Remove-Item -LiteralPath $compilerLog -Force
}

$InstallerPath = Join-Path $PSScriptRoot "GnyidaSetup-$Version.exe"
if (-not (Test-Path $InstallerPath)) {
    throw "Installer not produced at $InstallerPath"
}

# 5a. Sign produced installer (GnyidaSetup-*.exe lives in the installer folder)
& $SignScript -TargetDirectory $PSScriptRoot
if ($LASTEXITCODE -ne 0) { throw "Installer signing failed (GNYIDA_REQUIRE_SIGNING is set)" }

$sizeMb = [math]::Round((Get-Item $InstallerPath).Length / 1MB, 2)
Write-Host "==============================================" -ForegroundColor Green
Write-Host "Build completed successfully!" -ForegroundColor Green
Write-Host "Installer: installer\GnyidaSetup-$Version.exe ($sizeMb MB)" -ForegroundColor Green
Write-Host "Runtime:   .NET Framework 4.8 (framework-dependent)" -ForegroundColor Green
Write-Host "==============================================" -ForegroundColor Green

# 6. Copy to releases/ for GitHub upload unless this is a local-only installer build.
$InstallerPath = Join-Path $PSScriptRoot "GnyidaSetup-$Version.exe"
if ($LocalOnly) {
    Write-Host "Local-only build: leaving installer at installer\GnyidaSetup-$Version.exe; no releases folder created." -ForegroundColor Green
    return
}

$ReleasesDir = Join-Path $PSScriptRoot "..\releases\$Version"
if (-not (Test-Path $ReleasesDir)) { New-Item -ItemType Directory -Path $ReleasesDir -Force | Out-Null }
Copy-Item $InstallerPath -Destination $ReleasesDir -Force
Write-Host "Copied installer to releases\$Version\" -ForegroundColor Green
