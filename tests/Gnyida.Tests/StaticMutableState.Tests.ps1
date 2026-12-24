# Ratchet test for the "no static mutable state" constraint (docs/constraints.md).
#
# The audited declarations below predate the constraint and are deliberate: interlocked throttle
# timestamps, process-wide shutdown markers, capability probes, UI caches and test seams. They are
# grandfathered so they can be retired incrementally. The ratchet has two directions:
#   - a NEW mutable static that is not in the baseline FAILS the build;
#   - removing one from the code should be followed by removing it from the baseline here.
#
# Detection: fields with initializers and auto-properties with setters. Expression-bodied members
# (=>) and static readonly/const are not stored mutable state and are ignored. Line numbers are
# deliberately not part of the baseline: declarations move when files change.
$ErrorActionPreference = "Stop"
$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\.."))

$baseline = @(
    "src/Gnyida.Agent/ProtectionSummary.cs|_cached",
    "src/Gnyida.Agent/ProtectionSummary.cs|_cachedAtUtc",
    "src/Gnyida.Agent/WebDashboardService.cs|SessionToken",
    "src/Gnyida.Core/ModuleProvenance.cs|ParentResolver",
    "src/Gnyida.Core/ModuleProvenance.cs|CreationTimeResolver",
    "src/Gnyida.Core/ModuleProvenance.cs|UtcNow",
    "src/Gnyida.Core/ProxyAuthHelper.cs|PinValidationRelaxedForTests",
    "src/Gnyida.Core/ResponsePolicy.cs|_ancestryCache",
    "src/Gnyida.Core/ResponsePolicy.cs|_lastSweepTicks",
    "src/Gnyida.Core/ServicingWindow.cs|_lastActiveTicksUtc",
    "src/Gnyida.Core/ShutdownContext.cs|_reason",
    "src/Gnyida.Core/ShutdownContext.cs|_markedAtUtcTicks",
    "src/Gnyida.Core/SystemCapabilities.cs|_wmi",
    "src/Gnyida.Core/SystemCapabilities.cs|_etw",
    "src/Gnyida.Core/SystemCapabilities.cs|_eventLog",
    "src/Gnyida.Core/SystemCapabilities.cs|_perfCounters",
    "src/Gnyida.Core/SystemCapabilities.cs|_managementAssembly",
    "src/Gnyida.Core/WmiPersistenceSignals.cs|_lastHostileUtcTicks",
    "src/Gnyida.Core/WmiPersistenceSignals.cs|_ticks",
    "src/Gnyida.Core/WmiPersistenceSignals.cs|_pid",
    "src/Gnyida.Core/WmiPersistenceSignals.cs|_name",
    "tools/Gnyida.ScriptKiddieShield/Policy.cs|Hosted"
)

$fieldRx = '^\s*(?:public|private|internal|protected)\s+static\s+(?!readonly\b|const\b)[\w<>\[\],? ]+?\s+(\w+)\s*(?:=[^=>]|;\s*(?://.*)?$)'
$propRx  = '^\s*(?:public|private|internal|protected)\s+static\s+(?!readonly\b|const\b)[\w<>\[\],? ]+?\s+(\w+)\s*\{[^}]*\bset\s*;'

$found = @{}
foreach ($dir in @("src", "tools")) {
    foreach ($file in (Get-ChildItem -Recurse -Filter *.cs (Join-Path $repoRoot $dir) | Where-Object { $_.FullName -notmatch '\\(obj|bin)\\' })) {
        $relative = $file.FullName.Substring($repoRoot.Length + 1) -replace '\\', '/'
        foreach ($line in (Get-Content $file.FullName)) {
            if ($line -match $fieldRx -or $line -match $propRx) {
                $found["$relative|$($Matches[1])"] = $true
            }
        }
    }
}

$unexpected = @($found.Keys | Where-Object { $baseline -notcontains $_ } | Sort-Object)
if ($unexpected.Count -gt 0) {
    Write-Host "FAIL: new mutable static state violates the no-static-mutable-state constraint:"
    $unexpected | ForEach-Object { Write-Host "  $_" }
    Write-Host "Inject the state through DI instead, or (rarely) get owner sign-off and add it to the audited baseline in $PSCommandPath."
    exit 1
}

$retired = @($baseline | Where-Object { -not $found.ContainsKey($_) })
if ($retired.Count -gt 0) {
    Write-Host "NOTE: baseline entries no longer present in code - remove them from the baseline:"
    $retired | ForEach-Object { Write-Host "  $_" }
}

Write-Host "Static mutable state ratchet passed: $($found.Count) audited declaration(s), no new ones."
exit 0
