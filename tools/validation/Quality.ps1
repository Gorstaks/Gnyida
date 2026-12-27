[CmdletBinding()]
param([string]$Previous,[string]$OutputDirectory="$PSScriptRoot\..\..\TestResults\Quality")
$ErrorActionPreference='Stop'
$root = (Resolve-Path "$PSScriptRoot\..\..").Path
$exe = "$root\tools\Gnyida.Diagnostics\bin\Release\net48-windows\Gnyida.Diagnostics.exe"
$null = New-Item -ItemType Directory -Force -Path $OutputDirectory
$results = foreach ($case in 'desktop','correlation') {
    $fixture = "$root\tests\$case.jsonl"
    $expected = if ($case -eq 'desktop') { 0 } else { 1 }
    $process = [Diagnostics.Process]::new()
    $process.StartInfo.FileName = $exe
    $process.StartInfo.UseShellExecute = $false
    $process.StartInfo.RedirectStandardOutput = $true
    $process.StartInfo.CreateNoWindow = $true
    $process.StartInfo.Arguments = 'replay "' + $fixture + '"'
    try {
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $null = $process.Start()
        $read = $process.StandardOutput.ReadToEndAsync()
        $peak = 0L
        $cpu = 0
        while (!$process.WaitForExit(20)) {
            $process.Refresh()
            if (!$process.HasExited) {
                $peak = [Math]::Max($peak,$process.PeakWorkingSet64)
                $cpu = $process.TotalProcessorTime.TotalMilliseconds
            }
        }
        $timer.Stop()
        if ($process.ExitCode) { throw "Replay failed: $case" }
        $raw = $read.GetAwaiter().GetResult()
    } finally { $process.Dispose() }
    $report = $raw | ConvertFrom-Json
    $path = Join-Path $OutputDirectory "$case.json"
    $changes = $null
    if ($Previous) {
        $prior = Join-Path $Previous "$case.json"
        if ((Resolve-Path $prior).Path -eq [IO.Path]::GetFullPath($path)) { throw 'Use a separate output directory' }
        $baseline = Get-Content -LiteralPath $prior -Raw | ConvertFrom-Json
        if ($baseline.InputSha256 -ne $report.InputSha256) { throw 'Fixture fingerprint changed' }
        $changes = @()
        for ($i=0; $i -lt $report.Steps.Count; $i++) {
            $before = $baseline.Steps[$i].ScoreCard
            $after = $report.Steps[$i].ScoreCard
            if ($before.Decision -ne $after.Decision -or $before.TotalScore -ne $after.TotalScore) { $changes += $i }
        }
    }
    [IO.File]::WriteAllText([IO.Path]::GetFullPath($path),$raw)
    [pscustomobject]@{
        Fixture=$case; Engine=$report.EngineVersion; ChangedSteps=$changes
        Expected=$expected; Actual=$report.Composites.Count; ReplayWallMs=$timer.ElapsedMilliseconds
        SampledCpuMs=$cpu; SampledPeakBytes=$peak
        Passed=($report.InputCount -eq 3 -and $report.Composites.Count -eq $expected -and
            !@($report.Composites | Where-Object AuthorizedResponse -ne 'LogOnly').Count)
    }
}
$results | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $OutputDirectory summary.json) -Encoding UTF8
$results
if (@($results | Where-Object { !$_.Passed }).Count) { throw 'Correlation regression' }
