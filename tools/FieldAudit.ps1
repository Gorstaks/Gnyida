# Local inventory only. No installation or policy changes.
[CmdletBinding()]
param([string]$Baseline, [string]$Save)
$ErrorActionPreference = 'Stop'
$inventory = [Collections.Generic.List[object]]::new()
$failures = [Collections.Generic.List[string]]::new()
function Read-InventorySection($Kind, [scriptblock]$Collect) {
    try {
        & $Collect | Sort-Object -Unique | ForEach-Object {
            $inventory.Add([pscustomobject]@{Machine=$env:COMPUTERNAME;Kind=$Kind;Value=[string]$_})
        }
    } catch {
        $failures.Add($Kind)
        Write-Warning "$Kind unavailable: $_"
    }
}
Read-InventorySection Applications {
    Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' |
        Where-Object DisplayName | ForEach-Object { "$($_.DisplayName) $($_.DisplayVersion)" }
}
$images = @{}
Read-InventorySection Processes {
    $procs = Get-CimInstance Win32_Process
    foreach ($p in $procs) { $images[[int]$p.ProcessId] = if ($p.ExecutablePath) { $p.ExecutablePath } else { $p.Name } }
    foreach ($p in $procs) { "$($images[[int]$p.ParentProcessId]) -> $($images[[int]$p.ProcessId])" }
}
Read-InventorySection Connections {
    Get-NetTCPConnection | Where-Object State -eq Established | ForEach-Object {
        "$($images[[int]$_.OwningProcess]) -> $($_.RemoteAddress):$($_.RemotePort)"
    }
}
Read-InventorySection Services {
    Get-CimInstance Win32_Service | ForEach-Object { "$($_.Name) $($_.StartMode) $($_.PathName)" }
}
Read-InventorySection Startup {
    Get-CimInstance Win32_StartupCommand | ForEach-Object { "$($_.Location) $($_.Name) $($_.Command)" }
}
Read-InventorySection Tasks {
    Get-ScheduledTask | ForEach-Object {
        $task = $_
        foreach ($action in $task.Actions) {
            "$($task.TaskPath)$($task.TaskName) $($task.State -eq 'Disabled') $($action.Execute) $($action.Arguments) $($action.ClassId)"
        }
    }
}
if ($Baseline) {
    $old = @(Import-Csv -LiteralPath $Baseline)
    if (!$old.Count -or @($old | Where-Object Machine -ne $env:COMPUTERNAME).Count) { throw 'Expected a baseline from this computer.' }
}
if ($Save) {
    if ($failures.Count -or !$inventory.Count) { throw 'Incomplete collection. Baseline not saved.' }
    $inventory | Export-Csv -LiteralPath $Save -NoTypeInformation -Encoding UTF8 -NoClobber
}
if (!$Baseline) { return $inventory }

$valid = @($old | Where-Object { $_.Kind -notin $failures })
Compare-Object -ReferenceObject $valid -DifferenceObject $inventory.ToArray() -Property Kind,Value |
    Select-Object Kind,Value,@{n='Change';e={if ($_.SideIndicator -eq '=>') {'New'} else {'No longer observed'}}},
        @{n='Tier';e={'Tier2Indicator'}},@{n='Action';e={'LogOnly'}}
