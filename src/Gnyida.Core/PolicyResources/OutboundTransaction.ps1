function Get-LocalProfiles {
    Get-NetFirewallProfile -PolicyStore PersistentStore | Sort-Object Name | ForEach-Object {
        [pscustomobject]@{Name=[string]$_.Name; Action=[string]$_.DefaultOutboundAction; Log=[string]$_.LogBlocked}
    }
}

function New-PolicyRule($Rule,$Prefix) {
    $id = $Prefix + $Rule.Id
    $argsMap = @{Name=$id; DisplayName=$id; Enabled='True'; Direction='Outbound'; Action='Allow'; Profile='Any'; PolicyStore='PersistentStore'}
    foreach ($attribute in @('Service','Program','PolicyAppId','Protocol','LocalPort','RemotePort','IcmpType','RemoteAddress')) {
        if ($Rule.PSObject.Properties[$attribute]) { $argsMap[$attribute]=$Rule.$attribute }
    }
    New-NetFirewallRule @argsMap | Out-Null
}

function Restore-OutboundState($State, [switch]$KeepDeny) {
    if ($State.Version -ne 1 -or $State.Prefix -notmatch '^OwnerEgress-[a-f0-9]{32}-$' -or
        $State.Profiles.Count -ne 3 -or ($State.Profiles.Name -join ',') -ne 'Domain,Private,Public') { throw 'Invalid recovery record' }
    $failures = @()
    # Invalidate the previous gateway before changing any permits. Keep Snapshot for recovery.
    if ($State.InternetMode) {
        $record = Get-ItemProperty -LiteralPath $stateKey -ErrorAction Stop
        if ($record.Activated -and $record.Activated -cne $State.Prefix) { throw 'Another deployment is active.' }
        foreach ($field in 'Activated','RuleDigest') {
            if ($record.PSObject.Properties[$field]) {
                Remove-ItemProperty -LiteralPath $stateKey -Name $field -ErrorAction Stop
            }
        }
        $record = Get-ItemProperty -LiteralPath $stateKey -ErrorAction Stop
        if ($record.Activated -or $record.RuleDigest) { throw 'Previous activation is still present.' }
    }
    foreach ($profile in $State.Profiles) {
        if ($KeepDeny) { continue }
        try {
            $current = Get-NetFirewallProfile -Name $profile.Name -PolicyStore PersistentStore
            $changes = @{Name=$profile.Name; PolicyStore='PersistentStore'}
            if ("$($current.DefaultOutboundAction)" -eq 'Block') { $changes.DefaultOutboundAction=$profile.Action }
            if ("$($current.LogBlocked)" -eq 'True') { $changes.LogBlocked=$profile.Log }
            if ($changes.Count -gt 2) { Set-NetFirewallProfile @changes }
        } catch { $failures += $_.Exception.Message }
    }
    $local = @(Get-NetFirewallRule -PolicyStore PersistentStore -Direction Outbound | Where-Object { "$($_.Action)" -eq 'Allow' })
    foreach ($rule in $local) {
        try {
            if ($rule.Name.StartsWith($State.Prefix,[StringComparison]::Ordinal)) {
                if ($rule.Name -cnotin $State.Expected) { throw "Unrecognized deployment rule: $($rule.Name)" }
                $rule | Remove-NetFirewallRule -ErrorAction Stop
            } elseif ($rule.Name -in $State.Suspended -and "$($rule.Enabled)" -eq 'False') {
                $entry = $State.Existing | Where-Object Name -eq $rule.Name
                if (!$entry -or (Get-PolicyDigest (Get-RuleInventory $rule)) -ne $entry.Fingerprint) { throw "Rule changed since backup: $($rule.Name)" }
                $rule | Enable-NetFirewallRule
            }
        } catch { $failures += $_.Exception.Message }
    }
    $remaining = @(Get-NetFirewallRule -PolicyStore PersistentStore -Direction Outbound)
    foreach ($name in $State.Suspended) {
        if (!@($remaining | Where-Object { $_.Name -eq $name -and "$($_.Enabled)" -eq 'True' }).Count) { $failures += "Permit not restored: $name" }
    }
    if (@($remaining | Where-Object { $_.Name.StartsWith($State.Prefix,[StringComparison]::Ordinal) }).Count) { $failures += 'Temporary rules remain' }
    $effective = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound -ErrorAction Stop)
    if (@($effective | Where-Object { $_.Name.StartsWith($State.Prefix,[StringComparison]::Ordinal) }).Count) {
        $failures += 'Previous deployment still present in effective policy'
    }
    if ($KeepDeny) {
        if ($failures.Count) { throw ($failures -join '; ') }
        return
    }
    foreach ($profile in Get-LocalProfiles) {
        $prior = $State.Profiles | Where-Object Name -eq $profile.Name
        if ($profile.Action -ne $prior.Action -or $profile.Log -ne $prior.Log) { $failures += "Profile differs from snapshot: $($profile.Name)" }
    }
    if ($failures.Count) { throw ($failures -join '; ') }
    Remove-ItemProperty -LiteralPath $stateKey -Name Snapshot
}

function Test-EffectivePermit($Expected,$Observed) {
    foreach ($key in @('Service','Program','Protocol','LocalPort','RemotePort','RemoteAddress','IcmpType','PolicyAppId')) {
        if (!$Expected.PSObject.Properties[$key]) { continue }
        $field = if ($key -eq 'PolicyAppId') { 'AppId' } else { $key }
        $wanted = @($Expected.$key | ForEach-Object { [string]$_ } | Sort-Object)
        $found = @($Observed.$field | ForEach-Object { ([string]$_) -replace ':Any$','' } | Sort-Object)
        if ($key -eq 'Program') { $found = @($found | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) }) }
        if (($wanted -join ',') -ne ($found -join ',')) { return $false }
    }
    return $true
}

function Invoke-OutboundTransaction($Audit, [string]$InternetMode = '', $Prior = $null) {
    $preserve = $InternetMode -eq 'Unrestricted'
    if (!$ReplaceReviewedLocalAllows) { throw 'Explicit acknowledgement of the local permit replacement is required.' }
    if (!$ReviewId -or $ReviewId -cne $Audit.ReviewId) { throw 'Run Audit and review the current policy first.' }
    if ($Audit.Blockers.Count) { throw ($Audit.Blockers -join '; ') }
    if ($env:SESSIONNAME -like 'RDP*' -or $PSSenderInfo) { throw 'Use the local console.' }
    if (!$Prior -and (Get-ItemProperty -LiteralPath $stateKey -Name Snapshot -ErrorAction SilentlyContinue)) { throw 'Restore the previous deployment first.' }
    $prefix = 'OwnerEgress-' + [guid]::NewGuid().ToString('N') + '-'
    $local = @(Get-NetFirewallRule -PolicyStore PersistentStore -Direction Outbound | Where-Object { "$($_.Enabled)" -eq 'True' -and "$($_.Action)" -eq 'Allow' } | Sort-Object Name)
    if ($local.Count -ne $Audit.Plan.ExistingAllows.Count -or ($local.Count -and (Compare-Object @($local.Name) @($Audit.Plan.ExistingAllows.Name)))) { throw 'Active and local permit sets differ.' }
    $exceptions = @($Audit.Plan.ExistingAllows | Where-Object { Test-BroadWiFiDirectPermit $_ } | ForEach-Object Name)
    $suspend = @($local | Where-Object { !$preserve -or $_.Name -in $exceptions })
    $saved = @(Get-RuleInventory $suspend | ForEach-Object { [pscustomobject]@{Name=$_.Name;Fingerprint=Get-PolicyDigest $_} })
    $state = [pscustomobject]@{Version=1; Prefix=$prefix; ReviewId=$ReviewId; Profiles=@(Get-LocalProfiles)
        InternetMode=$InternetMode; Existing=$saved; Suspended=@($suspend | ForEach-Object Name);
        Expected=@($Audit.Plan.Proposed | ForEach-Object { $prefix + $_.Id }); StartedUtc=[DateTime]::UtcNow.ToString('o'); Mode=$Mode}
    if ($InternetMode -in 'Emergency','Balanced','Restricted') { $state | Add-Member -NotePropertyName SitePolicy -NotePropertyValue 1 }
    if ($Prior) { $state.Profiles = $Prior.Profiles }
    if (!(Test-Path -LiteralPath $stateKey)) { New-Item -Path $stateKey | Out-Null }
    $payload = ConvertTo-Json $state -Depth 8 -Compress
    if ($Prior) { Set-ItemProperty -LiteralPath $stateKey -Name Snapshot -Value $payload }
    else { New-ItemProperty -LiteralPath $stateKey -Name Snapshot -PropertyType String -Value $payload | Out-Null }
    if ((Get-ItemPropertyValue -LiteralPath $stateKey -Name Snapshot) -cne $payload) { throw 'Recovery record verification failed' }
    $keep = $false
    try {
        # Suspend only the reviewed local allow set. Preserve all explicit blocks, inbound policy and IPsec.
        foreach ($rule in $suspend) { $rule | Disable-NetFirewallRule }
        $expected = @()
        if ($preserve) { $expected = @($local | Where-Object Name -NotIn $exceptions | ForEach-Object Name) }
        foreach ($rule in $Audit.Plan.Proposed) {
            New-PolicyRule $rule $prefix
            $expected += $prefix + $rule.Id
        }
        Set-NetFirewallProfile -PolicyStore PersistentStore -Name Domain,Private,Public -DefaultOutboundAction Block -LogBlocked True
        $effective = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
        if ($effective.Count -ne 3 -or @($effective | Where-Object { "$($_.DefaultOutboundAction)" -ne 'Block' -or "$($_.Enabled)" -ne 'True' -or "$($_.LogBlocked)" -ne 'True' }).Count) {
            throw 'Effective profile verification failed'
        }
        $actual = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound | Where-Object { "$($_.Enabled)" -eq 'True' -and "$($_.Action)" -eq 'Allow' })
        if ($actual.Count -ne $expected.Count -or @($actual | Where-Object { $_.Name -notin $expected -or "$($_.PrimaryStatus)" -eq 'Error' }).Count) { throw 'Effective allow set differs from plan' }
        foreach ($permit in $Audit.Plan.Proposed) {
            $matching = @($actual | Where-Object Name -eq ($prefix + $permit.Id))
            if ($matching.Count -ne 1 -or !(Test-EffectivePermit $permit (Get-RuleInventory $matching))) {
                throw "Effective filters failed verification: $($permit.Id)"
            }
        }
        if ($Mode -eq 'Trial') {
            Write-Host 'Local trial active for 60 seconds. Keep this process open for automatic restore.'
            Start-Sleep -Seconds 60
        } else {
            Write-Host 'Owner policy applied. Run -Mode Restore to undo.'
            if ($InternetMode) {
                $owned=@(Get-RuleInventory @($actual | Where-Object { $_.Name.StartsWith($prefix,[StringComparison]::Ordinal) }) | Sort-Object Name)
                Set-ItemProperty -LiteralPath $stateKey -Name RuleDigest -Value (Get-PolicyDigest $owned)
                Set-ItemProperty -LiteralPath $stateKey -Name Activated -Value $prefix
            }
            $keep = $true
        }
    } finally { if (!$keep) { Restore-OutboundState $state -KeepDeny:($null -ne $Prior) } }
}
