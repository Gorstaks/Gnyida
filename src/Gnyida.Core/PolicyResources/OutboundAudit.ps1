# Fixed machine-wide discovery. Nothing in this resource can change a rule or deploy a tag.
function Test-BrowserLocation([string]$Path) {
    $trusted = @('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $item = Get-Item -LiteralPath $Path -Force
    while ($item -and $item.FullName -ne [IO.Path]::GetPathRoot($Path)) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
        $acl = Get-Acl -LiteralPath $item.FullName
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { return $false }
        foreach ($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
            if ($ace.AccessControlType -ne 'Allow' -or ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
            # Write data, append, delete child, delete, change permissions or owner, generic write/all.
            if (($ace.FileSystemRights.value__ -band 0x500D0046) -and $ace.IdentityReference.Value -notin $trusted) { return $false }
        }
        if ($item.PSIsContainer) { $item=$item.Parent } else { $item=$item.Directory }
    }
    return $true
}

function Get-MachineBrowsers {
    $catalog = @(
        @{Relative='Google\Chrome\Application\chrome.exe'; Publisher='Google LLC'; Product='Google Chrome'}
        @{Relative='Microsoft\Edge\Application\msedge.exe'; Publisher='Microsoft Corporation'; Product='Microsoft Edge'}
        @{Relative='Mozilla Firefox\firefox.exe'; Publisher='Mozilla Corporation'; Product='Firefox'}
    )
    $roots = @([Environment]::GetFolderPath('ProgramFiles'),[Environment]::GetFolderPath('ProgramFilesX86')) | Sort-Object -Unique
    foreach ($root in $roots) {
        if (!$root) { continue }
        foreach ($entry in $catalog) {
            $file = Join-Path $root $entry.Relative
            if (!(Test-Path -LiteralPath $file -PathType Leaf)) { continue }
            try {
                if (!(Test-BrowserLocation $file)) { continue }
                $signature = Get-AuthenticodeSignature -LiteralPath $file
                if ($signature.Status -ne 'Valid') { continue }
                $publisher = $signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false)
                $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($file)
                if ($publisher -ne $entry.Publisher -or $info.ProductName -ne $entry.Product -or
                    $info.OriginalFilename -ne [IO.Path]::GetFileName($file)) { continue }
                [pscustomobject]@{Path=$file; Product=$info.ProductName; Publisher=$publisher; Version=$info.FileVersion}
            } catch { Write-Warning "Browser identity unavailable for $file" }
        }
    }
}

function Get-TimeCandidates([string]$Type,[string]$Peer,[string[]]$Resolved) {
    if ($Type -ne 'NTP' -or $Peer -notmatch '^time\.windows\.com(?:,0x[0-9a-f]+)?$') { return }
    # Bounded audit candidates observed on Windows Time. No DNS answer can expand this set.
    $Resolved | Where-Object { $_ -in @('20.101.57.9','104.40.149.189') } | Sort-Object -Unique
}

function Get-WindowsTimePeers {
    $settings = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
    $policy = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\W32Time\Parameters' -ErrorAction SilentlyContinue
    $type = if ($policy.Type) { $policy.Type } else { $settings.Type }
    $peer = if ($policy.NtpServer) { $policy.NtpServer } else { $settings.NtpServer }
    if ($type -ne 'NTP' -or $peer -notmatch '^time\.windows\.com(?:,0x[0-9a-f]+)?$') { return }
    try {
        $resolved = @([Net.Dns]::GetHostAddresses('time.windows.com') | ForEach-Object { $_.ToString() })
        Get-TimeCandidates $type $peer $resolved
    } catch { Write-Warning 'Windows Time source lookup failed' }
}

function Get-ResolverCandidates {
    foreach ($nic in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($nic.OperationalStatus -ne 'Up' -or $nic.NetworkInterfaceType -eq 'Loopback') { continue }
        foreach ($address in $nic.GetIPProperties().DnsAddresses) {
            if (!$address.IsIPv6LinkLocal -and !$address.IsIPv6SiteLocal -and !$address.IsIPv6Multicast -and !$address.IsIPv4MappedToIPv6) { $address.ToString() }
        }
    }
}

function Get-ExactPeers([string[]]$Addresses) {
    foreach ($value in $Addresses) {
        $ip = $null
        if (!$value -or ![Net.IPAddress]::TryParse($value,[ref]$ip) -or
            $ip.ToString() -ine $value -or $ip.IsIPv4MappedToIPv6 -or
            $ip.Equals([Net.IPAddress]::Any) -or $ip.Equals([Net.IPAddress]::IPv6Any) -or
            $ip.IsIPv6Multicast -or $value.Contains('%')) { throw "Expected an exact IP address: $value" }
        $ip.ToString()
    }
}

function New-OutboundPlan {
    # Never infer trust from current DNS, installed executable names, hosted PIDs or previously observed peers.
    $hostPath = Join-Path ([Environment]::SystemDirectory) 'svchost.exe'
    function New-Permit($Id,$Service,$Protocol,$Port,$Peers,$Tag) {
        $spec = [ordered]@{Id=$Id; Protocol=$Protocol; RemotePort=$Port; RemoteAddress=@($Peers)}
        if ($Service) { $spec.Program=$hostPath; $spec.Service=$Service }
        elseif ($Tag) { $spec.PolicyAppId=$Tag }
        else { throw 'Permit requires a service or App Control identity' }
        [pscustomobject]$spec
    }
    if ($Preset -eq 'Isolation') { return }
    $dns = @(Get-ExactPeers $DnsServers)
    $ntp = @(Get-ExactPeers $TimeServers)
    $updates = @(Get-ExactPeers $UpdateServers)
    $push = @(Get-ExactPeers $PushServers)
    $chat = @(Get-ExactPeers $CommunicationServers)
    $dev = @(Get-ExactPeers $DevelopmentServers)
    $vpn = @(Get-ExactPeers $VpnServers)
    # DHCP is confined to the client service and matching port pair.
    foreach ($pair in @('68:67','546:547')) {
        $ports = $pair.Split(':')
        $rule = New-Permit "DHCP-$($ports[0])" Dhcp UDP $ports[1] Any
        $rule | Add-Member NoteProperty LocalPort $ports[0] -PassThru
    }
    # IPv6 neighbor/router discovery, not general TCP/UDP access for System.
    [pscustomobject][ordered]@{Id='IPv6-Discovery';Program='System';Protocol='ICMPv6';IcmpType=@('133','135','136');RemoteAddress=@('LocalSubnet','ff02::/16')}
    if ($dns.Count) {
        foreach ($protocol in @('TCP','UDP')) { New-Permit "DNS-$protocol" Dnscache $protocol 53 $dns }
    }
    if ($ntp.Count) { New-Permit 'Time' W32Time UDP 123 $ntp }
    if ($updates.Count) {
        foreach ($service in @('wuauserv','BITS','DoSvc')) { New-Permit "Updates-$service" $service TCP @('80','443') $updates }
    }
    if ($push.Count) { New-Permit 'Push' WpnService TCP 443 $push }
    if ($vpn.Count) { New-Permit 'VPN' $null $VpnProtocol $VpnPort $vpn 'Gnyida.VPN' }
    if ($chat.Count) { New-Permit 'Communication' $null TCP 443 $chat 'Gnyida.Communication' }
    if ($dev.Count) { New-Permit 'Development' $null TCP 443 $dev 'Gnyida.Development' }
    if ($Preset -eq 'Balanced') {
        New-Permit 'Browser' $null TCP @('80','443') Any 'Gnyida.Browser'
    }
}

function Get-RuleInventory($Rules) {
    foreach ($rule in $Rules) {
        $app = $rule | Get-NetFirewallApplicationFilter
        $port = $rule | Get-NetFirewallPortFilter
        $addr = $rule | Get-NetFirewallAddressFilter
        $svc = $rule | Get-NetFirewallServiceFilter
        [pscustomobject][ordered]@{
            Name=$rule.Name; Label=$rule.DisplayName; Store=$rule.PolicyStoreSource
            Profile=[string]$rule.Profile; Program=$app.Program; Package=$app.Package
            Service=$svc.Service; Protocol=$port.Protocol; IcmpType=@($port.IcmpType); LocalPort=@($port.LocalPort)
            RemotePort=@($port.RemotePort); RemoteAddress=@($addr.RemoteAddress)
            LocalAddress=@($addr.LocalAddress); AppId=$rule.PolicyAppId
        }
    }
}

function Get-PolicyDigest($Object) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Object -Depth 10 -Compress))
        [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','')
    } finally { $sha.Dispose() }
}

function Get-PeerReview {
    $servicesByPid = @{}
    foreach ($svc in Get-CimInstance Win32_Service -Filter 'ProcessId > 0') {
        $key = [int]$svc.ProcessId
        $servicesByPid[$key] = @($servicesByPid[$key]) + $svc.Name
    }
    $connections = @(Get-NetTCPConnection | Where-Object {
        $_.State -eq 'Established' -and ![Net.IPAddress]::IsLoopback([Net.IPAddress]::Parse($_.RemoteAddress))
    })
    foreach ($group in $connections | Group-Object OwningProcess) {
        $ownerId = [int]$group.Name
        $process = Get-Process -Id $ownerId -ErrorAction SilentlyContinue
        $label = if ($process) { $process.ProcessName } else { 'Unknown' }
        $note = 'No implicit grant. Verify a matching AppId or service rule.'
        if ($label -in 'ChatGPT','codex','git','gh','git-remote-https') {
            $note = 'No matching access assumed. Requires a reviewed app tag and HTTPS destinations.'
        }
        if ($label -eq 'svchost') { $note='Shared host. Service ownership unverified. Only service-specific rules can match.' }
        if ($label -eq 'services' -or $ownerId -le 4) { $note='No blanket TCP permit for System or the service manager.' }
        [pscustomobject]@{ Process=$label; Owner=$ownerId; HostedServices=@($servicesByPid[$ownerId] | Where-Object {$_})
            Connections=$group.Count; Peers=@($group.Group | ForEach-Object { "[$($_.RemoteAddress)]:$($_.RemotePort)" } | Sort-Object -Unique)
            Review=$note }
    }
}

function Get-OutboundAudit {
    $browsers = @()
    $timeSource = 'Explicit'
    $resolverSource = 'Explicit'
    if ($Mode -eq 'Audit' -and $Preset -ne 'Isolation') {
        if (!$DnsServers.Count) {
            $DnsServers = @(Get-ResolverCandidates | Sort-Object -Unique)
            $resolverSource = 'Current machine settings, preview only'
        }
        if (!$TimeServers.Count) {
            $TimeServers = @(Get-WindowsTimePeers)
            $timeSource = 'Windows Time candidate, preview only'
        }
        if ($Preset -eq 'Balanced' -and 'Gnyida.Browser' -cnotin $VerifiedTags) { $browsers = @(Get-MachineBrowsers) }
    }
    $plan = @(New-OutboundPlan)
    if ($browsers.Count) {
        $plan = @($plan | Where-Object Id -ne 'Browser')
        foreach ($browser in $browsers) {
            $plan += [pscustomobject][ordered]@{
                Id="Browser-$($plan.Count)"; Program=$browser.Path; Protocol='TCP'; RemotePort=@('80','443'); RemoteAddress=@('Any')
            }
        }
    }
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Sort-Object Name | ForEach-Object {
        [pscustomobject][ordered]@{Name=[string]$_.Name; Enabled=[string]$_.Enabled; DefaultOutboundAction=[string]$_.DefaultOutboundAction
            AllowLocalFirewallRules=[string]$_.AllowLocalFirewallRules; LogBlocked=[string]$_.LogBlocked}
    })
    $active = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound | Where-Object { "$($_.Enabled)" -eq 'True' } | Sort-Object Name)
    $permits = @($active | Where-Object { "$($_.Action)" -eq 'Allow' })
    $blocks = @($active | Where-Object { "$($_.Action)" -eq 'Block' })
    $previous = @(Get-RuleInventory $permits)
    $denies = @(Get-RuleInventory $blocks)
    $issues = @(
        foreach ($tag in @($plan | Where-Object PolicyAppId | Select-Object -ExpandProperty PolicyAppId -Unique)) {
            if ($tag -cnotin $VerifiedTags) { "Administrator must independently verify deployed App Control tag: $tag" }
        }
        if (@($active | Where-Object { $_.DisplayName -like 'Gnyida-OutboundWhitelist-*' }).Count) { 'Legacy global rules require separate review' }
        if ($profiles.Count -ne 3 -or @($profiles | Where-Object { "$($_.Enabled)" -ne 'True' -or "$($_.AllowLocalFirewallRules)" -eq 'False' }).Count) { 'Firewall disabled or local rules unavailable' }
        if (@($permits | Where-Object { $_.PolicyStoreSource -ne 'PersistentStore' -or [Management.Automation.WildcardPattern]::ContainsWildcardCharacters($_.Name) }).Count) { 'Managed or non-literal existing permits require administrator review' }
        if ($Preset -ne 'Isolation' -and !$DnsServers.Count) { 'Supply reviewed DNS server addresses' }
        if ($Preset -ne 'Isolation' -and !$TimeServers.Count) { 'Supply reviewed time server addresses' }
        if (@($plan | Where-Object PolicyAppId).Count -and !(Get-Command New-NetFirewallRule).Parameters.ContainsKey('PolicyAppId')) { 'PolicyAppId unsupported' }
        if ($Preset -ne 'Isolation') {
            $sign = Get-AuthenticodeSignature (Join-Path ([Environment]::SystemDirectory) 'svchost.exe')
            if ($sign.Status -ne 'Valid' -or $sign.SignerCertificate.Subject -notmatch '(^|, )O=Microsoft Corporation(,|$)') { 'Windows service host signature not verified' }
        }
    )
    $spec = [ordered]@{Computer=$env:COMPUTERNAME; Preset=$Preset; Profiles=$profiles; Proposed=$plan; ExistingAllows=$previous; PreservedBlocks=$denies}
    [pscustomobject]@{
        ReviewId=Get-PolicyDigest $spec; Plan=$spec; Blockers=$issues
        BrowserEvidence=$browsers; TimeSource=$timeSource; ResolverSource=$resolverSource
        PreviewOnly=($browsers.Count -gt 0 -or $timeSource -ne 'Explicit' -or $resolverSource -ne 'Explicit')
        DefaultAction='Block'; ApprovalEffect='Suspend reviewed local outbound permits only. Preserve inbound rules and explicit blocks.'
        MissingOptionalScopes=@(
            if (!$UpdateServers.Count) { 'Windows Update and Delivery Optimization' }
            if (!$PushServers.Count) { 'Windows push notifications' }
            if (!$CommunicationServers.Count) { 'Communication apps' }
            if (!$DevelopmentServers.Count) { 'Development tools' }
            if (!$VpnServers.Count) { 'Standalone VPN clients' }
        )
        RequiredTags=@($plan | Where-Object PolicyAppId | Select-Object -ExpandProperty PolicyAppId -Unique)
        PeerReview=@(Get-PeerReview)
        Limits='Point-in-time TCP sample. Ownership, service tags, AppId issuance and endpoint reachability require independent validation. No traffic is learned.'
    }
}


# Inputs are enabled outbound permits. Use invariant Windows IDs, never translated labels.
function Test-BroadWiFiDirectPermit($Rule) {
    if ($Rule.Name -notin 'WiFiDirect-KM-Driver-Out-TCP','WiFiDirect-KM-Driver-Out-UDP') { return $false }
    return ($Rule.Program -eq 'System' -and $Rule.Name -eq ("WiFiDirect-KM-Driver-Out-" + $Rule.Protocol) -and
        $Rule.Service -eq 'Any' -and !$Rule.Package -and !$Rule.AppId -and
        ($Rule.LocalPort -join ',') -eq 'Any' -and ($Rule.RemotePort -join ',') -eq 'Any' -and
        ($Rule.LocalAddress -join ',') -eq 'Any' -and ($Rule.RemoteAddress -join ',') -eq 'Any')
}

function Get-InternetStatus($Plan) {
    $record = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\GnyidaOwnerEgress' -ErrorAction SilentlyContinue
    $result = [ordered]@{Selected='Unrestricted';Active=$false;State='Not applied'; Rules=@()}
    if (!$record.Snapshot) { return [pscustomobject]$result }
    $state = $record.Snapshot | ConvertFrom-Json
    if ($state.InternetMode -notin 'Unrestricted','Balanced','Restricted','Emergency') {
        $result.State = 'Separate administrator policy'
        return [pscustomobject]$result
    }
    $result.Selected=$state.InternetMode
    $result.State='Recovery or policy review needed'
    if ($state.Prefix -notmatch '^OwnerEgress-[a-f0-9]{32}-$' -or $state.Prefix -cne $record.Activated) { return [pscustomobject]$result }
    $all=@($Plan.ExistingAllows)
    if ($state.InternetMode -eq 'Unrestricted' -and @($all | Where-Object { Test-BroadWiFiDirectPermit $_ }).Count) {
        $result.State='Broad Wi-Fi Direct System permit active'
        return [pscustomobject]$result
    }
    $ours=@($all | Where-Object { $_.Name.StartsWith($state.Prefix,[StringComparison]::Ordinal) } | Sort-Object Name)
    if ($ours.Count -gt 0 -and $ours.Count -eq $state.Expected.Count -and
        ($state.InternetMode -eq 'Unrestricted' -or $ours.Count -eq $all.Count) -and
        $Plan.Profiles.Count -eq 3 -and !@($Plan.Profiles | Where-Object { $_.Enabled -ne 'True' -or $_.DefaultOutboundAction -ne 'Block' }).Count -and
        (Get-PolicyDigest $ours) -ceq $record.RuleDigest) {
        $result.State='Active'
        $result.Active=$true
        $result.Rules=@($ours | Where-Object Protocol -eq TCP | ForEach-Object {
            [pscustomobject]@{Program=[Environment]::ExpandEnvironmentVariables([string]$_.Program); Service=$_.Service; Ports=@($_.RemotePort); Peers=@($_.RemoteAddress)}
        })
    }
    return [pscustomobject]$result
}

function Get-GnyidaOutboundSummary {
    $Mode='Audit'
    $Preset='Balanced'
    $DnsServers=$TimeServers=$UpdateServers=$PushServers=$CommunicationServers=$DevelopmentServers=$VpnServers=$VerifiedTags=@()
    $result=Get-OutboundAudit
    [pscustomobject]@{
        Mode='Audit'; Enforcement=$false; Preset=$Preset; ReviewId=$result.ReviewId
        InternetPolicy=Get-InternetStatus $result.Plan
        Blockers=$result.Blockers; BrowserEvidence=$result.BrowserEvidence
        TimeCandidates=@($result.Plan.Proposed | Where-Object Id -eq 'Time' | ForEach-Object { $_.RemoteAddress })
        ResolverCandidates=@($result.Plan.Proposed | Where-Object Id -eq 'DNS-UDP' | ForEach-Object { $_.RemoteAddress })
        Profiles=$result.Plan.Profiles; ExistingAllows=$result.Plan.ExistingAllows.Count
        ExistingBlocks=$result.Plan.PreservedBlocks.Count; Proposed=$result.Plan.Proposed
        MissingOptionalScopes=$result.MissingOptionalScopes
        ApplicationGroups=@($result.PeerReview | Group-Object Process | Sort-Object Name | Select-Object -First 128 | ForEach-Object {
            [pscustomobject]@{Name=$_.Name;Owners=$_.Count;Connections=($_.Group | Measure-Object Connections -Sum).Sum}
        })
    }
}
