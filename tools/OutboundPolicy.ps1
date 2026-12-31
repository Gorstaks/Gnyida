# Windows PowerShell 5.1 x64. No automatic installation, background policy learning or detection hook.
[CmdletBinding()]
param(
    [ValidateSet('Audit','Trial','Apply','Restore')][string]$Mode = 'Audit',
    [ValidateSet('Balanced','Strict','Isolation')][string]$Preset = 'Balanced',
    [string[]]$DnsServers = @(), [string[]]$TimeServers = @(),
    [string[]]$UpdateServers = @(), [string[]]$PushServers = @(),
    [string[]]$CommunicationServers = @(), [string[]]$DevelopmentServers = @(), [string[]]$VpnServers = @(),
    [ValidateRange(1,65535)][int]$VpnPort = 1194,
    [ValidateSet('TCP','UDP')][string]$VpnProtocol = 'UDP',
    [string]$AuditHtml,
    [string[]]$VerifiedTags = @(),
    [switch]$ReplaceReviewedLocalAllows,
    [string]$ReviewId
)
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot '..\src\Gnyida.Core\PolicyResources\OutboundAudit.ps1')

. (Join-Path $PSScriptRoot '..\src\Gnyida.Core\PolicyResources\OutboundTransaction.ps1')
function Write-ReviewPage($Report,[string]$Path) {
    if ([IO.Path]::GetExtension($Path) -ne '.html') { throw 'Expected an HTML output path' }
    function Escape-Text($Value) { [Net.WebUtility]::HtmlEncode([string]$Value) }
    $html = @(
        '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Gnyida outbound review</title>'
        '<style>body{margin:3rem auto;padding:0 5%;max-width:980px;color:#183748;background:#f7fafb;font:16px/1.5 Segoe UI,sans-serif}h1{font-size:2rem;margin:.5rem 0}h2{font-size:1.2rem;margin-top:2rem}small{color:#466071}details,section{background:white;border:1px solid #d6e4eb;border-radius:8px;margin:.6rem 0;padding:1rem}section{border-left:4px solid #ce7700}summary{cursor:pointer;font-weight:600}td,th{text-align:left;padding:.6rem;border-bottom:1px solid #d6e4eb}table{width:100%;font-size:14px}code{overflow-wrap:anywhere}b{color:#096952}main{overflow:auto}</style><main>'
        '<b>GNYIDA &nbsp; / &nbsp; READ-ONLY AUDIT</b><h1>Outbound access review</h1>'
        "<small>$(Escape-Text $Report.Plan.Computer) &middot; $(Escape-Text $Report.Plan.Preset) &middot; $([DateTime]::UtcNow.ToString('u'))</small>"
        '<p>Live rules unchanged. Proposed default for all three profiles: block unmatched outbound traffic.</p>'
        if ($Report.PreviewOnly) {
            '<section><strong>Audit candidates only</strong><p>Discovery cannot deploy tags or grant permissions. Enforcement requires a separate explicit review.</p>'
            foreach ($browser in $Report.BrowserEvidence) { "<p>$(Escape-Text $browser.Product) $(Escape-Text $browser.Version) &middot; $(Escape-Text $browser.Publisher) &middot; verified machine installation</p>" }
            "<p>Time: $(Escape-Text $Report.TimeSource). DNS: $(Escape-Text $Report.ResolverSource).</p></section>"
        }
        if ($Report.Blockers.Count) {
            '<section><strong>Before deployment</strong><ul>'
            foreach ($item in $Report.Blockers) { "<li>$(Escape-Text $item)</li>" }
            '</ul></section>'
        }
        "<p>No requested access for $(Escape-Text ($Report.MissingOptionalScopes -join ', ')).</p>"
        '<h2>Current TCP peers by application</h2><p>Names group the display only. They never authorize connections. Expand an application for individual owners.</p>'
        foreach ($group in $Report.PeerReview | Group-Object Process | Sort-Object Name) {
            $count = ($group.Group | Measure-Object Connections -Sum).Sum
            "<details><summary>$(Escape-Text $group.Name) &middot; $count connections</summary>"
            foreach ($row in $group.Group) {
                "<p>PID $($row.Owner) &middot; $(Escape-Text $row.Review)</p>"
                if ($row.HostedServices.Count) { "<p>Hosted services: $(Escape-Text ($row.HostedServices -join ', '))</p>" }
                "<code>$(Escape-Text ($row.Peers -join ', '))</code>"
            }
            '</details>'
        }
        foreach ($section in @('Proposed','ExistingAllows','PreservedBlocks')) {
            $rows = $Report.Plan.$section
            $label = @{Proposed='Proposed permissions';ExistingAllows='Existing allows that would be suspended';PreservedBlocks='Blocks that would remain'}[$section]
            "<details><summary>$label ($($rows.Count))</summary><table><tr><th>Rule</th><th>Identity</th><th>Transport</th><th>Destination</th></tr>"
            foreach ($row in $rows) {
                $identity = @($row.Program,$row.Service,$row.PolicyAppId,$row.AppId,$row.Package) | Where-Object { $_ -and $_ -ne 'Any' }
                if (!$identity) { $identity='See full rule filters' }
                "<tr><td>$(Escape-Text ($row.Id + $row.Label))</td><td>$(Escape-Text ($identity -join ' / '))</td><td>$(Escape-Text $row.Protocol) $(Escape-Text ($row.RemotePort -join ','))</td><td>$(Escape-Text ($row.RemoteAddress -join ', '))</td></tr>"
            }
            '</table></details>'
        }
        "<p>$(Escape-Text $Report.Limits)</p><small>Review ID <code>$(Escape-Text $Report.ReviewId)</code></small></main></html>"
    )
    $html | Set-Content -LiteralPath $Path -Encoding UTF8
}

function Invoke-OutboundTool {
    if ($Mode -eq 'Audit') {
        $report = Get-OutboundAudit
        if ($AuditHtml) { Write-ReviewPage $report $AuditHtml }
        return $report
    }
    if (![Environment]::Is64BitProcess -or !([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Requires a local 64-bit administrator console.'
    }
    $stateKey = 'HKLM:\SOFTWARE\GnyidaOwnerEgress'
    $gate = [Threading.Mutex]::new($false,'Global\GnyidaOwnerEgress')
    try {
        if (!$gate.WaitOne(0)) { throw 'Another policy operation is active' }
        try {
            if ($Mode -eq 'Restore') {
                $state = Get-ItemPropertyValue -LiteralPath $stateKey -Name Snapshot | ConvertFrom-Json
                Restore-OutboundState $state
            } else { Invoke-OutboundTransaction (Get-OutboundAudit) }
        } finally { $gate.ReleaseMutex() }
    } finally { $gate.Dispose() }
}

if ($MyInvocation.InvocationName -ne '.') { Invoke-OutboundTool }
