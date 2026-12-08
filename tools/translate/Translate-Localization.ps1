<#
.SYNOPSIS
  Builds Gnyida's translated text with Google Translate: localization\<lang>\installer.isl,
  localization\<lang>\disclaimer.txt, localization\<lang>\ui.json (settings window and tray menu, embedded in
  Gnyida.Agent and applied by UiText / the page's T()) and localization\languages.iss (the [Languages] list
  setup includes). Only the installer, the settings window and the tray are translated; detection names,
  evidence and logs stay English.

.DESCRIPTION
  Developer tool. Setup, the service and CI never run it; run it by hand, review the result, commit it.
  English sources: localization\en\installer.isl and installer\assets\disclaimer.txt.

  Translation service:
    * Default: Google's free web endpoint (translate.googleapis.com, client=gtx). No key, rate-limited,
      not an official API.
    * With -ApiKey or $env:GOOGLE_TRANSLATE_API_KEY: the official Cloud Translation API v2.

  Safety of the output:
    * Placeholders (%1, %ProgramData%\..., file names, quoted commands) and product names are swapped for
      {0}, {1}, ... before translation and put back after. If any is lost, that message stays English and
      is listed at the end, so a translation can never break a message's parameters.
    * %n line breaks are split out and each part translated on its own.
    * Incremental: a message is re-translated only when its English text changed (localization\<lang>\.source-en.txt
      records what each translation was made from), so manual corrections survive reruns. -Force redoes all.
    * Serbian is requested from Google (Cyrillic) and transliterated to Latin script.

  Runs in Windows PowerShell 5.1 under Constrained Language Mode. On a machine with an AllSigned policy, run it as
  text:  powershell -NoProfile -Command "& ([scriptblock]::Create((Get-Content .\tools\translate\Translate-Localization.ps1 -Raw)))"
  or sign it. The output is machine translation; have native speakers review it.

.EXAMPLE
  .\tools\translate\Translate-Localization.ps1
  .\tools\translate\Translate-Localization.ps1 -Languages de,hr -Force
#>
param(
    [string[]]$Languages = @(),
    [switch]$Force,
    [switch]$ListUiStrings,
    [string]$ApiKey = $env:GOOGLE_TRANSLATE_API_KEY,
    [int]$DelayMs = 400
)

$ErrorActionPreference = 'Stop'
# Run as a file: repo root is two levels up. Run as text (AllSigned machines): run it from the repo root.
if ($PSScriptRoot) { $root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent } else { $root = (Get-Location).Path }
if (-not (Test-Path (Join-Path $root 'localization\en\installer.isl'))) { throw "Run from the Gnyida repository root (localization\en\installer.isl not found under $root)." }
$locDir = Join-Path $root 'localization'
$enIsl = Join-Path $locDir 'en\installer.isl'
$enDisclaimer = Join-Path $root 'installer\assets\disclaimer.txt'

# Folder | Google code | Inno Setup official messages file ('' = none, English wizard text) | LanguageName | LanguageID
$table = @(
    'hr|hr||Hrvatski|$041a',
    'sr|sr||Srpski|$241a',
    'sl|sl|Slovenian.isl|Slovenski|$0424',
    'de|de|German.isl|Deutsch|$0407',
    'fr|fr|French.isl|Français|$040c',
    'es|es|Spanish.isl|Español|$0c0a',
    'it|it|Italian.isl|Italiano|$0410',
    'pt-BR|pt|BrazilianPortuguese.isl|Português (Brasil)|$0416',
    'nl|nl|Dutch.isl|Nederlands|$0413',
    'pl|pl|Polish.isl|Polski|$0415',
    'cs|cs|Czech.isl|Čeština|$0405',
    'sk|sk|Slovak.isl|Slovenčina|$041b',
    'hu|hu|Hungarian.isl|Magyar|$040e',
    'ro|ro||Română|$0418',
    'ru|ru|Russian.isl|Русский|$0419',
    'uk|uk|Ukrainian.isl|Українська|$0422',
    'tr|tr|Turkish.isl|Türkçe|$041f',
    'ja|ja|Japanese.isl|日本語|$0411',
    'zh-CN|zh-CN||简体中文|$0804'
)

# Never translated. Longest first, so "Gnyida ExploitShield" wins over "Gnyida".
# Only names that must stay exact. Common brand names (Windows, Microsoft, PowerShell) are left to Google,
# which keeps them anyway; masking them breaks the grammar around them.
$keepTerms = @(
    'Constrained Language Mode', 'Windows Script Host', 'Script Kiddie Shield', 'Gnyida ExploitShield',
    '.NET Framework 4.8', 'Program Files', 'ExploitShield', 'Gnyida', 'LICENSE'
)

# Cyrillic:Latin pairs. A list, not a hashtable: PowerShell hashtable keys ignore case, and 'А'/'а' must differ.
$cyrToLat = @(
    'А:A','Б:B','В:V','Г:G','Д:D','Ђ:Đ','Е:E','Ж:Ž','З:Z','И:I','Ј:J','К:K','Л:L','Љ:Lj','М:M','Н:N','Њ:Nj','О:O',
    'П:P','Р:R','С:S','Т:T','Ћ:Ć','У:U','Ф:F','Х:H','Ц:C','Ч:Č','Џ:Dž','Ш:Š',
    'а:a','б:b','в:v','г:g','д:d','ђ:đ','е:e','ж:ž','з:z','и:i','ј:j','к:k','л:l','љ:lj','м:m','н:n','њ:nj','о:o',
    'п:p','р:r','с:s','т:t','ћ:ć','у:u','ф:f','х:h','ц:c','ч:č','џ:dž','ш:š'
)

function ConvertTo-SerbianLatin([string]$text) {
    foreach ($pair in $cyrToLat) { $text = $text.Replace($pair.Substring(0, 1), $pair.Substring(2)) }
    return $text
}

function Invoke-Google([string]$text, [string]$target) {
    if ($text.Trim().Length -eq 0) { return $text }
    for ($attempt = 1; $attempt -le 4; $attempt++) {
        try {
            if ($ApiKey) {
                $body = @{ q = $text; source = 'en'; target = $target; format = 'text' }
                $r = Invoke-RestMethod -Method Post -TimeoutSec 30 -Uri ('https://translation.googleapis.com/language/translate/v2?key=' + $ApiKey) -Body $body
                return [string]$r.data.translations[0].translatedText
            }
            $uri = 'https://translate.googleapis.com/translate_a/single?client=gtx&sl=en&tl=' + $target + '&dt=t&q=' + [uri]::EscapeDataString($text)
            $r = Invoke-RestMethod -Uri $uri -UserAgent 'Mozilla/5.0' -TimeoutSec 30
            $out = ''
            foreach ($segment in $r[0]) { if ($segment -and $segment[0]) { $out += [string]$segment[0] } }
            return $out
        }
        catch {
            if ($attempt -eq 4) { throw }
            Start-Sleep -Seconds (3 * $attempt)
        }
        finally { Start-Sleep -Milliseconds $DelayMs }
    }
}

# Translates one piece of text with placeholders and kept terms protected. Returns $null when a
# placeholder did not survive, so the caller keeps English.
function Get-Translation([string]$text, [string]$target, [bool]$protectQuotes) {
    $tokens = @()
    $patterns = @('%[A-Za-z]+%(\\[^\s,]+)*', '%\d', '\b[\w-]+\.(exe|log|txt|reg|isl)\b')
    if ($protectQuotes) { $patterns += '"[^"]+"' }
    foreach ($t in $keepTerms) { $patterns += '(?<![\w])' + [regex]::Escape($t) + '(?![\w])' }
    $masked = $text
    foreach ($p in $patterns) {
        foreach ($m in [regex]::Matches($masked, $p)) {
            if ($m.Value -match '^\{\d+\}$') { continue }
            # A value that occurs twice is replaced everywhere by the first Replace; count it once.
            if ($tokens -contains $m.Value) { continue }
            $i = $tokens.Count
            $tokens += $m.Value
            $masked = $masked.Replace($m.Value, '{' + $i + '}')
        }
    }
    $translated = Invoke-Google $masked $target
    # Google inserts zero-width spaces before some punctuation; they are invisible and break copy/paste.
    $translated = $translated.Replace([string][char]0x200B, '').Replace([string][char]0xFEFF, '')
    for ($i = 0; $i -lt $tokens.Count; $i++) {
        $ph = '{' + $i + '}'
        # Google sometimes inserts a space inside the braces.
        $translated = $translated -replace ('\{\s*' + $i + '\s*\}'), $ph
        if ($translated.IndexOf($ph) -lt 0) { return $null }
    }
    for ($i = $tokens.Count - 1; $i -ge 0; $i--) { $translated = $translated.Replace('{' + $i + '}', $tokens[$i]) }
    return $translated.Trim()
}

# Translates many short UI strings in few requests: joined with line breaks, split back after. Each item is
# masked on its own; if the line count does not come back intact, the batch falls back to one request per item.
# Returns a hashtable English -> translation (missing = keep English).
function Get-TranslationBatch([string[]]$items, [string]$target) {
    $result = @{}
    $chunk = @(); $len = 0
    $chunks = @()
    foreach ($it in $items) {
        if ($chunk.Count -gt 0 -and ($len + $it.Length) -gt 1200) { $chunks += ,$chunk; $chunk = @(); $len = 0 }
        $chunk += $it; $len += $it.Length + 1
    }
    if ($chunk.Count -gt 0) { $chunks += ,$chunk }
    foreach ($c in $chunks) {
        $masks = @()
        foreach ($it in $c) { $masks += ,(Protect-Text $it $false) }
        $joined = ($masks | ForEach-Object { $_.M }) -join "`n"
        $lines = $null
        try { $lines = @((Invoke-Google $joined $target) -split '\r?\n') } catch { $lines = $null }
        if ($null -ne $lines -and $lines.Count -eq $c.Count) {
            for ($i = 0; $i -lt $c.Count; $i++) {
                $t = Restore-Text $lines[$i] $masks[$i].T
                if ($null -ne $t -and $t.Length -gt 0) { $result[$c[$i]] = $t }
            }
        }
        else {
            foreach ($it in $c) { $t = Get-Translation $it $target $false; if ($null -ne $t) { $result[$it] = $t } }
        }
    }
    return $result
}

function Protect-Text([string]$text, [bool]$protectQuotes) {
    $tokens = @()
    $patterns = @('%[A-Za-z]+%(\\[^\s,]+)*', '%\d', '\b[\w-]+\.(exe|log|txt|reg|isl|json|jsonl)\b')
    if ($protectQuotes) { $patterns += '"[^"]+"' }
    foreach ($t in $keepTerms) { $patterns += '(?<![\w])' + [regex]::Escape($t) + '(?![\w])' }
    $masked = $text
    foreach ($p in $patterns) {
        foreach ($m in [regex]::Matches($masked, $p)) {
            if ($m.Value -match '^\{\d+\}$') { continue }
            if ($tokens -contains $m.Value) { continue }
            $i = $tokens.Count
            $tokens += $m.Value
            $masked = $masked.Replace($m.Value, '{' + $i + '}')
        }
    }
    return @{ M = $masked; T = $tokens }
}

function Restore-Text([string]$translated, $tokens) {
    $translated = $translated.Replace([string][char]0x200B, '').Replace([string][char]0xFEFF, '')
    for ($i = 0; $i -lt $tokens.Count; $i++) {
        $ph = '{' + $i + '}'
        $translated = $translated -replace ('\{\s*' + $i + '\s*\}'), $ph
        if ($translated.IndexOf($ph) -lt 0) { return $null }
    }
    for ($i = $tokens.Count - 1; $i -ge 0; $i--) { $translated = $translated.Replace('{' + $i + '}', $tokens[$i]) }
    return $translated.Trim()
}

# English UI strings of the settings window and the tray menu. Text between tags (also inside the page's JS
# markup strings), title/placeholder/aria-label attributes, and JS string literals that read as text.
function Get-UiStrings {
    $page = Get-Content -LiteralPath (Join-Path $root 'src\Gnyida.Agent\Dashboard\dashboard.html') -Raw -Encoding UTF8
    $page = $page -replace '(?s)<style[^>]*>.*?</style>', ' '
    $found = @()
    foreach ($m in [regex]::Matches($page, '>([^<>]{2,300})<')) { $found += $m.Groups[1].Value }
    foreach ($m in [regex]::Matches($page, '(?:title|placeholder|aria-label)="([^"]{2,300})"')) { $found += $m.Groups[1].Value }
    foreach ($m in [regex]::Matches($page, "'([A-Z][^'\\<>{}]{2,300})'")) { $found += $m.Groups[1].Value }
    # Tray menu, tooltip and tray message boxes (TrayIconService); keep in step with UiText.T(...) calls there.
    $found += @('Settings', 'Open Quarantine Folder', 'Open Event Log', 'Open Data Folder', 'Protection Active',
        'Quarantine folder does not exist yet. It is created by the Gnyida service when the first file is quarantined.',
        'Event log not found yet.', 'Failed to open quarantine:', 'Failed to open event log:', 'last:')
    $set = @{}; $list = @()
    foreach ($raw in $found) {
        $s = ($raw -replace '&amp;', '&' -replace '&lt;', '<' -replace '&gt;', '>' -replace '&quot;', '"' -replace '&#39;', "'" `
                   -replace '&nbsp;', ' ' -replace '&hellip;', ([string][char]0x2026) -replace '&mdash;', ([string][char]0x2014) `
                   -replace '&rarr;', ([string][char]0x2192) -creplace '&Scaron;', ([string][char]0x160) -creplace '&scaron;', ([string][char]0x161))
        $s = ($s -replace '\s+', ' ').Trim()
        if ($s.Length -lt 2 -or $s -cnotmatch '[A-Za-z]{2}') { continue }
        # Code, URLs, identifiers, quote fragments. -cmatch: PowerShell's -match ignores case, which made [A-Z] match everything.
        if ($s -cmatch "[{};=+|\\]|&\w+;|^\.|^#|https?:|/api/|\(\)|^'|'$|^[a-z]+[A-Z]|^[A-Z][a-z]+[A-Z]\w*$|^[A-Z_0-9-]+$|^[a-z0-9_-]+$") { continue }
        if ($s -cmatch '^X-[A-Za-z-]+$') { continue }
        if (@('Authorization', 'Bearer', 'Content-Type', 'Gnyida', 'Quad9', 'Cloudflare', 'Google') -ccontains $s) { continue }   # protocol words, names
        if (-not $set.ContainsKey($s)) { $set[$s] = 1; $list += $s }
    }
    return $list
}

function ConvertTo-JsonString([string]$s) {
    $e = $s.Replace('\', '\\').Replace('"', '\"').Replace("`r", '\r').Replace("`n", '\n').Replace("`t", '\t')
    $e = $e.Replace('<', '\u003c').Replace('>', '\u003e')
    return '"' + $e + '"'
}

function Read-UiJson([string]$path) {
    $map = @{}
    if (-not (Test-Path -LiteralPath $path)) { return $map }
    try {
        $obj = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($p in $obj.PSObject.Properties) { $map[$p.Name] = [string]$p.Value }
    } catch { }
    return $map
}

function Read-KeyValues([string]$path) {
    $map = @{}; $order = @()
    if (-not (Test-Path -LiteralPath $path)) { return @($map, $order) }
    foreach ($line in Get-Content -LiteralPath $path -Encoding UTF8) {
        if ($line -match '^\s*[;\[]' -or $line -notmatch '=') { continue }
        $k = $line.Substring(0, $line.IndexOf('=')).Trim()
        $map[$k] = $line.Substring($line.IndexOf('=') + 1)
        $order += $k
    }
    return @($map, $order)
}

function Format-Wrapped([string]$text, [string]$indent, [int]$width) {
    $lines = @(); $cur = $indent
    foreach ($w in ($text -split '\s+')) {
        if ($w.Length -eq 0) { continue }
        if ($cur.Trim().Length -gt 0 -and ($cur.Length + 1 + $w.Length) -gt $width) { $lines += $cur; $cur = $indent + $w }
        elseif ($cur.Trim().Length -eq 0) { $cur = $indent + $w }
        else { $cur = $cur + ' ' + $w }
    }
    if ($cur.Trim().Length -gt 0) { $lines += $cur }
    return $lines
}

# Set-Content with retries: a virus scanner or the editor's file watcher briefly locks a file it just saw appear.
function Save-Text {
    param([string]$LiteralPath, $Value, [string]$Encoding = 'UTF8', [switch]$NoNewline)
    for ($attempt = 1; ; $attempt++) {
        try { Set-Content -LiteralPath $LiteralPath -Value $Value -Encoding $Encoding -NoNewline:$NoNewline; return }
        catch { if ($attempt -ge 10) { throw }; Start-Sleep -Milliseconds 500 }
    }
}

$enParsed = Read-KeyValues $enIsl
$enMap = $enParsed[0]; $enOrder = $enParsed[1]
$uiStrings = Get-UiStrings
if ($ListUiStrings) {
    Save-Text -LiteralPath (Join-Path $locDir 'ui-strings-en.txt') -Value ($uiStrings -join "`r`n") -Encoding UTF8
    Write-Host ("{0} UI strings written to localization\ui-strings-en.txt" -f $uiStrings.Count)
    return
}
$selected = $table | Where-Object { $Languages.Count -eq 0 -or $Languages -contains ($_ -split '\|')[0] }
$fallbacks = @()

foreach ($row in $selected) {
    $f = $row -split '\|'
    $lang = $f[0]; $gcode = $f[1]; $langName = $f[3]; $langId = $f[4]
    $dir = Join-Path $locDir $lang
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
    Write-Host "== $lang ($langName)" -ForegroundColor Cyan

    $old = Read-KeyValues (Join-Path $dir 'installer.isl'); $oldMap = $old[0]
    $src = Read-KeyValues (Join-Path $dir '.source-en.txt'); $srcMap = $src[0]

    # Parentheses matter: ',' binds tighter than '+', so 'a' + $x, 'b' would collapse into one string.
    $out = @(
        ('; Gnyida installer messages: ' + $langName + '. Machine-translated from ..\en\installer.isl by'),
        '; tools\translate\Translate-Localization.ps1; corrections here are kept until the English text changes.',
        '[LangOptions]',
        ('LanguageName=' + $langName),
        ('LanguageID=' + $langId),
        'LanguageCodePage=0',
        '[CustomMessages]'
    )
    $sourceOut = @()
    foreach ($key in $enOrder) {
        $en = $enMap[$key]
        if (-not $Force -and $oldMap.ContainsKey($key) -and $srcMap.ContainsKey($key) -and $srcMap[$key] -ceq $en) {
            $value = $oldMap[$key]
        }
        else {
            $parts = @()
            $ok = $true
            foreach ($piece in ($en -split '%n')) {
                if ($piece.Trim().Length -eq 0) { $parts += $piece; continue }
                $t = Get-Translation $piece $gcode $true
                if ($null -eq $t) { $ok = $false; break }
                if ($lang -eq 'sr') { $t = ConvertTo-SerbianLatin $t }
                $parts += $t
            }
            if ($ok) { $value = $parts -join '%n' } else { $value = $en; $fallbacks += "$lang $key" }
        }
        $out += $key + '=' + $value
        $sourceOut += $key + '=' + $en
    }
    Save-Text -LiteralPath (Join-Path $dir 'installer.isl') -Value ($out -join "`r`n") -Encoding UTF8
    Save-Text -LiteralPath (Join-Path $dir '.source-en.txt') -Value ($sourceOut -join "`r`n") -Encoding UTF8

    # Disclaimer: paragraph by paragraph, re-wrapped to 76 columns with the original indent.
    $discPath = Join-Path $dir 'disclaimer.txt'
    $discSrcPath = Join-Path $dir '.disclaimer-en.txt'
    $enDisc = Get-Content -LiteralPath $enDisclaimer -Raw -Encoding UTF8
    $sameSource = (Test-Path $discSrcPath) -and ((Get-Content -LiteralPath $discSrcPath -Raw -Encoding UTF8) -ceq $enDisc)
    if ($Force -or -not (Test-Path $discPath) -or -not $sameSource) {
        $discOut = @()
        foreach ($para in ($enDisc -split '\r?\n\s*\r?\n')) {
            $plines = @($para -split '\r?\n' | Where-Object { $_.Trim().Length -gt 0 })
            if ($plines.Count -eq 0) { continue }
            if ($plines[$plines.Count - 1] -match '^=+$') {
                # Title with underline
                $title = Get-Translation $plines[0].Trim() $gcode $false
                if ($null -eq $title) { $title = $plines[0].Trim() }
                if ($lang -eq 'sr') { $title = ConvertTo-SerbianLatin $title }
                $underline = $title.Length; if ($underline -lt 10) { $underline = 10 }   # no [Math]: blocked under CLM
                $discOut += $title; $discOut += ('=' * $underline); $discOut += ''
                continue
            }
            $head = ''
            $first = $plines[0]
            if ($first -match '^(\d+\.\s+)(.+)$') {
                $head = $matches[1]
                $h = Get-Translation $matches[2].Trim() $gcode $false
                if ($null -eq $h) { $h = $matches[2].Trim() }
                if ($lang -eq 'sr') { $h = ConvertTo-SerbianLatin $h }
                $discOut += $head + $h
                $plines = @($plines | Select-Object -Skip 1)
                if ($plines.Count -eq 0) { $discOut += ''; continue }
            }
            $indent = ''
            if ($plines[0] -match '^(\s+)') { $indent = $matches[1] }
            $joined = ($plines | ForEach-Object { $_.Trim() }) -join ' '
            $t = Get-Translation $joined $gcode $false
            if ($null -eq $t) { $t = $joined; $fallbacks += "$lang disclaimer paragraph" }
            if ($lang -eq 'sr') { $t = ConvertTo-SerbianLatin $t }
            $discOut += Format-Wrapped $t $indent 76
            $discOut += ''
        }
        $discOut += '(Machine translation. The English text in DISCLAIMER.txt is authoritative.)'
        Save-Text -LiteralPath $discPath -Value ($discOut -join "`r`n") -Encoding UTF8
        Save-Text -LiteralPath $discSrcPath -Value $enDisc -Encoding UTF8 -NoNewline
    }

    # Settings window + tray dictionary. Keys are English, so an existing entry is kept (manual fixes survive)
    # unless -Force; strings no longer in the UI are dropped.
    $uiPath = Join-Path $dir 'ui.json'
    $oldUi = Read-UiJson $uiPath
    $todo = @()
    foreach ($s in $uiStrings) { if ($Force -or -not $oldUi.ContainsKey($s)) { $todo += $s } }
    $newUi = @{}
    if ($todo.Count -gt 0) { $newUi = Get-TranslationBatch $todo $gcode }
    $json = @('{')
    $n = 0
    foreach ($s in $uiStrings) {
        $t = $null
        if ($newUi.ContainsKey($s)) { $t = $newUi[$s] } elseif ($oldUi.ContainsKey($s)) { $t = $oldUi[$s] }
        if ($null -eq $t -or $t -ceq $s) { continue }
        if ($lang -eq 'sr') { $t = ConvertTo-SerbianLatin $t }
        # Google lowercases many single words ("Protection" -> "zaštita"); keep the English capitalization.
        if ($s -cmatch '^[A-Z]' -and $t.Length -gt 0 -and $t.Substring(0, 1) -cne $t.Substring(0, 1).ToUpper()) {
            $t = $t.Substring(0, 1).ToUpper() + $t.Substring(1)
        }
        # A label ending in ':' must stay a label, so the page's prefix match still lines up.
        if ($s.EndsWith(':') -and -not $t.EndsWith(':') -and -not $t.EndsWith([string][char]0xFF1A)) { $t = $t.TrimEnd('.', ' ') + ':' }
        $sep = ','; if ($n -eq 0) { $sep = '' }
        $json += '  ' + $sep + (ConvertTo-JsonString $s) + ': ' + (ConvertTo-JsonString $t)
        $n++
    }
    $json += '}'
    Save-Text -LiteralPath $uiPath -Value ($json -join "`r`n") -Encoding UTF8
    Write-Host ("   ui.json: {0} of {1} strings translated ({2} new requests)" -f $n, $uiStrings.Count, $todo.Count)
}

# [Languages] list for setup.iss. Official Inno Setup message files are used when the compiler has them;
# otherwise the wizard's standard text stays English and only Gnyida's own messages are translated.
$iss = @(
    '; Generated by tools\translate\Translate-Localization.ps1. Included by installer\setup.iss.',
    'Name: "en"; MessagesFile: "compiler:Default.isl,..\localization\en\installer.isl"'
)
foreach ($row in $table) {
    $f = $row -split '\|'
    $lang = $f[0]; $inno = $f[2]
    if (-not (Test-Path (Join-Path $locDir ($lang + '\installer.isl')))) { continue }
    $name = $lang.Replace('-', '').ToLowerInvariant()
    $tail = ',..\localization\' + $lang + '\installer.isl"; LicenseFile: "..\localization\' + $lang + '\disclaimer.txt"'
    if ($inno) {
        $iss += '#if FileExists(CompilerPath + "Languages\' + $inno + '")'
        $iss += 'Name: "' + $name + '"; MessagesFile: "compiler:Languages\' + $inno + $tail
        $iss += '#else'
        $iss += 'Name: "' + $name + '"; MessagesFile: "compiler:Default.isl' + $tail
        $iss += '#endif'
    }
    else {
        $iss += 'Name: "' + $name + '"; MessagesFile: "compiler:Default.isl' + $tail
    }
}
Save-Text -LiteralPath (Join-Path $locDir 'languages.iss') -Value ($iss -join "`r`n") -Encoding UTF8

if ($fallbacks.Count -gt 0) {
    Write-Host ''
    Write-Host 'Kept in English (a placeholder did not survive translation):' -ForegroundColor Yellow
    $fallbacks | ForEach-Object { Write-Host "  $_" }
}
Write-Host 'Done. Review the files under localization\ before committing.' -ForegroundColor Green
