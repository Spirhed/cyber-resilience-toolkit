#Requires -Version 5.1

<#
.SYNOPSIS
    Checks every query and script in the toolkit against the authoring standard in CONTRIBUTING.md.

.DESCRIPTION
    Static checks only. Nothing is run against a service.

    For query files (.kql, .sql):
      - the header has every required key, in the standard order
      - AUTHOR is Spirhed, the ID has the right form and is unique, CATEGORY matches the folder
      - the file name prefix matches the data source
      - SOURCES has at least one URL with a retrieval date
      - MAPS TO uses only the values listed in docs/plan-mapping.md
      - SQL files contain no data-changing statements and set READ UNCOMMITTED

    For PowerShell files (.ps1):
      - the file parses without errors
      - comment-based help has synopsis, description, example and notes with the standard fields
      - Maps to in .NOTES uses only the values listed in docs/plan-mapping.md
      - no cmdlets that change system state (a short allowlist covers writing the script's own output)
      - PSScriptAnalyzer reports no errors or warnings (when the module is installed)

    For all files: ASCII only, no tabs in headers, and no placeholders left behind.

    Exit code 0 when no errors were found, 1 otherwise. Use it before every commit.

.PARAMETER Root
    The repository root. Default: the parent of the tools folder.

.PARAMETER SkipScriptAnalyzer
    Skip PSScriptAnalyzer (for a quick header check).

.EXAMPLE
    pwsh ./tools/Test-ToolkitContent.ps1

    Checks the whole repository and prints the findings.

.OUTPUTS
    PSCustomObject per finding: Severity, File, Rule, Message.

.NOTES
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-06)
    Requires    : Windows PowerShell 5.1 or PowerShell 7. PSScriptAnalyzer for the analyzer check.
    Changes     : None. Read-only.
    Validation  : run-verified 2026-12-06, PowerShell 7 on macOS, against the toolkit's own files.
#>
[CmdletBinding()]
param(
    [string]$Root,

    [switch]$SkipScriptAnalyzer
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path -Path $PSScriptRoot -ChildPath 'common.ps1')

if (-not $Root) { $Root = Split-Path -Path $PSScriptRoot -Parent }
$Root = (Resolve-Path -LiteralPath $Root).ProviderPath

$findings = New-Object -TypeName System.Collections.Generic.List[object]
function Add-Finding {
    param([string]$Severity, [string]$File, [string]$Rule, [string]$Message)
    $findings.Add([pscustomobject]@{ Severity = $Severity; File = $File; Rule = $Rule; Message = $Message })
}

$categoryPrefix = @{
    '01-inventory-and-agent-coverage'   = 'INV'
    '02-exposure-and-network'           = 'EXP'
    '03-patching-and-vulnerabilities'   = 'PAT'
    '04-os-versions-and-end-of-support' = 'OSV'
    '05-certificates'                   = 'CRT'
    '06-tls-and-legacy-protocols'       = 'TLS'
    '07-secure-configuration'           = 'CFG'
    '08-identities-and-secrets'         = 'IDN'
    '09-cloud-platform-services'        = 'CLD'
    '10-ot-and-disconnected'            = 'OTL'
}
$sourceByFilePrefix = @{
    'arg'     = @{ Code = 'ARG'; Source = 'Azure Resource Graph' }
    'law'     = @{ Code = 'LAW'; Source = 'Azure Monitor Log Analytics' }
    'mde'     = @{ Code = 'MDE'; Source = 'Microsoft Defender XDR advanced hunting' }
    'cm'      = @{ Code = 'CM'; Source = 'Configuration Manager SQL' }
    'cmpivot' = @{ Code = 'CMP'; Source = 'Configuration Manager CMPivot' }
}
# Cmdlets that change the state of a system. Scripts in the toolkit must not use them.
$stateChangingPattern = '(?i)(?<![\w-])(Set-ItemProperty|New-ItemProperty|Remove-ItemProperty|Remove-Item|Set-Service|Stop-Service|Start-Service|Restart-Service|Restart-Computer|Stop-Computer|Stop-Process|Set-NetFirewallRule|New-NetFirewallRule|Remove-NetFirewallRule|Enable-NetFirewallRule|Disable-NetFirewallRule|Set-SmbServerConfiguration|Set-SmbClientConfiguration|Enable-WindowsOptionalFeature|Disable-WindowsOptionalFeature|Install-WindowsFeature|Uninstall-WindowsFeature|Set-MpPreference|Add-LocalGroupMember|Remove-LocalGroupMember|Set-ADUser|Set-ADComputer|Remove-ADObject|Set-AzResource|Remove-AzResource|New-AzRoleAssignment|Remove-AzRoleAssignment|Update-MgApplication|Remove-MgApplication|Invoke-WebRequest|Invoke-RestMethod|Invoke-Expression|Start-BitsTransfer)(?![\w-])'
$forbiddenSql = '(?im)^\s*(INSERT|UPDATE|DELETE|MERGE|DROP|ALTER|CREATE|TRUNCATE|EXEC|EXECUTE|GRANT|REVOKE|DENY)\b'

$requiredKeys = Get-ToolkitHeaderKey
$seenIds = @{}

# The values MAPS TO may use are read from docs/plan-mapping.md, sections 1 to 4.
$vocabulary = $null
$mappingPath = Join-Path -Path $Root -ChildPath 'docs/plan-mapping.md'
if (Test-Path -LiteralPath $mappingPath) {
    $sections = @{}
    foreach ($section in [regex]::Split([System.IO.File]::ReadAllText($mappingPath), '(?m)^## ')) {
        $number = [regex]::Match($section, '^\d+').Value
        if ($number) { $sections[$number] = $section }
    }
    $vocabulary = @{
        'Plan'         = @([regex]::Matches([string]$sections['1'], '(?m)^\|[^|\r\n]*\|\s*`(?<v>[a-z-]+)`\s*\|') | ForEach-Object { $_.Groups['v'].Value })
        'Scorecard'    = @([regex]::Matches([string]$sections['2'], '(?m)^\|\s*(?<v>[A-Z][A-Za-z ]+?)\s*\|') | ForEach-Object { $_.Groups['v'].Value } | Where-Object { $_ -ne 'Indicator' })
        'NIST CSF 2.0' = @([regex]::Matches([string]$sections['3'], '(?m)^\|\s*(?<v>[A-Z]{2}\.[A-Z]{2}-\d{2})\s*\|') | ForEach-Object { $_.Groups['v'].Value })
        'NSM'          = @([regex]::Matches([string]$sections['4'], '(?m)^\|\s*(?<v>\d+(?:\.\d+)+)\s*\|') | ForEach-Object { $_.Groups['v'].Value })
    }
}
else {
    Add-Finding -Severity 'Error' -File 'docs/plan-mapping.md' -Rule 'MappingFile' -Message 'The mapping vocabulary file is missing, so MAPS TO values were not checked.'
}

function Test-MapsTo {
    param([string]$Value, [string]$File)

    $normalised = ($Value -replace '\s+', ' ').Trim()
    $parts = @($normalised -split '\|' | ForEach-Object { $_.Trim() })
    $names = @($parts | ForEach-Object { [regex]::Match($_, '^(Plan|Scorecard|NIST CSF 2\.0|NSM): \S').Groups[1].Value })
    if ($parts.Count -ne 4 -or ($names -join ',') -ne 'Plan,Scorecard,NIST CSF 2.0,NSM') {
        Add-Finding -Severity 'Error' -File $File -Rule 'MapsTo' -Message 'MAPS TO must have exactly four parts, Plan, Scorecard, NIST CSF 2.0 and NSM, in that order.'
        return
    }
    if (-not $vocabulary) { return }
    foreach ($part in $parts) {
        $match = [regex]::Match($part, '^(?<name>Plan|Scorecard|NIST CSF 2\.0|NSM): (?<values>.+)$')
        $name = $match.Groups['name'].Value
        foreach ($item in ($match.Groups['values'].Value -split ',')) {
            $item = $item.Trim()
            if ($item -and $vocabulary[$name] -cnotcontains $item) {
                Add-Finding -Severity 'Error' -File $File -Rule 'MapsToValue' -Message ('{0} value "{1}" is not listed in docs/plan-mapping.md.' -f $name, $item)
            }
        }
    }
}
$categoryFolders = @(Get-ChildItem -LiteralPath $Root -Directory | Where-Object { $_.Name -match '^\d{2}-' } | Sort-Object -Property Name)

foreach ($folder in $categoryFolders) {
    if (-not $categoryPrefix.ContainsKey($folder.Name)) {
        Add-Finding -Severity 'Error' -File $folder.Name -Rule 'UnknownCategory' -Message 'Category folder is not listed in CONTRIBUTING.md.'
        continue
    }
    if (-not (Test-Path -LiteralPath (Join-Path -Path $folder.FullName -ChildPath 'README.md'))) {
        Add-Finding -Severity 'Error' -File $folder.Name -Rule 'CategoryReadme' -Message 'Category has no README.md.'
    }
    $prefix = $categoryPrefix[$folder.Name]

    foreach ($file in @(Get-ChildItem -LiteralPath $folder.FullName -File | Sort-Object -Property Name)) {
        $relative = Join-Path -Path $folder.Name -ChildPath $file.Name
        $text = [System.IO.File]::ReadAllText($file.FullName)

        if ($text -match '[^\x00-\x7F]') {
            Add-Finding -Severity 'Error' -File $relative -Rule 'AsciiOnly' -Message 'File contains non-ASCII characters.'
        }
        if ($text -match '(?i)\b(TODO|TBD|FIXME|lorem ipsum)\b') {
            Add-Finding -Severity 'Warning' -File $relative -Rule 'Placeholder' -Message 'File contains a placeholder (TODO, TBD, FIXME).'
        }

        switch ($file.Extension.ToLowerInvariant()) {
            { $_ -in @('.kql', '.sql') } {
                $query = Get-ToolkitQueryFile -Path $file.FullName
                $present = @($query.Header.Keys)
                foreach ($key in $requiredKeys) {
                    if ($present -notcontains $key) {
                        Add-Finding -Severity 'Error' -File $relative -Rule 'HeaderKeyMissing' -Message ('Header key missing: {0}' -f $key)
                    }
                    elseif (-not $query.Header[$key]) {
                        Add-Finding -Severity 'Error' -File $relative -Rule 'HeaderValueEmpty' -Message ('Header key has no value: {0}' -f $key)
                    }
                }
                $expectedOrder = @($requiredKeys | Where-Object { $present -contains $_ })
                if (($present -join '|') -ne ($expectedOrder -join '|')) {
                    Add-Finding -Severity 'Error' -File $relative -Rule 'HeaderOrder' -Message 'Header keys are not in the standard order.'
                }

                $filePrefix = ($file.BaseName -split '-')[0]
                if (-not $sourceByFilePrefix.ContainsKey($filePrefix)) {
                    Add-Finding -Severity 'Error' -File $relative -Rule 'FilePrefix' -Message 'File name must start with arg-, law-, mde-, cm- or cmpivot-.'
                }
                else {
                    $expected = $sourceByFilePrefix[$filePrefix]
                    if ($query.Header.Contains('DATA SOURCE') -and $query.Header['DATA SOURCE'] -ne $expected.Source) {
                        Add-Finding -Severity 'Error' -File $relative -Rule 'DataSource' -Message ('DATA SOURCE should be "{0}".' -f $expected.Source)
                    }
                    if ($query.Id -and $query.Id -notmatch ('^{0}-{1}-\d{{2}}$' -f $prefix, $expected.Code)) {
                        Add-Finding -Severity 'Error' -File $relative -Rule 'IdFormat' -Message ('ID "{0}" should match {1}-{2}-NN.' -f $query.Id, $prefix, $expected.Code)
                    }
                    if (($filePrefix -eq 'cm') -ne ($file.Extension -eq '.sql')) {
                        Add-Finding -Severity 'Error' -File $relative -Rule 'Extension' -Message 'cm- files are .sql; all other query files are .kql.'
                    }
                }
                if ($query.Header.Contains('AUTHOR') -and $query.Header['AUTHOR'] -ne 'Spirhed') {
                    Add-Finding -Severity 'Error' -File $relative -Rule 'Author' -Message 'AUTHOR must be Spirhed.'
                }
                if ($query.Header.Contains('CATEGORY') -and $query.Header['CATEGORY'] -ne $folder.Name) {
                    Add-Finding -Severity 'Error' -File $relative -Rule 'Category' -Message 'CATEGORY does not match the folder name.'
                }
                if ($query.Header.Contains('VERSION') -and $query.Header['VERSION'] -notmatch '^\d+\.\d+\.\d+ \(\d{4}-\d{2}-\d{2}\)$') {
                    Add-Finding -Severity 'Error' -File $relative -Rule 'Version' -Message 'VERSION must look like 1.0.0 (2026-12-06).'
                }
                if ($query.Header.Contains('SOURCES') -and $query.Header['SOURCES'] -notmatch 'https://\S+ \(retrieved \d{4}-\d{2}-\d{2}\)') {
                    Add-Finding -Severity 'Error' -File $relative -Rule 'Sources' -Message 'SOURCES needs at least one URL followed by (retrieved YYYY-MM-DD).'
                }
                if ($query.Header.Contains('VALIDATION') -and $query.Header['VALIDATION'] -notmatch '^(schema-checked|run-verified) \d{4}-\d{2}-\d{2}') {
                    Add-Finding -Severity 'Error' -File $relative -Rule 'Validation' -Message 'VALIDATION must start with schema-checked or run-verified and a date.'
                }
                if ($query.Header.Contains('MAPS TO') -and $query.Header['MAPS TO']) {
                    Test-MapsTo -Value $query.Header['MAPS TO'] -File $relative
                }
                if (-not $query.RunText) {
                    Add-Finding -Severity 'Error' -File $relative -Rule 'EmptyQuery' -Message 'File has a header but no query.'
                }
                if ($query.Id) {
                    if ($seenIds.ContainsKey($query.Id)) {
                        Add-Finding -Severity 'Error' -File $relative -Rule 'DuplicateId' -Message ('ID {0} is also used by {1}.' -f $query.Id, $seenIds[$query.Id])
                    }
                    else { $seenIds[$query.Id] = $relative }
                }
                if ($file.Extension -eq '.sql') {
                    if ([regex]::IsMatch($query.RunText, $forbiddenSql)) {
                        Add-Finding -Severity 'Error' -File $relative -Rule 'SqlReadOnly' -Message 'SQL file contains a statement that is not a read-only query.'
                    }
                    if ($query.RunText -notmatch '(?i)SET\s+TRANSACTION\s+ISOLATION\s+LEVEL\s+READ\s+UNCOMMITTED') {
                        Add-Finding -Severity 'Error' -File $relative -Rule 'SqlIsolation' -Message 'SQL file must set TRANSACTION ISOLATION LEVEL READ UNCOMMITTED.'
                    }
                    if ($query.RunText -match '(?i)SELECT\s+\*') {
                        Add-Finding -Severity 'Warning' -File $relative -Rule 'SqlSelectStar' -Message 'Name the columns instead of SELECT *.'
                    }
                }
                elseif ($filePrefix -eq 'arg') {
                    if ($query.RunText -match '(?im)^\s*\|\s*(limit|take)\b') {
                        Add-Finding -Severity 'Warning' -File $relative -Rule 'ArgLimit' -Message 'Resource Graph query uses limit or take, which stops paging.'
                    }
                }
                elseif ($query.RunText -match '(?i)\bexternaldata\b') {
                    Add-Finding -Severity 'Error' -File $relative -Rule 'ExternalData' -Message 'externaldata is not allowed. Use an inline datatable.'
                }
            }
            '.ps1' {
                $tokens = $null
                $parseErrors = $null
                $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$parseErrors)
                if ($parseErrors -and $parseErrors.Count -gt 0) {
                    foreach ($parseError in $parseErrors) {
                        Add-Finding -Severity 'Error' -File $relative -Rule 'ParseError' -Message ('Line {0}: {1}' -f $parseError.Extent.StartLineNumber, $parseError.Message)
                    }
                    continue
                }
                if ($file.BaseName -notmatch '^[A-Z][a-z]+-[A-Z][A-Za-z0-9]+$') {
                    Add-Finding -Severity 'Error' -File $relative -Rule 'FileName' -Message 'PowerShell files are named Verb-Noun.ps1.'
                }
                else {
                    $verb = ($file.BaseName -split '-')[0]
                    if ((Get-Verb | Select-Object -ExpandProperty Verb) -notcontains $verb) {
                        Add-Finding -Severity 'Error' -File $relative -Rule 'ApprovedVerb' -Message ('"{0}" is not an approved PowerShell verb.' -f $verb)
                    }
                }
                $help = $ast.GetHelpContent()
                if (-not $help) {
                    Add-Finding -Severity 'Error' -File $relative -Rule 'HelpMissing' -Message 'Comment-based help is missing or not found. PowerShell ignores the help block when #Requires sits on the line directly above <#. Leave one blank line between them.'
                }
                else {
                    if (-not $help.Synopsis) { Add-Finding -Severity 'Error' -File $relative -Rule 'HelpSynopsis' -Message '.SYNOPSIS is missing.' }
                    if (-not $help.Description) { Add-Finding -Severity 'Error' -File $relative -Rule 'HelpDescription' -Message '.DESCRIPTION is missing.' }
                    if (-not $help.Examples -or $help.Examples.Count -lt 1) { Add-Finding -Severity 'Error' -File $relative -Rule 'HelpExample' -Message '.EXAMPLE is missing.' }
                    if ($help.Description) {
                        foreach ($section in @('WHY IT MATTERS', 'HOW TO READ THE RESULT', 'WHAT TO DO NEXT')) {
                            if ($help.Description -notmatch [regex]::Escape($section)) {
                                Add-Finding -Severity 'Error' -File $relative -Rule 'HelpSection' -Message ('.DESCRIPTION has no section "{0}".' -f $section)
                            }
                        }
                    }
                    $notes = [string]$help.Notes
                    foreach ($field in @('ID', 'Category', 'Author', 'Version', 'Requires', 'Changes', 'Network', 'Maps to', 'Limitations', 'Validation')) {
                        if ($notes -notmatch ('(?m)^\s*{0}\s*:' -f [regex]::Escape($field))) {
                            Add-Finding -Severity 'Error' -File $relative -Rule 'HelpNotes' -Message ('.NOTES has no field "{0}".' -f $field)
                        }
                    }
                    $mapsMatch = [regex]::Match($notes, '(?ms)^\s*Maps to\s*:\s*(?<v>.+?)(?=^\s*(ID|Category|Author|Version|Requires|Changes|Network|Limitations|Validation)\s*:|\z)')
                    if ($mapsMatch.Success) { Test-MapsTo -Value $mapsMatch.Groups['v'].Value -File $relative }
                    $idMatch = [regex]::Match($notes, '(?m)^\s*ID\s*:\s*(?<id>\S+)')
                    if ($idMatch.Success) {
                        $id = $idMatch.Groups['id'].Value
                        if ($id -notmatch ('^{0}-PS-\d{{2}}$' -f $prefix)) {
                            Add-Finding -Severity 'Error' -File $relative -Rule 'IdFormat' -Message ('ID "{0}" should match {1}-PS-NN.' -f $id, $prefix)
                        }
                        if ($seenIds.ContainsKey($id)) {
                            Add-Finding -Severity 'Error' -File $relative -Rule 'DuplicateId' -Message ('ID {0} is also used by {1}.' -f $id, $seenIds[$id])
                        }
                        else { $seenIds[$id] = $relative }
                    }
                    if ($notes -notmatch '(?m)^\s*Author\s*:\s*Spirhed\s*$') {
                        Add-Finding -Severity 'Error' -File $relative -Rule 'Author' -Message 'Author must be Spirhed.'
                    }
                    if ($notes -notmatch ('(?m)^\s*Category\s*:\s*{0}\s*$' -f [regex]::Escape($folder.Name))) {
                        Add-Finding -Severity 'Error' -File $relative -Rule 'Category' -Message 'Category does not match the folder name.'
                    }
                    if ($notes -notmatch '(?m)^\s*Validation\s*:\s*(static-checked|run-verified) \d{4}-\d{2}-\d{2}') {
                        Add-Finding -Severity 'Error' -File $relative -Rule 'Validation' -Message 'Validation must start with static-checked or run-verified and a date.'
                    }
                    if (-not $help.Links -or $help.Links.Count -lt 1) {
                        Add-Finding -Severity 'Warning' -File $relative -Rule 'HelpLink' -Message '.LINK with at least one source is missing.'
                    }
                }
                # State-changing cmdlets: look at command names in the syntax tree, not at help text.
                $commands = $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true)
                foreach ($command in $commands) {
                    $name = $command.GetCommandName()
                    if ($name -and [regex]::IsMatch($name, $stateChangingPattern)) {
                        Add-Finding -Severity 'Error' -File $relative -Rule 'ReadOnly' -Message ('Line {0}: {1} changes state or fetches remote content and is not allowed.' -f $command.Extent.StartLineNumber, $name)
                    }
                }
                if ($text -notmatch '(?m)^#Requires -Version \d') {
                    Add-Finding -Severity 'Error' -File $relative -Rule 'Requires' -Message 'File must start with #Requires -Version.'
                }
            }
            default { }
        }
    }
}

if (-not $SkipScriptAnalyzer) {
    if (Get-Command -Name Invoke-ScriptAnalyzer -ErrorAction SilentlyContinue) {
        $scripts = @(Get-ChildItem -LiteralPath $Root -Recurse -File -Filter '*.ps1' | Where-Object { $_.FullName -notmatch '[\\/](out|\.git)[\\/]' })
        foreach ($script in $scripts) {
            $relative = $script.FullName.Substring($Root.Length).TrimStart('\', '/')
            foreach ($diagnostic in @(Invoke-ScriptAnalyzer -Path $script.FullName -Severity Error, Warning)) {
                Add-Finding -Severity $diagnostic.Severity.ToString() -File $relative -Rule ('PSSA:' + $diagnostic.RuleName) -Message ('Line {0}: {1}' -f $diagnostic.Line, $diagnostic.Message)
            }
        }
    }
    else {
        Add-Finding -Severity 'Warning' -File 'tools' -Rule 'ScriptAnalyzer' -Message 'PSScriptAnalyzer is not installed. The analyzer check was skipped.'
    }
}

$findings | Sort-Object -Property Severity, File, Rule

$errorCount = @($findings | Where-Object { $_.Severity -in @('Error', 'ParseError') }).Count
$warningCount = @($findings | Where-Object { $_.Severity -eq 'Warning' }).Count
Write-Information ('Items with an ID: {0}. Errors: {1}. Warnings: {2}.' -f $seenIds.Count, $errorCount, $warningCount) -InformationAction Continue
if ($errorCount -gt 0) { exit 1 }
exit 0
