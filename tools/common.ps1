# Shared helpers for the runners in tools/. This file is dot-sourced by the runners and is not run alone.
# Author: Spirhed. Read-only: nothing here changes an examined system.

Set-StrictMode -Version Latest

$script:ToolkitHeaderKeys = @(
    'TITLE', 'ID', 'CATEGORY', 'QUESTION', 'DATA SOURCE', 'TABLES', 'PREREQS', 'AUTHOR', 'VERSION', 'WHY',
    'HOW TO RUN', 'PARAMETERS', 'HOW TO READ', 'NEXT STEP', 'MAPS TO', 'LIMITATIONS', 'SOURCES', 'VALIDATION'
)

function Get-ToolkitHeaderKey {
    <#
    .SYNOPSIS
        Returns the header keys every query file must have, in the standard order.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    $script:ToolkitHeaderKeys
}

function Get-ToolkitQueryFile {
    <#
    .SYNOPSIS
        Reads a toolkit query file (.kql or .sql) and returns its header fields and its query text.
    .DESCRIPTION
        The header is the block of comment lines at the top of the file. Body is the query as written
        after the header. RunText is the body without full-line comments, ready to send to a service.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $resolved = (Resolve-Path -LiteralPath $Path).ProviderPath
    $extension = [System.IO.Path]::GetExtension($resolved).ToLowerInvariant()
    $prefix = '//'
    if ($extension -eq '.sql') { $prefix = '--' }

    $lines = [System.IO.File]::ReadAllLines($resolved)
    $header = [ordered]@{}
    $currentKey = $null
    $index = 0
    $keyPattern = '^' + [regex]::Escape($prefix) + '\s?(?<key>[A-Z][A-Z ]*[A-Z])\s*:\s?(?<value>.*)$'

    while ($index -lt $lines.Count) {
        $line = $lines[$index]
        if (-not $line.StartsWith($prefix)) { break }

        $match = [regex]::Match($line, $keyPattern)
        if ($match.Success -and ($script:ToolkitHeaderKeys -contains $match.Groups['key'].Value)) {
            $currentKey = $match.Groups['key'].Value
            $header[$currentKey] = $match.Groups['value'].Value.Trim()
        }
        elseif ($currentKey) {
            $continuation = $line.Substring($prefix.Length).Trim()
            if ($continuation) {
                if ($currentKey -eq 'SOURCES') {
                    $header[$currentKey] = (($header[$currentKey], $continuation) | Where-Object { $_ }) -join "`n"
                }
                else {
                    $header[$currentKey] = (($header[$currentKey], $continuation) | Where-Object { $_ }) -join ' '
                }
            }
        }
        $index++
    }

    $bodyLines = @()
    if ($index -lt $lines.Count) { $bodyLines = $lines[$index..($lines.Count - 1)] }
    $body = ($bodyLines -join "`n").Trim()
    $runLines = $bodyLines | Where-Object { -not $_.TrimStart().StartsWith($prefix) }
    $runText = ($runLines -join "`n").Trim()

    [pscustomobject]@{
        Path     = $resolved
        FileName = [System.IO.Path]::GetFileName($resolved)
        Prefix   = $prefix
        Header   = $header
        Id       = $header['ID']
        Title    = $header['TITLE']
        Body     = $body
        RunText  = $runText
    }
}

function Resolve-ToolkitQueryPath {
    <#
    .SYNOPSIS
        Expands one or more paths or wildcards to query files, in a stable order.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Path
    )

    $found = @()
    foreach ($item in $Path) {
        $resolved = @(Resolve-Path -Path $item -ErrorAction SilentlyContinue)
        if ($resolved.Count -eq 0) {
            Write-Warning ('No file matches {0}' -f $item)
            continue
        }
        foreach ($entry in $resolved) { $found += $entry.ProviderPath }
    }
    @($found | Sort-Object -Unique)
}

function Export-ToolkitResult {
    <#
    .SYNOPSIS
        Writes result rows to a CSV file named after the item ID and the UTC time, and returns a summary row.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$Rows,

        [Parameter(Mandatory = $true)]
        [string]$Id,

        [Parameter(Mandatory = $true)]
        [string]$OutputFolder,

        [string]$QueryFile
    )

    if (-not (Test-Path -LiteralPath $OutputFolder)) {
        $null = New-Item -ItemType Directory -Path $OutputFolder
    }
    $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
    $safeId = ($Id -replace '[^A-Za-z0-9\-]', '_')
    $file = Join-Path -Path $OutputFolder -ChildPath ('{0}_{1}Z.csv' -f $safeId, $stamp)

    if ($Rows.Count -gt 0) {
        $Rows | Export-Csv -LiteralPath $file -NoTypeInformation -Encoding UTF8
    }
    else {
        # An empty result is evidence too: keep a file that says the query returned no rows.
        Set-Content -LiteralPath $file -Value 'NoRows' -Encoding UTF8
    }

    [pscustomobject]@{
        Id        = $Id
        Rows      = $Rows.Count
        QueryFile = $QueryFile
        Output    = $file
        RunAtUtc  = (Get-Date).ToUniversalTime().ToString('s') + 'Z'
    }
}
