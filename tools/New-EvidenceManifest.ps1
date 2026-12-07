#Requires -Version 5.1

<#
.SYNOPSIS
    Writes a manifest for a folder of toolkit results: file name, item ID, row count, size, SHA-256
    hash and time, so the results can be kept as evidence and compared with the next run.

.DESCRIPTION
    The 90-day plan in the whitepaper asks for evidence, not only for activity. A CSV file from a
    query is evidence when you can say what produced it, when, and that it has not changed since.
    This script lists every result file in a folder with its hash and writes manifest.csv and
    manifest.md next to them. Store the folder where the organisation keeps audit evidence.

    Results may contain host names, account names and addresses. Treat the folder as confidential.
    Do not commit it to a public repository: the toolkit's .gitignore excludes the out/ folder.

.PARAMETER Path
    The folder that holds the result files.

.PARAMETER Note
    A short free-text note that is written into manifest.md, for example the scope of the run.

.EXAMPLE
    .\tools\New-EvidenceManifest.ps1 -Path .\out\2026-12-07 -Note 'First baseline, production subscriptions and site P01'

    Writes manifest.csv and manifest.md for the run.

.OUTPUTS
    PSCustomObject per result file: File, Id, Rows, Bytes, Sha256, LastWriteUtc.

.NOTES
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-06)
    Requires    : Windows PowerShell 5.1 or PowerShell 7.
    Changes     : Writes manifest.csv and manifest.md in the folder. Nothing else.
    Validation  : run-verified 2026-12-06, PowerShell 7 on macOS, against generated test files.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Path,

    [string]$Note
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$folder = (Resolve-Path -LiteralPath $Path).ProviderPath
$files = @(Get-ChildItem -LiteralPath $folder -File | Where-Object { $_.Name -notin @('manifest.csv', 'manifest.md') } | Sort-Object -Property Name)

$entries = foreach ($file in $files) {
    $rows = $null
    if ($file.Extension -eq '.csv') {
        $lineCount = @([System.IO.File]::ReadAllLines($file.FullName)).Count
        $firstLine = ''
        if ($lineCount -gt 0) { $firstLine = ([System.IO.File]::ReadAllLines($file.FullName))[0] }
        if ($firstLine -eq 'NoRows') { $rows = 0 } elseif ($lineCount -gt 0) { $rows = $lineCount - 1 } else { $rows = 0 }
    }
    $id = ''
    $match = [regex]::Match($file.BaseName, '^(?<id>[A-Z]{3}-[A-Z]{2,3}-\d{2})_')
    if ($match.Success) { $id = $match.Groups['id'].Value }

    [pscustomobject]@{
        File         = $file.Name
        Id           = $id
        Rows         = $rows
        Bytes        = $file.Length
        Sha256       = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
        LastWriteUtc = $file.LastWriteTimeUtc.ToString('s') + 'Z'
    }
}
$entries = @($entries)

$manifestCsv = Join-Path -Path $folder -ChildPath 'manifest.csv'
$manifestMd = Join-Path -Path $folder -ChildPath 'manifest.md'

$entries | Export-Csv -LiteralPath $manifestCsv -NoTypeInformation -Encoding UTF8

$lines = @()
$lines += '# Evidence manifest'
$lines += ''
$lines += ('Created (UTC): {0}Z' -f (Get-Date).ToUniversalTime().ToString('s'))
$lines += ('Files: {0}' -f $entries.Count)
if ($Note) { $lines += ('Note: {0}' -f $Note) }
$lines += ''
$lines += 'Row counts for CSV files exclude the header line. A CSV file may count a row twice if a value contains a line break.'
$lines += ''
$lines += '| File | ID | Rows | SHA-256 | Last write (UTC) |'
$lines += '| --- | --- | --- | --- | --- |'
foreach ($entry in $entries) {
    $lines += ('| {0} | {1} | {2} | {3} | {4} |' -f $entry.File, $entry.Id, $entry.Rows, $entry.Sha256, $entry.LastWriteUtc)
}
Set-Content -LiteralPath $manifestMd -Value $lines -Encoding UTF8

$entries
