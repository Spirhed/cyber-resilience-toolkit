#Requires -Version 5.1

<#
.SYNOPSIS
    Prints the query part of a toolkit query file, without the header, ready to paste into a portal.

.DESCRIPTION
    The query files carry a long header. Most portals accept the header as comments, but CMPivot and
    some query windows are easier to use with the query alone. This script prints the query text
    without the header. With -IncludeHeader it prints the header fields first, as a reminder of what
    the query answers and how to read it.

.PARAMETER Path
    A .kql or .sql file from the toolkit.

.PARAMETER KeepComments
    Keep comment lines inside the query. By default all full-line comments are removed.

.PARAMETER IncludeHeader
    Also write the header fields (question, how to read, limitations) to the information stream.

.EXAMPLE
    .\tools\Get-QueryText.ps1 -Path .\06-tls-and-legacy-protocols\cmpivot-smb1-configuration.kql | Set-Clipboard

    Copies the query to the clipboard, ready to paste into CMPivot.

.EXAMPLE
    .\tools\Get-QueryText.ps1 -Path .\05-certificates\mde-certificates-expiring.kql -IncludeHeader -InformationAction Continue

    Shows what the query answers and how to read it, then prints the query.

.OUTPUTS
    System.String. The query text.

.NOTES
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-06)
    Requires    : Windows PowerShell 5.1 or PowerShell 7.
    Changes     : None. Read-only.
    Validation  : run-verified 2026-12-06, PowerShell 7 on macOS, against the toolkit's own files.
#>
[CmdletBinding()]
[OutputType([string])]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Path,

    [switch]$KeepComments,

    [switch]$IncludeHeader
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path -Path $PSScriptRoot -ChildPath 'common.ps1')

$query = Get-ToolkitQueryFile -Path $Path

if ($IncludeHeader) {
    foreach ($key in @('ID', 'TITLE', 'QUESTION', 'PREREQS', 'PARAMETERS', 'HOW TO READ', 'NEXT STEP', 'LIMITATIONS')) {
        if ($query.Header.Contains($key)) {
            Write-Information ('{0,-12}: {1}' -f $key, $query.Header[$key])
        }
    }
}

if ($KeepComments) { $query.Body } else { $query.RunText }
