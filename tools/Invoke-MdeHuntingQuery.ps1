#Requires -Version 5.1

<#
.SYNOPSIS
    Runs one or more toolkit Defender XDR advanced hunting queries (mde-*.kql) through Microsoft Graph
    and returns or saves the result.

.DESCRIPTION
    Reads the query file, removes the header and comment lines, and runs the query with
    Start-MgSecurityHuntingQuery (Microsoft Graph security API, runHuntingQuery). With -OutputFolder,
    each query is saved as a CSV file named after the item ID and the time of the run, and a summary
    row is returned per query. Without -OutputFolder, the rows of a single query are returned.

    The runner does not sign in. Connect first with the least privileged scope:
        Connect-MgGraph -Scopes ThreatHunting.Read.All

    Advanced hunting has service limits on result size, run time and the number of calls. A query
    that returns very many rows is cut off by the service. Narrow the query parameters when that
    happens. The same queries can be pasted into the Defender portal (Hunting > Advanced hunting).

.PARAMETER Path
    One or more mde-*.kql files. Wildcards are allowed.

.PARAMETER PauseSeconds
    Pause between queries when several files are run, to stay inside the API call limits. Default 3.

.PARAMETER OutputFolder
    Folder for CSV output. Created if it does not exist. Required when more than one file is given.

.EXAMPLE
    Connect-MgGraph -Scopes ThreatHunting.Read.All
    .\tools\Invoke-MdeHuntingQuery.ps1 -Path .\05-certificates\mde-certificates-expiring.kql | Format-Table

    Signs in and runs one query.

.EXAMPLE
    .\tools\Invoke-MdeHuntingQuery.ps1 -Path .\0*\mde-*.kql, .\1*\mde-*.kql -OutputFolder .\out\2026-12-07

    Runs every advanced hunting query in the toolkit and saves one CSV per query.

.OUTPUTS
    Result rows (single query, no -OutputFolder) or one summary object per query.

.NOTES
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-06)
    Requires    : Microsoft.Graph.Authentication and Microsoft.Graph.Security. A Graph session with
                  ThreatHunting.Read.All. A Defender role that allows advanced hunting.
    Changes     : None in Defender. Writes CSV files to -OutputFolder.
    Validation  : static-checked 2026-12-06. Not run against a tenant by the maintainers.

.LINK
    https://learn.microsoft.com/graph/api/security-security-runhuntingquery

.LINK
    https://learn.microsoft.com/powershell/module/microsoft.graph.security/start-mgsecurityhuntingquery
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string[]]$Path,

    [ValidateRange(0, 120)]
    [int]$PauseSeconds = 3,

    [string]$OutputFolder
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path -Path $PSScriptRoot -ChildPath 'common.ps1')

if (-not (Get-Command -Name Start-MgSecurityHuntingQuery -ErrorAction SilentlyContinue)) {
    throw 'Start-MgSecurityHuntingQuery was not found. Install the module: Install-Module Microsoft.Graph.Security -Scope CurrentUser'
}
if (-not (Get-MgContext)) {
    throw 'No Microsoft Graph session. Run: Connect-MgGraph -Scopes ThreatHunting.Read.All'
}

$files = @(Resolve-ToolkitQueryPath -Path $Path)
if ($files.Count -eq 0) { throw 'No query files found.' }
if ($files.Count -gt 1 -and -not $OutputFolder) {
    throw 'More than one query file was given. Use -OutputFolder to save one CSV per query.'
}

$first = $true
foreach ($file in $files) {
    if (-not $first -and $PauseSeconds -gt 0) { Start-Sleep -Seconds $PauseSeconds }
    $first = $false

    $query = Get-ToolkitQueryFile -Path $file
    $id = $query.Id
    if (-not $id) { $id = [System.IO.Path]::GetFileNameWithoutExtension($file) }
    Write-Verbose ('Running {0} ({1})' -f $id, $query.FileName)

    $rows = New-Object -TypeName System.Collections.Generic.List[object]
    try {
        $response = Start-MgSecurityHuntingQuery -Query $query.RunText
        foreach ($result in @($response.Results)) {
            # Each result row is a dictionary of column name to value. The SDK exposes it through
            # AdditionalProperties; fall back to the object itself if it already is a dictionary.
            $source = $result
            if ($result.PSObject.Properties.Name -contains 'AdditionalProperties' -and $result.AdditionalProperties) {
                $source = $result.AdditionalProperties
            }
            $record = [ordered]@{}
            foreach ($key in $source.Keys) { $record[$key] = $source[$key] }
            $rows.Add([pscustomobject]$record)
        }
    }
    catch {
        Write-Warning ('{0} failed: {1}' -f $id, $_.Exception.Message)
        continue
    }

    if ($OutputFolder) {
        Export-ToolkitResult -Rows $rows.ToArray() -Id $id -OutputFolder $OutputFolder -QueryFile $query.FileName
    }
    else {
        $rows
    }
}
