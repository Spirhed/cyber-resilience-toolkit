#Requires -Version 5.1

<#
.SYNOPSIS
    Runs one or more toolkit Log Analytics queries (law-*.kql) against a workspace and returns or saves
    the result.

.DESCRIPTION
    Reads the query file, removes the header and comment lines, and runs the query with
    Invoke-AzOperationalInsightsQuery. With -OutputFolder, each query is saved as a CSV file named
    after the item ID and the time of the run, and a summary row is returned per query. Without
    -OutputFolder, the rows of a single query are returned to the pipeline.

    The time range comes from the lookback parameter inside each query. The runner does not add a
    time span of its own, so the query behaves the same here as in the portal.

    The runner does not sign in. Run Connect-AzAccount first, with an account that can read the
    workspace (Log Analytics Reader or table-level read access).

.PARAMETER Path
    One or more law-*.kql files. Wildcards are allowed.

.PARAMETER WorkspaceId
    The workspace ID (a GUID, shown as Workspace ID on the workspace overview page). Not the resource ID.

.PARAMETER WaitSeconds
    Upper bound in seconds for the service to process each query. Default 180.

.PARAMETER OutputFolder
    Folder for CSV output. Created if it does not exist. Required when more than one file is given.

.EXAMPLE
    .\tools\Invoke-LawQuery.ps1 -Path .\01-inventory-and-agent-coverage\law-heartbeat-silent-machines.kql -WorkspaceId 00000000-0000-0000-0000-000000000000

    Runs one query and shows the rows.

.EXAMPLE
    .\tools\Invoke-LawQuery.ps1 -Path .\0*\law-*.kql, .\1*\law-*.kql -WorkspaceId 00000000-0000-0000-0000-000000000000 -OutputFolder .\out\2026-12-07

    Runs every Log Analytics query in the toolkit and saves one CSV per query.

.OUTPUTS
    Result rows (single query, no -OutputFolder) or one summary object per query.

.NOTES
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-06)
    Requires    : Az.Accounts and Az.OperationalInsights. A signed-in Az context. Read access to the workspace.
    Changes     : None in Azure. Writes CSV files to -OutputFolder.
    Validation  : static-checked 2026-12-06. Not run against a workspace by the maintainers.

.LINK
    https://learn.microsoft.com/powershell/module/az.operationalinsights/invoke-azoperationalinsightsquery

.LINK
    https://learn.microsoft.com/azure/azure-monitor/logs/api/overview
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string[]]$Path,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$')]
    [string]$WorkspaceId,

    [ValidateRange(10, 600)]
    [int]$WaitSeconds = 180,

    [string]$OutputFolder
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path -Path $PSScriptRoot -ChildPath 'common.ps1')

if (-not (Get-Command -Name Invoke-AzOperationalInsightsQuery -ErrorAction SilentlyContinue)) {
    throw 'Invoke-AzOperationalInsightsQuery was not found. Install the module: Install-Module Az.OperationalInsights -Scope CurrentUser'
}
if (-not (Get-AzContext)) {
    throw 'No Azure context. Run Connect-AzAccount first.'
}

$files = @(Resolve-ToolkitQueryPath -Path $Path)
if ($files.Count -eq 0) { throw 'No query files found.' }
if ($files.Count -gt 1 -and -not $OutputFolder) {
    throw 'More than one query file was given. Use -OutputFolder to save one CSV per query.'
}

foreach ($file in $files) {
    $query = Get-ToolkitQueryFile -Path $file
    $id = $query.Id
    if (-not $id) { $id = [System.IO.Path]::GetFileNameWithoutExtension($file) }
    Write-Verbose ('Running {0} ({1})' -f $id, $query.FileName)

    try {
        $response = Invoke-AzOperationalInsightsQuery -WorkspaceId $WorkspaceId -Query $query.RunText -Wait $WaitSeconds
        $rows = @($response.Results)
    }
    catch {
        Write-Warning ('{0} failed: {1}' -f $id, $_.Exception.Message)
        continue
    }

    if ($OutputFolder) {
        Export-ToolkitResult -Rows $rows -Id $id -OutputFolder $OutputFolder -QueryFile $query.FileName
    }
    else {
        $rows
    }
}
