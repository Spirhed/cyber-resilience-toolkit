#Requires -Version 5.1

<#
.SYNOPSIS
    Runs one or more toolkit Azure Resource Graph queries (arg-*.kql) and returns or saves the result.

.DESCRIPTION
    Reads the query file, removes the header and comment lines, runs the query with Search-AzGraph and
    pages through the result until all rows are fetched. With -OutputFolder, each query is saved as a
    CSV file named after the item ID and the time of the run, and a summary row is returned per query.
    Without -OutputFolder, the rows of a single query are returned to the pipeline.

    The runner does not sign in. Run Connect-AzAccount first, with an account that has Reader on the
    subscriptions you want to examine.

    Azure Resource Graph returns at most 1,000 rows per request. The runner pages with the skip token.
    Paging only works when the query keeps the id column and does not use limit or take, which is why
    the toolkit's Resource Graph queries follow that rule.

.PARAMETER Path
    One or more arg-*.kql files. Wildcards are allowed, for example .\0*\arg-*.kql

.PARAMETER Subscription
    Subscription IDs to query. Default: the subscriptions in the current Az context.

.PARAMETER ManagementGroup
    Management group names to query instead of subscriptions.

.PARAMETER UseTenantScope
    Query every subscription the account can read in the tenant.

.PARAMETER OutputFolder
    Folder for CSV output. Created if it does not exist. Required when more than one file is given.

.EXAMPLE
    .\tools\Invoke-ArgQuery.ps1 -Path .\01-inventory-and-agent-coverage\arg-arc-machines-inventory.kql -UseTenantScope | Format-Table

    Runs one query across the tenant and shows the rows.

.EXAMPLE
    .\tools\Invoke-ArgQuery.ps1 -Path .\0*\arg-*.kql, .\1*\arg-*.kql -UseTenantScope -OutputFolder .\out\2026-12-07

    Runs every Resource Graph query in the toolkit and saves one CSV per query.

.OUTPUTS
    Result rows (single query, no -OutputFolder) or one summary object per query (Id, Rows, QueryFile,
    Output, RunAtUtc).

.NOTES
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-06)
    Requires    : Az.Accounts and Az.ResourceGraph. A signed-in Az context. Reader on the scope.
    Changes     : None in Azure. Writes CSV files to -OutputFolder.
    Validation  : static-checked 2026-12-06. Not run against a tenant by the maintainers.

.LINK
    https://learn.microsoft.com/azure/governance/resource-graph/paginate-powershell

.LINK
    https://learn.microsoft.com/powershell/module/az.resourcegraph/search-azgraph
#>
[CmdletBinding(DefaultParameterSetName = 'Default')]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string[]]$Path,

    [Parameter(ParameterSetName = 'Default')]
    [string[]]$Subscription,

    [Parameter(ParameterSetName = 'ManagementGroup', Mandatory = $true)]
    [string[]]$ManagementGroup,

    [Parameter(ParameterSetName = 'Tenant', Mandatory = $true)]
    [switch]$UseTenantScope,

    [string]$OutputFolder
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path -Path $PSScriptRoot -ChildPath 'common.ps1')

if (-not (Get-Command -Name Search-AzGraph -ErrorAction SilentlyContinue)) {
    throw 'Search-AzGraph was not found. Install the module: Install-Module Az.ResourceGraph -Scope CurrentUser'
}
if (-not (Get-AzContext)) {
    throw 'No Azure context. Run Connect-AzAccount first.'
}

$files = @(Resolve-ToolkitQueryPath -Path $Path)
if ($files.Count -eq 0) { throw 'No query files found.' }
if ($files.Count -gt 1 -and -not $OutputFolder) {
    throw 'More than one query file was given. Use -OutputFolder to save one CSV per query.'
}

$scope = @{}
switch ($PSCmdlet.ParameterSetName) {
    'ManagementGroup' { $scope['ManagementGroup'] = $ManagementGroup }
    'Tenant' { $scope['UseTenantScope'] = $UseTenantScope.IsPresent }
    default { if ($Subscription) { $scope['Subscription'] = $Subscription } }
}

$batchSize = 1000

foreach ($file in $files) {
    $query = Get-ToolkitQueryFile -Path $file
    $id = $query.Id
    if (-not $id) { $id = [System.IO.Path]::GetFileNameWithoutExtension($file) }
    Write-Verbose ('Running {0} ({1})' -f $id, $query.FileName)

    $rows = New-Object -TypeName System.Collections.Generic.List[object]
    try {
        $skipToken = $null
        do {
            $arguments = @{ Query = $query.RunText; First = $batchSize }
            if ($skipToken) { $arguments['SkipToken'] = $skipToken }
            $response = Search-AzGraph @arguments @scope
            foreach ($row in @($response.Data)) { $rows.Add($row) }
            $skipToken = $response.SkipToken
        } while ($skipToken)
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
