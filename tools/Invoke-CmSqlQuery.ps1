#Requires -Version 5.1

<#
.SYNOPSIS
    Runs one or more toolkit Configuration Manager SQL queries (cm-*.sql) against the site database
    and returns or saves the result.

.DESCRIPTION
    Opens a connection to the Configuration Manager site database with Windows integrated
    authentication and read-only application intent, runs the query file and returns the rows. With
    -OutputFolder, each query is saved as a CSV file named after the item ID and the time of the run,
    and a summary row is returned per query.

    The toolkit's SQL files contain SELECT statements against the documented views only, and set the
    isolation level to READ UNCOMMITTED so they do not hold locks on a production site database.
    As a second safeguard the runner refuses to run a file that contains data-changing statements.

    Ask the Configuration Manager administrator for a login with the db_datareader role on the site
    database, or membership in a reporting role. Do not use an account with sysadmin rights.

.PARAMETER Path
    One or more cm-*.sql files. Wildcards are allowed.

.PARAMETER ServerInstance
    The SQL Server that hosts the site database, for example cm-sql01.example.com or
    cm-sql01.example.com\INSTANCE.

.PARAMETER Database
    The site database name, CM_ followed by the site code, for example CM_P01.

.PARAMETER TimeoutSeconds
    Command timeout per query. Default 300.

.PARAMETER TrustServerCertificate
    Accept the SQL Server certificate without validating the chain. Use only when the server uses a
    self-signed certificate and you know which server you connect to.

.PARAMETER OutputFolder
    Folder for CSV output. Created if it does not exist. Required when more than one file is given.

.EXAMPLE
    .\tools\Invoke-CmSqlQuery.ps1 -Path .\04-os-versions-and-end-of-support\cm-os-versions.sql -ServerInstance cm-sql01.example.com -Database CM_P01 | Format-Table

    Runs one query and shows the rows.

.EXAMPLE
    .\tools\Invoke-CmSqlQuery.ps1 -Path .\0*\cm-*.sql, .\1*\cm-*.sql -ServerInstance cm-sql01.example.com -Database CM_P01 -OutputFolder .\out\2026-12-07

    Runs every Configuration Manager SQL query in the toolkit and saves one CSV per query.

.OUTPUTS
    Result rows (single query, no -OutputFolder) or one summary object per query.

.NOTES
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-06)
    Requires    : Windows PowerShell 5.1 on Windows (System.Data.SqlClient). Network access to the SQL
                  Server. A login with read access to the site database views.
    Changes     : None in the database. Writes CSV files to -OutputFolder.
    Validation  : static-checked 2026-12-06. Not run against a site database by the maintainers.

.LINK
    https://learn.microsoft.com/mem/configmgr/develop/core/understand/sqlviews/sql-server-views-configuration-manager

.LINK
    https://learn.microsoft.com/dotnet/api/system.data.sqlclient.sqlconnection.connectionstring
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string[]]$Path,

    [Parameter(Mandatory = $true)]
    [string]$ServerInstance,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9_]+$')]
    [string]$Database,

    [ValidateRange(10, 3600)]
    [int]$TimeoutSeconds = 300,

    [switch]$TrustServerCertificate,

    [string]$OutputFolder
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path -Path $PSScriptRoot -ChildPath 'common.ps1')

$files = @(Resolve-ToolkitQueryPath -Path $Path)
if ($files.Count -eq 0) { throw 'No query files found.' }
if ($files.Count -gt 1 -and -not $OutputFolder) {
    throw 'More than one query file was given. Use -OutputFolder to save one CSV per query.'
}

$builder = New-Object -TypeName System.Data.SqlClient.SqlConnectionStringBuilder
$builder['Data Source'] = $ServerInstance
$builder['Initial Catalog'] = $Database
$builder['Integrated Security'] = $true
$builder['Application Name'] = 'cyber-resilience-toolkit'
$builder['ApplicationIntent'] = 'ReadOnly'
$builder['Encrypt'] = $true
$builder['TrustServerCertificate'] = [bool]$TrustServerCertificate

# Statements that change data or run procedures do not belong in a toolkit query.
$forbidden = '(?im)^\s*(INSERT|UPDATE|DELETE|MERGE|DROP|ALTER|CREATE|TRUNCATE|EXEC|EXECUTE|GRANT|REVOKE|DENY|BACKUP|RESTORE)\b'

foreach ($file in $files) {
    $query = Get-ToolkitQueryFile -Path $file
    $id = $query.Id
    if (-not $id) { $id = [System.IO.Path]::GetFileNameWithoutExtension($file) }

    if ([regex]::IsMatch($query.RunText, $forbidden)) {
        Write-Warning ('{0} was not run: the file contains a statement that is not a read-only query.' -f $id)
        continue
    }
    Write-Verbose ('Running {0} ({1})' -f $id, $query.FileName)

    $rows = New-Object -TypeName System.Collections.Generic.List[object]
    $connection = New-Object -TypeName System.Data.SqlClient.SqlConnection -ArgumentList $builder.ConnectionString
    try {
        $connection.Open()
        $command = $connection.CreateCommand()
        $command.CommandText = $query.RunText
        $command.CommandTimeout = $TimeoutSeconds
        $reader = $command.ExecuteReader()
        try {
            while ($reader.Read()) {
                $record = [ordered]@{}
                for ($i = 0; $i -lt $reader.FieldCount; $i++) {
                    $value = $reader.GetValue($i)
                    if ($value -is [System.DBNull]) { $value = $null }
                    $record[$reader.GetName($i)] = $value
                }
                $rows.Add([pscustomobject]$record)
            }
        }
        finally {
            $reader.Close()
        }
    }
    catch {
        Write-Warning ('{0} failed: {1}' -f $id, $_.Exception.Message)
        continue
    }
    finally {
        $connection.Dispose()
    }

    if ($OutputFolder) {
        Export-ToolkitResult -Rows $rows.ToArray() -Id $id -OutputFolder $OutputFolder -QueryFile $query.FileName
    }
    else {
        $rows
    }
}
