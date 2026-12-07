#Requires -Version 5.1

<#
.SYNOPSIS
    Calculates patch latency, the days from vendor release to installation, per group and per release month
    from a CSV of update installations, and counts the updates that are still open.

.DESCRIPTION
    Reads one row per machine and update with a release date and an install date. The install date is empty
    when the update is not installed yet. Suitable input is the exports of PAT-ARG-05 (installed) and
    PAT-ARG-07 (still open) together, the export of PAT-LAW-01, or an export from any other patch tool with
    the same information. The script only calculates. It connects to nothing and changes nothing.

    For every scope (all rows, each group, each release month) it reports the number of items, how many are
    installed and how many are open, the median and the 90th percentile of the days to install, the longest
    time to install, the age of the oldest open item and, when you give a target, the share that met it.

    Rows without a valid release date, and rows where the install date is before the release date, are
    reported with a warning and left out. When the same machine and update appear more than once, the row
    with the earliest install date is kept.

    WHY IT MATTERS
    Mitigation latency is the time a known weakness stays open after a fix exists. NSM ICT Security
    Principles 2.3.1 asks for centrally managed practices for security updates, and NIST CSF 2.0 ID.RA-06
    asks that risk responses are planned, prioritised and tracked. A target for patch tempo means little
    until it is measured the same way every month. The median shows the normal case; the 90th percentile
    shows the slow tail, which is where the exposure is.

    HOW TO READ THE RESULT
    One row per scope. Scope is All, Group or ReleaseMonth, and Name is the group or the month (yyyy-MM).
      Items                  Rows in the scope after cleaning.
      Installed, Open        Rows with and without an install date.
      MedianDays             Median days to install for installed rows (mean of the two middle values when
                             the count is even).
      P90Days                90th percentile days to install, nearest-rank method.
      MaxDays                Longest time to install.
      OldestOpenDays         Age in days of the oldest open row, counted to -AsOf.
      InstalledWithinTarget  Installed rows with days to install at or below -TargetDays.
      OpenOverTarget         Open rows already older than -TargetDays.
      WithinTargetPercent    InstalledWithinTarget divided by (Installed + OpenOverTarget). Open rows that
                             are still inside the target are not counted yet.
    MedianDays and P90Days describe installed rows only. Read them together with Open and OldestOpenDays:
    a group with a low median and many old open rows is not fast.

    WHAT TO DO NEXT
    1. Agree a target per group (for example days for critical updates on internet-facing servers) and give
       each group an owner.
    2. Groups whose P90Days or OpenOverTarget break the target get a cause and a change: approval time,
       maintenance windows, restart policy, or machines no process reaches.
    3. Keep the output every month. It is the Mitigation latency indicator on the scorecard and evidence for
       the plan task measure-response.

.PARAMETER Path
    One or more CSV files to read. Use -InputObject or the pipeline for rows that are already in memory.

.PARAMETER InputObject
    Rows with the columns named below, for example from Import-Csv or from a query runner.

.PARAMETER MachineColumn
    Column with the machine name. Default Machine. Used to merge duplicate rows; optional in the input.

.PARAMETER GroupColumn
    Column with the group (resource group, Windows version, owner, collection). Default Group. Rows without
    the column or with an empty value are counted in the group "(none)".

.PARAMETER UpdateColumn
    Column with the update name or KB number. Default Update. Used to merge duplicate rows; optional.

.PARAMETER ReleaseDateColumn
    Column with the date the vendor released the update. Default ReleaseDate. Required.

.PARAMETER InstallDateColumn
    Column with the date the update was installed, empty when it is still open. Default InstallDate.
    Required.

.PARAMETER AsOf
    The date open rows are aged to. Default: now. Use the date of the export for a repeatable result.

.PARAMETER TargetDays
    Optional target in days from release to installation. Without it, the target columns are empty.

.PARAMETER OutputPath
    Optional path to a CSV file. The result rows are also written to the pipeline.

.EXAMPLE
    .\Measure-PatchLatency.ps1 -Path (Get-ChildItem .\out\PAT-ARG-05_*.csv, .\out\PAT-ARG-07_*.csv).FullName -TargetDays 14 | Format-Table

    Measures latency from the PAT-ARG-05 and PAT-ARG-07 exports that tools/Invoke-ArgQuery.ps1 saved with
    -OutputFolder .\out, installed and open updates together, and shows how many met a 14-day target.

.EXAMPLE
    Import-Csv (Get-ChildItem .\out\PAT-LAW-01_*.csv).FullName | .\Measure-PatchLatency.ps1 -AsOf '2026-12-07' -OutputPath .\out\latency-clients.csv

    Measures client latency from an export of PAT-LAW-01, ages open updates to the export date and saves the
    result.

.EXAMPLE
    .\Measure-PatchLatency.ps1 -Path .\export.csv -MachineColumn ComputerName -GroupColumn Owner -UpdateColumn KB -ReleaseDateColumn Released -InstallDateColumn Installed

    Uses an export from another tool with its own column names.

.OUTPUTS
    PSCustomObject with Scope, Name, Items, Installed, Open, MedianDays, P90Days, MaxDays, OldestOpenDays,
    TargetDays, InstalledWithinTarget, OpenOverTarget, WithinTargetPercent, AsOf.

.NOTES
    ID          : PAT-PS-03
    Category    : 03-patching-and-vulnerabilities
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-07)
    Requires    : Windows PowerShell 5.1 or PowerShell 7. No modules, no special rights.
    Changes     : None. Read-only. Writes only the optional -OutputPath file.
    Network     : None.
    Maps to     : Plan: measure-response | Scorecard: Mitigation latency | NIST CSF 2.0: ID.RA-06, PR.PS-02 |
                  NSM: 2.3.1
    Limitations : The result is only as complete as the input. Machines that no tool reports on are not in
                  any export, so add them yourself or report them next to the result as not measured. Days
                  are whole calendar days in UTC. Dates are read in the current culture first and then in
                  the invariant culture; ISO 8601 dates (yyyy-MM-dd) read the same everywhere and are the
                  safest choice. The release date is the vendor's date in the input, so latency per update
                  is only as accurate as that column.
    Validation  : static-checked 2026-12-07. Run on PowerShell 7.6 on macOS against a synthetic test CSV, with
                  median and 90th percentile checked by hand. Not run on Windows PowerShell 5.1 by the
                  maintainers.

.LINK
    https://learn.microsoft.com/azure/update-manager/query-logs

.LINK
    https://learn.microsoft.com/windows/deployment/update/wufb-reports-schema-ucclientupdatestatus

.LINK
    https://learn.microsoft.com/powershell/module/microsoft.powershell.utility/import-csv
#>
[CmdletBinding(DefaultParameterSetName = 'Path')]
param(
    [Parameter(ParameterSetName = 'Path', Mandatory = $true, Position = 0)]
    [string[]]$Path,

    [Parameter(ParameterSetName = 'Object', Mandatory = $true, ValueFromPipeline = $true)]
    [psobject[]]$InputObject,

    [string]$MachineColumn = 'Machine',

    [string]$GroupColumn = 'Group',

    [string]$UpdateColumn = 'Update',

    [string]$ReleaseDateColumn = 'ReleaseDate',

    [string]$InstallDateColumn = 'InstallDate',

    [datetime]$AsOf = (Get-Date),

    [ValidateRange(1, 3650)]
    [int]$TargetDays,

    [string]$OutputPath
)

begin {
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $rows = New-Object -TypeName System.Collections.Generic.List[object]

    function ConvertTo-UtcDate {
        param([object]$Value)

        if ($null -eq $Value) { return $null }
        if ($Value -is [datetime]) {
            if ($Value.Kind -eq [System.DateTimeKind]::Local) { return $Value.ToUniversalTime() }
            return $Value
        }
        $text = ([string]$Value).Trim()
        if (-not $text) { return $null }
        $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
        $parsed = [datetime]::MinValue
        foreach ($culture in @([System.Globalization.CultureInfo]::CurrentCulture, [System.Globalization.CultureInfo]::InvariantCulture)) {
            if ([datetime]::TryParse($text, $culture, $styles, [ref]$parsed)) { return $parsed }
        }
        return $null
    }

    function Get-ColumnValue {
        param([object]$Row, [string]$Column)

        $property = $Row.PSObject.Properties[$Column]
        if ($null -eq $property) { return $null }
        return $property.Value
    }

    function Get-Median {
        param([int[]]$Values)

        if ($Values.Count -eq 0) { return $null }
        $sorted = @($Values | Sort-Object)
        $middle = [int][math]::Floor($sorted.Count / 2)
        if ($sorted.Count % 2 -eq 1) { return [double]$sorted[$middle] }
        return ([double]$sorted[$middle - 1] + [double]$sorted[$middle]) / 2
    }

    function Get-NearestRankPercentile {
        param([int[]]$Values, [double]$Percent)

        if ($Values.Count -eq 0) { return $null }
        $sorted = @($Values | Sort-Object)
        $rank = [int][math]::Ceiling(($Percent / 100) * $sorted.Count)
        if ($rank -lt 1) { $rank = 1 }
        return [int]$sorted[$rank - 1]
    }

    function Measure-LatencyScope {
        param([string]$Scope, [string]$Name, [object[]]$Items, [datetime]$AsOfDate, [object]$Target)

        $installedDays = @($Items | Where-Object { $null -ne $_.DaysToInstall } | ForEach-Object { [int]$_.DaysToInstall })
        $openDays = @($Items | Where-Object { $null -eq $_.DaysToInstall } | ForEach-Object { [int]$_.DaysOpen })

        $withinTarget = $null
        $openOverTarget = $null
        $withinPercent = $null
        if ($null -ne $Target) {
            $withinTarget = @($installedDays | Where-Object { $_ -le $Target }).Count
            $openOverTarget = @($openDays | Where-Object { $_ -gt $Target }).Count
            $decided = $installedDays.Count + $openOverTarget
            if ($decided -gt 0) { $withinPercent = [math]::Round(100 * $withinTarget / $decided, 1) }
        }

        $maxDays = $null
        if ($installedDays.Count -gt 0) { $maxDays = [int]($installedDays | Measure-Object -Maximum).Maximum }
        $oldestOpen = $null
        if ($openDays.Count -gt 0) { $oldestOpen = [int]($openDays | Measure-Object -Maximum).Maximum }

        [pscustomobject]@{
            Scope                 = $Scope
            Name                  = $Name
            Items                 = $Items.Count
            Installed             = $installedDays.Count
            Open                  = $openDays.Count
            MedianDays            = Get-Median -Values $installedDays
            P90Days               = Get-NearestRankPercentile -Values $installedDays -Percent 90
            MaxDays               = $maxDays
            OldestOpenDays        = $oldestOpen
            TargetDays            = $Target
            InstalledWithinTarget = $withinTarget
            OpenOverTarget        = $openOverTarget
            WithinTargetPercent   = $withinPercent
            AsOf                  = $AsOfDate.ToString('yyyy-MM-dd')
        }
    }
}

process {
    if ($PSCmdlet.ParameterSetName -eq 'Path') {
        foreach ($file in $Path) {
            try {
                foreach ($row in (Import-Csv -LiteralPath $file)) { $rows.Add($row) }
            }
            catch {
                Write-Warning ('Could not read {0}: {1}' -f $file, $_.Exception.Message)
            }
        }
    }
    else {
        foreach ($row in $InputObject) { $rows.Add($row) }
    }
}

end {
    $asOfUtc = ConvertTo-UtcDate -Value $AsOf
    $target = $null
    if ($PSBoundParameters.ContainsKey('TargetDays')) { $target = $TargetDays }

    if ($rows.Count -eq 0) {
        Write-Warning 'No input rows.'
        return
    }
    foreach ($column in @($ReleaseDateColumn, $InstallDateColumn)) {
        if ($null -eq $rows[0].PSObject.Properties[$column]) {
            $available = ($rows[0].PSObject.Properties | ForEach-Object { $_.Name }) -join ', '
            throw ('Column "{0}" was not found in the input. Columns found: {1}' -f $column, $available)
        }
    }

    # Clean the rows and calculate days per row.
    $items = @{}
    $rowNumber = 0
    $skipped = 0
    foreach ($row in $rows) {
        $rowNumber++
        $machine = [string](Get-ColumnValue -Row $row -Column $MachineColumn)
        $group = [string](Get-ColumnValue -Row $row -Column $GroupColumn)
        $update = [string](Get-ColumnValue -Row $row -Column $UpdateColumn)
        if (-not $group) { $group = '(none)' }

        $release = ConvertTo-UtcDate -Value (Get-ColumnValue -Row $row -Column $ReleaseDateColumn)
        if ($null -eq $release) {
            Write-Warning ('Row {0} ({1} {2}) left out: no valid release date.' -f $rowNumber, $machine, $update)
            $skipped++
            continue
        }

        $installText = [string](Get-ColumnValue -Row $row -Column $InstallDateColumn)
        $install = $null
        if ($installText.Trim()) {
            $install = ConvertTo-UtcDate -Value (Get-ColumnValue -Row $row -Column $InstallDateColumn)
            if ($null -eq $install) {
                Write-Warning ('Row {0} ({1} {2}) left out: the install date "{3}" could not be read.' -f $rowNumber, $machine, $update, $installText)
                $skipped++
                continue
            }
            if ($install.Date -lt $release.Date) {
                Write-Warning ('Row {0} ({1} {2}) left out: install date is before release date.' -f $rowNumber, $machine, $update)
                $skipped++
                continue
            }
        }

        $daysToInstall = $null
        $daysOpen = $null
        if ($null -ne $install) {
            $daysToInstall = [int]($install.Date - $release.Date).TotalDays
        }
        else {
            $daysOpen = [int]($asOfUtc.Date - $release.Date).TotalDays
        }

        $item = [pscustomobject]@{
            Group         = $group
            ReleaseMonth  = $release.ToString('yyyy-MM')
            Install       = $install
            DaysToInstall = $daysToInstall
            DaysOpen      = $daysOpen
        }

        # Merge duplicates: one item per machine and update, keeping the earliest installation.
        $key = ('{0}|{1}' -f $machine, $update).ToLowerInvariant()
        if (-not $machine -or -not $update) { $key = 'row|' + $rowNumber }
        if ($items.ContainsKey($key)) {
            $existing = $items[$key]
            if ($null -ne $install -and ($null -eq $existing.Install -or $install -lt $existing.Install)) {
                $items[$key] = $item
            }
            Write-Verbose ('Row {0} merged with an earlier row for {1} {2}.' -f $rowNumber, $machine, $update)
        }
        else {
            $items[$key] = $item
        }
    }
    if ($skipped -gt 0) { Write-Warning ('{0} row(s) left out. See the warnings above.' -f $skipped) }

    $all = @($items.Values)
    if ($all.Count -eq 0) {
        Write-Warning 'No valid rows after cleaning.'
        return
    }

    $results = New-Object -TypeName System.Collections.Generic.List[object]
    $results.Add((Measure-LatencyScope -Scope 'All' -Name 'All' -Items $all -AsOfDate $asOfUtc -Target $target))
    foreach ($bucket in ($all | Group-Object -Property Group | Sort-Object -Property Name)) {
        $results.Add((Measure-LatencyScope -Scope 'Group' -Name $bucket.Name -Items @($bucket.Group) -AsOfDate $asOfUtc -Target $target))
    }
    foreach ($bucket in ($all | Group-Object -Property ReleaseMonth | Sort-Object -Property Name)) {
        $results.Add((Measure-LatencyScope -Scope 'ReleaseMonth' -Name $bucket.Name -Items @($bucket.Group) -AsOfDate $asOfUtc -Target $target))
    }

    $properties = @(
        'Scope', 'Name', 'Items', 'Installed', 'Open', 'MedianDays', 'P90Days', 'MaxDays', 'OldestOpenDays',
        'TargetDays', 'InstalledWithinTarget', 'OpenOverTarget', 'WithinTargetPercent', 'AsOf'
    )

    if ($OutputPath) {
        $folder = Split-Path -Path $OutputPath -Parent
        if ($folder -and -not (Test-Path -LiteralPath $folder)) {
            $null = New-Item -ItemType Directory -Path $folder
        }
        $results | Select-Object -Property $properties | Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8
        Write-Verbose ('Wrote {0} rows to {1}' -f $results.Count, $OutputPath)
    }

    $results | Select-Object -Property $properties
}
