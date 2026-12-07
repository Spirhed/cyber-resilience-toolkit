#Requires -Version 5.1

<#
.SYNOPSIS
    Compares machine lists from Active Directory, Azure Arc, Azure virtual machines, Defender for Endpoint,
    Configuration Manager and Log Analytics, and shows which sources know each machine.

.DESCRIPTION
    Reads CSV exports from two to six sources, reduces each machine name to its short host name and
    returns one row per machine with a true or false column per source. With -Summary it returns one row
    per source instead: how many machines the source knows, how many it is missing and how many only it
    knows. The script works on files only. It does not connect to any system.

    The exports come from the items in this category, or from any export that has a column of machine
    names:
        Source                   Item         Default name column
        Active Directory         INV-PS-01    HostName
        Azure Arc                INV-ARG-01   ComputerName
        Azure virtual machines   INV-ARG-05   ComputerName
        Defender for Endpoint    INV-MDE-01   DeviceName
        Configuration Manager    INV-CM-01    MachineName
        Log Analytics            INV-LAW-02   Computer

    Names are compared in upper case after these steps: a DOMAIN\ prefix is removed, a fully qualified
    name is cut at the first dot (an IP address is kept whole), and a trailing $ is removed. With
    -MatchOnNetBiosLength, names are also cut to 15 characters, the NetBIOS limit.

    WHY IT MATTERS
    The question in this category is which machines no management or security plane sees. No single
    console answers it, because each plane lists only the machines it already knows. NSM 3.2.3 asks the
    organisation to decide which parts of the ICT system to monitor, and NSM 3.2.5 to verify that the
    monitoring works as intended; both need the list of machines that fall outside. NIST CSF 2.0 ID.AM-01
    asks for a maintained hardware inventory, and the differences between the sources show where the
    inventories disagree.

    HOW TO READ THE RESULT
    Machine rows: Name is the normalised name. In<Source> is true when that source knows the machine.
    The planes are Azure (Arc and Azure virtual machines together, because a machine belongs in one of
    them, not both), Defender for Endpoint, Configuration Manager and Log Analytics. Active Directory is a
    register, not a plane. PlaneCount counts the planes that know the machine. Finding is "Seen by no
    plane" when no plane knows the machine, "Missing from some sources" when at least one plane or Active
    Directory lacks it, and "In all sources" otherwise. MissingFrom lists what lacks it; for Azure it
    shows "Arc or AzureVm". DuplicateIn lists the sources where the name occurs more than once. NamesSeen
    shows the names as the sources wrote them. Rows with the fewest planes come first.
    Summary rows (-Summary): one row per source, plus one row for Azure when both Arc and Azure VM files
    are given. UniqueMachines is the number of machines the source knows and SharePercent its share of
    all machines found in any source. MissingFromThisSource counts machines that other sources know and
    this one does not; OnlyInThisSource counts machines no other source knows. On the Active Directory
    row, OnlyInThisSource is the number of domain machines that no plane sees.

    WHAT TO DO NEXT
    Start with the rows marked "Seen by no plane": for each, the owner confirms that the machine is
    retired, or brings it under management by an agreed date. The list with the decisions is evidence
    for plan task reassess-risk. Then work through MissingFrom with the owner of each plane. The machines
    outside Defender for Endpoint are input to plan task agree-authority. Keep the summary CSV from every
    run: SharePercent per plane is the indicator Ownership and visibility on the scorecard, and the trend
    between runs is evidence for plan task measure-response.

.PARAMETER ActiveDirectoryPath
    CSV export of computer accounts, for example from Get-ActiveDirectoryComputerInventory.ps1.

.PARAMETER ActiveDirectoryNameColumn
    Column with the machine name in the Active Directory file. Default HostName.

.PARAMETER ArcPath
    CSV export of Azure Arc-enabled servers, for example from arg-arc-machines-inventory.kql.

.PARAMETER ArcNameColumn
    Column with the machine name in the Arc file. Default ComputerName.

.PARAMETER AzureVmPath
    CSV export of Azure virtual machines, for example from arg-azure-vm-extension-coverage.kql.

.PARAMETER AzureVmNameColumn
    Column with the machine name in the Azure VM file. Default ComputerName.

.PARAMETER DefenderPath
    CSV export of devices onboarded to Defender for Endpoint, for example from mde-onboarding-status.kql.

.PARAMETER DefenderNameColumn
    Column with the machine name in the Defender file. Default DeviceName.

.PARAMETER ConfigMgrPath
    CSV export of Configuration Manager clients, for example from cm-client-health.sql.

.PARAMETER ConfigMgrNameColumn
    Column with the machine name in the Configuration Manager file. Default MachineName.

.PARAMETER LogAnalyticsPath
    CSV export of machines that report to Log Analytics, for example from law-heartbeat-agent-inventory.kql.

.PARAMETER LogAnalyticsNameColumn
    Column with the machine name in the Log Analytics file. Default Computer.

.PARAMETER Delimiter
    Field separator used in all input files. Default comma.

.PARAMETER MatchOnNetBiosLength
    Cut every name to 15 characters before comparing. Use it when one source holds NetBIOS names
    (Configuration Manager, Active Directory account names) and another holds longer host names.

.PARAMETER Summary
    Return one row per source instead of one row per machine.

.PARAMETER OutputPath
    Optional path of a CSV file for the machine rows. The folder is created if it does not exist.

.PARAMETER SummaryPath
    Optional path of a CSV file for the summary rows. The folder is created if it does not exist.

.EXAMPLE
    .\Compare-InventorySources.ps1 -ActiveDirectoryPath .\out\ad-computers.csv -ArcPath .\out\INV-ARG-01.csv -DefenderPath .\out\INV-MDE-01.csv -ConfigMgrPath .\out\INV-CM-01.csv -LogAnalyticsPath .\out\INV-LAW-02.csv -OutputPath .\out\coverage-machines.csv -SummaryPath .\out\coverage-summary.csv

    Compares five sources, saves one row per machine and one row per source, and returns the machine rows.

.EXAMPLE
    .\Compare-InventorySources.ps1 -ActiveDirectoryPath .\out\ad-computers.csv -DefenderPath .\out\INV-MDE-01.csv | Where-Object { -not $_.InDefender } | Format-Table Name, Finding, NamesSeen

    Lists the domain machines that Defender for Endpoint does not know.

.EXAMPLE
    .\Compare-InventorySources.ps1 -ConfigMgrPath .\out\INV-CM-01.csv -DefenderPath .\out\INV-MDE-01.csv -MatchOnNetBiosLength -Summary

    Compares Configuration Manager with Defender for Endpoint on 15-character names and shows the summary.

.OUTPUTS
    PSCustomObject. Machine rows: Name, In<Source> per source given, SourceCount, PlaneCount, Finding,
    MissingFrom, DuplicateIn, NamesSeen. Summary rows: Source, File, NameColumn, RowsRead,
    RowsWithoutName, UniqueMachines, DuplicateNames, MissingFromThisSource, OnlyInThisSource,
    MachinesInAnySource, SharePercent.

.NOTES
    ID          : INV-PS-02
    Category    : 01-inventory-and-agent-coverage
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-07)
    Requires    : Windows PowerShell 5.1 or PowerShell 7. CSV exports from at least two sources.
    Changes     : None. Read-only. Writes CSV files only when -OutputPath or -SummaryPath is given.
    Network     : None. Reads local files only.
    Maps to     : Plan: reassess-risk, agree-authority, measure-response | Scorecard: Ownership and
                  visibility | NIST CSF 2.0: ID.AM-01, DE.CM-09 | NSM: 1.2.3, 3.2.3, 3.2.5
    Limitations : Matches on names only. Two machines with the same short name in different domains count
                  as one, and a machine renamed between exports counts as two. Windows cuts host names
                  longer than 15 characters to form the NetBIOS name, so use -MatchOnNetBiosLength when
                  sources disagree on long names. The result is only as complete as the exports: a source
                  exported with a narrow scope makes machines look missing. Machines that are in no source
                  at all cannot be found by comparison. SharePercent is written with the decimal separator
                  of the culture settings on the computer that runs the script.
    Validation  : static-checked 2026-12-07. Parses and passes PSScriptAnalyzer 1.25 (Error, Warning) and
                  its compatibility rules for Windows PowerShell 5.1 (syntax, commands, types). Run on
                  PowerShell 7.6 on macOS against generated test files (fully qualified names, DOMAIN\NAME,
                  NAME$, IP addresses, duplicates, long names, Arc and Azure VM files together, an empty
                  file, a missing file, a missing column, semicolon-separated files). Not run on Windows
                  PowerShell 5.1 or against production exports by the maintainers.

.LINK
    https://learn.microsoft.com/powershell/module/microsoft.powershell.utility/import-csv

.LINK
    https://learn.microsoft.com/powershell/module/microsoft.powershell.utility/export-csv

.LINK
    https://learn.microsoft.com/troubleshoot/windows-server/active-directory/naming-conventions-for-computer-domain-site-ou

.LINK
    https://learn.microsoft.com/windows/win32/sysinfo/computer-names
#>
[CmdletBinding()]
param(
    [string]$ActiveDirectoryPath,

    [string]$ActiveDirectoryNameColumn = 'HostName',

    [string]$ArcPath,

    [string]$ArcNameColumn = 'ComputerName',

    [string]$AzureVmPath,

    [string]$AzureVmNameColumn = 'ComputerName',

    [string]$DefenderPath,

    [string]$DefenderNameColumn = 'DeviceName',

    [string]$ConfigMgrPath,

    [string]$ConfigMgrNameColumn = 'MachineName',

    [string]$LogAnalyticsPath,

    [string]$LogAnalyticsNameColumn = 'Computer',

    [char]$Delimiter = ',',

    [switch]$MatchOnNetBiosLength,

    [switch]$Summary,

    [string]$OutputPath,

    [string]$SummaryPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function ConvertTo-ShortHostName {
    # Reduces a machine name to an upper-case short host name, so that names from different sources match.
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Name,

        [switch]$NetBiosLength
    )

    if ([string]::IsNullOrWhiteSpace($Name)) { return $null }
    $value = $Name.Trim()

    # DOMAIN\NAME becomes NAME.
    $slash = $value.LastIndexOf([char]'\')
    if ($slash -ge 0) { $value = $value.Substring($slash + 1) }

    # An IP address is kept whole. Any other name is cut at the first dot (fully qualified name to host name).
    $address = $null
    if (-not [System.Net.IPAddress]::TryParse($value, [ref]$address)) {
        $dot = $value.IndexOf([char]'.')
        if ($dot -gt 0) { $value = $value.Substring(0, $dot) }
    }

    # NAME$ (the form of a computer account name) becomes NAME.
    $value = $value.TrimEnd([char]'$')

    if ($NetBiosLength -and $value.Length -gt 15) { $value = $value.Substring(0, 15) }
    if ($value.Length -eq 0) { return $null }
    return $value.ToUpperInvariant()
}

function Export-ResultFile {
    # Writes rows to a CSV file and creates the folder when needed.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$Rows,

        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $folder = Split-Path -Path $Path -Parent
    if ($folder -and -not (Test-Path -LiteralPath $folder)) {
        $null = New-Item -ItemType Directory -Path $folder
    }
    $Rows | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8
    Write-Verbose ('Wrote {0} rows to {1}' -f $Rows.Count, $Path)
}

# The sources in a fixed order. Active Directory is a register, not a plane. Arc and Azure virtual
# machines form one plane, Azure: a machine is expected in one of them, not in both.
$definitions = @(
    [pscustomobject]@{ Source = 'ActiveDirectory'; Plane = ''; Path = $ActiveDirectoryPath; Column = $ActiveDirectoryNameColumn }
    [pscustomobject]@{ Source = 'Arc'; Plane = 'Azure'; Path = $ArcPath; Column = $ArcNameColumn }
    [pscustomobject]@{ Source = 'AzureVm'; Plane = 'Azure'; Path = $AzureVmPath; Column = $AzureVmNameColumn }
    [pscustomobject]@{ Source = 'Defender'; Plane = 'Defender'; Path = $DefenderPath; Column = $DefenderNameColumn }
    [pscustomobject]@{ Source = 'ConfigMgr'; Plane = 'ConfigMgr'; Path = $ConfigMgrPath; Column = $ConfigMgrNameColumn }
    [pscustomobject]@{ Source = 'LogAnalytics'; Plane = 'LogAnalytics'; Path = $LogAnalyticsPath; Column = $LogAnalyticsNameColumn }
)
$sources = @($definitions | Where-Object { -not [string]::IsNullOrWhiteSpace($_.Path) })
if ($sources.Count -lt 2) {
    throw 'Give at least two sources, for example -ActiveDirectoryPath and -DefenderPath.'
}
$hasDirectory = @($sources | Where-Object { -not $_.Plane }).Count -gt 0
$planes = @(
    foreach ($planeName in @('Azure', 'Defender', 'ConfigMgr', 'LogAnalytics')) {
        $members = @($sources | Where-Object { $_.Plane -eq $planeName } | ForEach-Object { $_.Source })
        if ($members.Count -gt 0) {
            [pscustomobject]@{ Plane = $planeName; Label = ($members -join ' or '); Sources = $members }
        }
    }
)

# Name -> @{ Sources = @{ <source> = <occurrences> }; RawNames = @{ <name as written> = $true } }
$machines = @{}
$statistics = New-Object -TypeName System.Collections.Generic.List[object]

foreach ($source in $sources) {
    if (-not (Test-Path -LiteralPath $source.Path -PathType Leaf)) {
        throw ('{0}: file not found: {1}' -f $source.Source, $source.Path)
    }
    $rows = @(Import-Csv -LiteralPath $source.Path -Delimiter $Delimiter)

    if ($rows.Count -gt 0) {
        $columns = @($rows[0].PSObject.Properties.Name)
        if ($columns -notcontains $source.Column) {
            throw ('{0}: the column "{1}" is not in {2}. Columns in the file: {3}. Name the right column with -{0}NameColumn, or check -Delimiter.' -f $source.Source, $source.Column, $source.Path, ($columns -join ', '))
        }
    }
    else {
        Write-Warning ('{0}: {1} has no rows. Every machine will show as missing from this source.' -f $source.Source, $source.Path)
    }

    $counts = @{}
    $withoutName = 0
    foreach ($row in $rows) {
        $raw = [string]$row.($source.Column)
        $name = ConvertTo-ShortHostName -Name $raw -NetBiosLength:$MatchOnNetBiosLength
        if (-not $name) {
            $withoutName++
            continue
        }
        if ($counts.ContainsKey($name)) { $counts[$name]++ } else { $counts[$name] = 1 }
        if (-not $machines.ContainsKey($name)) {
            $machines[$name] = @{ Sources = @{}; RawNames = @{} }
        }
        $machines[$name].Sources[$source.Source] = $counts[$name]
        $machines[$name].RawNames[$raw.Trim()] = $true
    }
    $duplicateNames = @($counts.Keys | Where-Object { $counts[$_] -gt 1 }).Count
    Write-Verbose ('{0}: {1} rows, {2} machines, {3} rows without a name' -f $source.Source, $rows.Count, $counts.Count, $withoutName)

    $statistics.Add([pscustomobject]@{
            Source          = $source.Source
            Path            = $source.Path
            Column          = $source.Column
            RowsRead        = $rows.Count
            RowsWithoutName = $withoutName
            DuplicateNames  = $duplicateNames
            UniqueMachines  = $counts.Count
        })
}

# One row per machine.
$machineRows = New-Object -TypeName System.Collections.Generic.List[object]
foreach ($name in $machines.Keys) {
    $known = $machines[$name].Sources
    $record = [ordered]@{ Name = $name }
    $duplicated = New-Object -TypeName System.Collections.Generic.List[string]
    foreach ($source in $sources) {
        $present = $known.ContainsKey($source.Source)
        $record['In' + $source.Source] = $present
        if ($present -and $known[$source.Source] -gt 1) { $duplicated.Add($source.Source) }
    }

    $missing = New-Object -TypeName System.Collections.Generic.List[string]
    if ($hasDirectory -and -not $known.ContainsKey('ActiveDirectory')) { $missing.Add('ActiveDirectory') }
    $planeHits = 0
    foreach ($plane in $planes) {
        $seen = @($plane.Sources | Where-Object { $known.ContainsKey($_) }).Count -gt 0
        if ($seen) { $planeHits++ } else { $missing.Add($plane.Label) }
    }

    $finding = 'In all sources'
    if ($planes.Count -gt 0 -and $planeHits -eq 0) { $finding = 'Seen by no plane' }
    elseif ($missing.Count -gt 0) { $finding = 'Missing from some sources' }

    $record['SourceCount'] = $known.Count
    $record['PlaneCount'] = $planeHits
    $record['Finding'] = $finding
    $record['MissingFrom'] = $missing -join '; '
    $record['DuplicateIn'] = $duplicated -join '; '
    $record['NamesSeen'] = (@($machines[$name].RawNames.Keys) | Sort-Object) -join '; '
    $machineRows.Add([pscustomobject]$record)
}
$sortedMachines = @($machineRows | Sort-Object -Property PlaneCount, SourceCount, Name)

# One row per source, and one for Azure when both Arc and Azure VM files are given.
$total = $machines.Count
$groups = New-Object -TypeName System.Collections.Generic.List[object]
foreach ($statistic in $statistics) {
    $groups.Add([pscustomobject]@{ Label = $statistic.Source; Members = @($statistic) })
}
foreach ($plane in @($planes | Where-Object { $_.Sources.Count -gt 1 })) {
    $groups.Add([pscustomobject]@{
            Label   = $plane.Label
            Members = @($statistics | Where-Object { $plane.Sources -contains $_.Source })
        })
}

$summaryRows = New-Object -TypeName System.Collections.Generic.List[object]
foreach ($group in $groups) {
    $memberNames = @($group.Members | ForEach-Object { $_.Source })
    $knownHere = 0
    $missingHere = 0
    $onlyHere = 0
    foreach ($name in $machines.Keys) {
        $known = $machines[$name].Sources
        $hits = @($memberNames | Where-Object { $known.ContainsKey($_) }).Count
        if ($hits -gt 0) {
            $knownHere++
            if ($hits -eq $known.Count) { $onlyHere++ }
        }
        else {
            $missingHere++
        }
    }
    $share = 0
    if ($total -gt 0) { $share = [System.Math]::Round(100 * $knownHere / $total, 1) }

    $rowsRead = 0
    $rowsWithoutName = 0
    $duplicates = 0
    foreach ($member in $group.Members) {
        $rowsRead += $member.RowsRead
        $rowsWithoutName += $member.RowsWithoutName
        $duplicates += $member.DuplicateNames
    }

    $summaryRows.Add([pscustomobject]@{
            Source                = $group.Label
            File                  = (@($group.Members | ForEach-Object { Split-Path -Path $_.Path -Leaf }) -join '; ')
            NameColumn            = (@($group.Members | ForEach-Object { $_.Column }) -join '; ')
            RowsRead              = $rowsRead
            RowsWithoutName       = $rowsWithoutName
            UniqueMachines        = $knownHere
            DuplicateNames        = $duplicates
            MissingFromThisSource = $missingHere
            OnlyInThisSource      = $onlyHere
            MachinesInAnySource   = $total
            SharePercent          = $share
        })
}

if ($OutputPath) { Export-ResultFile -Rows $sortedMachines -Path $OutputPath }
if ($SummaryPath) { Export-ResultFile -Rows $summaryRows.ToArray() -Path $SummaryPath }

if ($Summary) { $summaryRows } else { $sortedMachines }
