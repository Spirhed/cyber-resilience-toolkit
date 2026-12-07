#Requires -Version 5.1

<#
.SYNOPSIS
    Merges snapshot folders from Get-OfflineHostSnapshot.ps1 into one register with one row per host,
    checks each folder against its manifest and adds Windows support end dates from the reference file.

.DESCRIPTION
    Run the script on the analyst workstation, not on the OT host. It finds every snapshot folder under
    -Path (a folder that contains summary.json), checks every file against manifest.csv, and returns one
    row per host from the newest snapshot of that host. When reference/windows-lifecycle.csv exists, the
    script looks up the operating system there and adds the product, the support end date and a support
    status. The file is optional: without it the other columns are still filled in.

    The lookup is by name. A row in the reference file fits when every word of its Product is part of
    the operating system name, for example "Windows Server 2012 R2" in "Microsoft Windows Server 2012 R2
    Standard"; the longest product wins. LTSC and LTSB products also fit without their year, and Windows
    10 and 11 fit on the edition list, for example "Windows 10 Pro" on the "Windows 10 Home and Pro" rows.
    The snapshot does not record the Windows 10 or 11 version (such as 22H2), so those hosts often fit
    more than one row.

    WHY IT MATTERS
    The register of systems that cannot be updated needs facts, not memory: what each host runs, when
    vendor support ended, who can log on and what it listens on. NIST SP 800-82 Rev. 3 notes that OT
    systems may run operating systems the vendor no longer supports, and UK NCSC asks that such products
    are treated as untrusted, with compensating controls and a replacement plan. The hash check shows
    that the files are the ones the collector wrote on the host.

    HOW TO READ THE RESULT
    One row per host. Integrity is Verified when every file matches manifest.csv, Failed when a file is
    missing, changed or not listed (IntegrityDetail says which), and NoManifest when manifest.csv is
    missing. Do not use the data of a host with Failed or NoManifest until you know why.
    SupportStatus:
      Out of support         - the end date in the reference file has passed. With more than one
                               fitting row, every fitting row has ended.
      Check manually         - more than one row fits and not all of them have ended; SupportCandidates
                               lists them. Look up the version on the host or in its documentation.
      Not in reference file  - no row fits, for example Windows XP or Windows Server 2003. Check the
                               product on the Microsoft lifecycle pages.
      No reference file      - reference/windows-lifecycle.csv was not found.
      Supported              - one row fits and its end date has not passed.
      Not read               - summary.json could not be read.
    SupportEnds is the extended end date, or the mainstream end date when the row has no extended date.
    Extended Security Updates are not taken into account: a host covered by them still shows Out of
    support, so record the coverage in the register. DaysSinceLatestHotfix counts from the latest update
    install date to the collection date. RemoteAccessListeningPorts, IndustrialListeningPorts,
    LocalAdministrators and Shares come from the snapshot summary.

    WHAT TO DO NEXT
    1. Collect again from hosts with Integrity Failed or NoManifest, with a new medium if needed.
    2. Resolve Check manually and Not in reference file with the system owner.
    3. Enter every host that is out of support in the register of systems that cannot be updated:
       New-UnsupportedSystemRegister.ps1 -SnapshotRegisterPath <the CSV from this script>. Each row needs
       an owner, a decision and a date. This feeds the plan task "Review supply chains, firmware and
       critical infrastructure".
    4. Hosts that listen on remote access or industrial ports, or have local administrators nobody can
       explain, go to the owner of the zone. This feeds the plan task "Review segmentation,
       administrative access and lateral movement risk".

.PARAMETER Path
    One or more folders that contain snapshot folders, or snapshot folders themselves. Searched
    recursively for summary.json. Required.

.PARAMETER LifecyclePath
    The Windows lifecycle reference file. Default: reference/windows-lifecycle.csv in this repository.
    Expected columns: Product, Edition, Version, MainstreamEndDate, ExtendedEndDate. When the default
    file is missing, the script warns and continues; when a path you give is missing, it stops.

.PARAMETER AsOfDate
    The date to compare the support end dates with. Default: today.

.PARAMETER AllSnapshots
    Return one row per snapshot instead of one row per host (newest snapshot).

.PARAMETER OutputPath
    Optional. Writes the rows to this CSV file as well.

.EXAMPLE
    .\Merge-OfflineHostSnapshot.ps1 -Path E:\snapshots -OutputPath .\out\ot-hosts.csv

    Checks and merges every snapshot on the medium, adds support dates from the reference file and
    saves the register as CSV.

.EXAMPLE
    .\Merge-OfflineHostSnapshot.ps1 -Path .\snapshots -AllSnapshots | Where-Object Integrity -ne 'Verified'

    Lists every snapshot folder whose files do not match its manifest.

.EXAMPLE
    .\Merge-OfflineHostSnapshot.ps1 -Path .\snapshots -AsOfDate 2027-06-30 | Where-Object SupportStatus -eq 'Out of support'

    Shows which hosts will be out of support by 30 June 2027, for budget planning.

.OUTPUTS
    PSCustomObject with ComputerName, Zone, CollectedAtUtc, OperatingSystem, OSVersion, OSBuild,
    InstallDate, LastBootUpTime, Manufacturer, Model, SupportStatus, SupportEnds, SupportProduct,
    SupportCandidates, LatestHotfixDate, DaysSinceLatestHotfix, LocalAdministrators,
    RemoteAccessListeningPorts, IndustrialListeningPorts, Shares, ExpiredCertificateCount, TimeSource,
    AntivirusEnabled, AntivirusSignatureLastUpdated, SectionsFailed, Integrity, IntegrityDetail,
    OlderSnapshots, Note, SnapshotFolder.

.NOTES
    ID          : OTL-PS-02
    Category    : 10-ot-and-disconnected
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-07)
    Requires    : Windows PowerShell 5.1 or PowerShell 7 on the analyst workstation. Read access to the
                  snapshot folders. No modules.
    Changes     : None. Read-only. Snapshot folders and the reference file are only read. Writes a CSV
                  file only when -OutputPath is given.
    Network     : None.
    Maps to     : Plan: review-dependencies, reassess-risk | Scorecard: Ownership and visibility |
                  NIST CSF 2.0: ID.AM-08, PR.PS-02 | NSM: 1.2.3, 1.2.4
    Limitations : Only as good as the snapshots: a section that failed on the host stays empty here. The
                  lookup in the reference file is by name and cannot tell Windows 10 and 11 versions
                  apart. Hosts are matched on computer name, so two hosts with the same name count as
                  one unless -AllSnapshots is used. The manifest shows that files have not changed since
                  the collector wrote them; it does not prove that the host reported the truth.
    Validation  : static-checked 2026-12-07. Run on PowerShell 7.6 on macOS against synthetic snapshot
                  folders with example.com names and the reference file in this repository. Not run
                  against snapshots from real hosts by the maintainers.

.LINK
    https://doi.org/10.6028/NIST.SP.800-82r3

.LINK
    https://www.ncsc.gov.uk/collection/operational-technology/secure-connectivity/principle-1

.LINK
    https://learn.microsoft.com/dotnet/api/system.security.cryptography.hashalgorithm.computehash

.LINK
    https://learn.microsoft.com/dotnet/api/system.security.cryptography.sha256
#>
[CmdletBinding()]
param(
    [string[]]$Path,

    [string]$LifecyclePath,

    [datetime]$AsOfDate = (Get-Date).Date,

    [switch]$AllSnapshots,

    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $Path) {
    throw 'Path is required. Give the folder that holds the snapshot folders.'
}

$invariant = [System.Globalization.CultureInfo]::InvariantCulture

function Get-PropertyValue {
    # Returns a property value, or $null when the object does not have the property (StrictMode safe).
    param($InputObject, [string]$Name)
    if ($null -eq $InputObject) { return $null }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

function ConvertTo-DateValue {
    # Accepts a DateTime (PowerShell 7 turns ISO 8601 text in JSON into DateTime) or ISO 8601 text.
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value }
    $text = [string]$Value
    if (-not $text) { return $null }
    $formats = [string[]]@("yyyy-MM-dd'T'HH:mm:ss'Z'", "yyyy-MM-dd'T'HH:mm:ss", 'yyyy-MM-dd')
    $date = [datetime]::MinValue
    if ([datetime]::TryParseExact($text.Trim(), $formats, $invariant, [System.Globalization.DateTimeStyles]::None, [ref]$date)) {
        return $date
    }
    return $null
}

function Format-DateText {
    # Formats a date value the same way on Windows PowerShell 5.1 and PowerShell 7.
    param($Value, [string]$Format)
    $date = ConvertTo-DateValue -Value $Value
    if ($null -eq $date) { return [string]$Value }
    return $date.ToString($Format, $invariant)
}

function Get-FileSha256 {
    param([string]$FilePath)
    $algorithm = [System.Security.Cryptography.SHA256]::Create()
    $stream = [System.IO.File]::OpenRead($FilePath)
    try {
        $hash = $algorithm.ComputeHash($stream)
    }
    finally {
        $stream.Close()
        $algorithm.Clear()
    }
    return ([System.BitConverter]::ToString($hash) -replace '-', '')
}

function Test-SnapshotIntegrity {
    # Compares every file in the folder with manifest.csv.
    param([string]$Folder)
    $manifestPath = Join-Path -Path $Folder -ChildPath 'manifest.csv'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        return [pscustomobject]@{ Status = 'NoManifest'; Detail = 'manifest.csv is missing' }
    }
    $problems = New-Object -TypeName System.Collections.Generic.List[string]
    $listed = @{}
    foreach ($entry in @(Import-Csv -LiteralPath $manifestPath)) {
        $name = [string](Get-PropertyValue -InputObject $entry -Name 'File')
        $expected = [string](Get-PropertyValue -InputObject $entry -Name 'Sha256')
        if (-not $name -or $name -match '[\\/]' -or $name -eq '..') {
            $problems.Add('invalid entry: ' + $name)
            continue
        }
        $listed[$name] = $true
        $filePath = Join-Path -Path $Folder -ChildPath $name
        if (-not (Test-Path -LiteralPath $filePath -PathType Leaf)) {
            $problems.Add('missing: ' + $name)
            continue
        }
        if ((Get-FileSha256 -FilePath $filePath) -ne $expected) {
            $problems.Add('changed: ' + $name)
        }
    }
    foreach ($file in @(Get-ChildItem -LiteralPath $Folder -File)) {
        if ($file.Name -ne 'manifest.csv' -and -not $listed.ContainsKey($file.Name)) {
            $problems.Add('not in manifest: ' + $file.Name)
        }
    }
    if ($problems.Count -gt 0) {
        return [pscustomobject]@{ Status = 'Failed'; Detail = ($problems -join '; ') }
    }
    return [pscustomobject]@{ Status = 'Verified'; Detail = '' }
}

function Get-WordSet {
    # Lower-case words of a name, for the lookup in the reference file.
    param([string]$Text)
    $set = @{}
    foreach ($word in ($Text.ToLowerInvariant() -split '\s+')) {
        if ($word) { $set[$word] = $true }
    }
    return $set
}

function Test-ProductWordMatch {
    param([string]$Product, [hashtable]$OSWords)
    $words = @($Product.ToLowerInvariant() -split '\s+' | Where-Object { $_ })
    if ($words.Count -eq 0) { return $false }
    foreach ($word in $words) {
        if (-not $OSWords.ContainsKey($word)) { return $false }
    }
    return $true
}

function Get-NormalizedOSName {
    # "Microsoft(R) Windows Server(R) 2008 Standard" -> "Windows Server 2008 Standard"
    param([string]$Caption)
    $text = [string]$Caption
    $text = $text.Replace([string][char]0x00AE, '').Replace([string][char]0x2122, '')
    $text = $text -replace '\((R|TM)\)', ''
    $text = $text -replace '^\s*Microsoft\s+', ''
    return (($text -replace '\s+', ' ').Trim())
}

function Get-EndDate {
    # Extended end date, or the mainstream end date when the row has no extended date.
    param($Row)
    $date = ConvertTo-DateValue -Value (Get-PropertyValue -InputObject $Row -Name 'ExtendedEndDate')
    if ($null -eq $date) { $date = ConvertTo-DateValue -Value (Get-PropertyValue -InputObject $Row -Name 'MainstreamEndDate') }
    return $date
}

function Get-SupportInfo {
    param([string]$Caption, [string]$OSVersion, [string]$OSBuild)
    $result = [pscustomobject]@{ Status = 'No reference file'; Ends = ''; Product = ''; Candidates = '' }
    if ($null -eq $lifecycleRows) { return $result }
    $osName = Get-NormalizedOSName -Caption $Caption
    if (-not $osName) {
        $result.Status = 'Not in reference file'
        return $result
    }
    $osWords = Get-WordSet -Text $osName

    # 1. Every word of the product is in the OS name.
    $hits = @($lifecycleRows | Where-Object { $_.Product -and (Test-ProductWordMatch -Product $_.Product -OSWords $osWords) })
    # 2. LTSC and LTSB products without their year: the OS name does not always carry it.
    if ($hits.Count -eq 0) {
        $hits = @($lifecycleRows | Where-Object {
                $_.Product -match '\b(LTSC|LTSB)\s+\d{4}$' -and
                (Test-ProductWordMatch -Product ($_.Product -replace '\s+\d{4}$', '') -OSWords $osWords)
            })
    }
    # 3. Windows 10 and 11: the family and one of the editions in the Edition column.
    if ($hits.Count -eq 0) {
        $match = [regex]::Match($osName, '^(?<family>Windows \d+) (?<edition>.+)$')
        if ($match.Success) {
            $family = $match.Groups['family'].Value + ' '
            $edition = $match.Groups['edition'].Value.Trim()
            $hits = @($lifecycleRows | Where-Object {
                    $_.Product.StartsWith($family, [System.StringComparison]::OrdinalIgnoreCase) -and
                    (@(([string]$_.Edition) -split ';' | ForEach-Object { $_.Trim() }) -contains $edition)
                })
        }
    }
    if ($hits.Count -eq 0) {
        $result.Status = 'Not in reference file'
        return $result
    }
    # The longest product wins: "Windows Server 2012 R2" before "Windows Server 2012".
    if ($hits.Count -gt 1) {
        $longest = ($hits | ForEach-Object { @($_.Product -split '\s+' | Where-Object { $_ }).Count } | Measure-Object -Maximum).Maximum
        $hits = @($hits | Where-Object { @($_.Product -split '\s+' | Where-Object { $_ }).Count -eq $longest })
    }
    # A version in the reference file that matches the host narrows the list further.
    if ($hits.Count -gt 1) {
        $narrowed = @($hits | Where-Object { $_.Version -and ($_.Version -eq $OSVersion -or $_.Version -eq $OSBuild -or $osWords.ContainsKey(([string]$_.Version).ToLowerInvariant())) })
        if ($narrowed.Count -gt 0) { $hits = $narrowed }
    }

    $described = New-Object -TypeName System.Collections.Generic.List[string]
    $latest = $null
    $undated = 0
    foreach ($hit in $hits) {
        $end = Get-EndDate -Row $hit
        $endText = 'no date'
        if ($null -eq $end) {
            $undated++
        }
        else {
            $endText = $end.ToString('yyyy-MM-dd', $invariant)
            if ($null -eq $latest -or $end -gt $latest) { $latest = $end }
        }
        $described.Add((('{0} {1}: {2}' -f $hit.Product, $hit.Version, $endText) -replace '\s+:', ':'))
    }
    $result.Product = (@($hits | ForEach-Object { $_.Product }) | Select-Object -Unique) -join '; '

    if ($undated -gt 0) {
        $result.Status = 'Check manually'
        $result.Candidates = $described -join '; '
        return $result
    }
    if ($hits.Count -gt 1) {
        $result.Candidates = $described -join '; '
    }
    if ($latest -lt $AsOfDate) {
        # With more than one fitting row, every one of them has ended: out of support whichever version.
        $result.Status = 'Out of support'
        $result.Ends = $latest.ToString('yyyy-MM-dd', $invariant)
        return $result
    }
    if ($hits.Count -eq 1) {
        $result.Status = 'Supported'
        $result.Ends = $latest.ToString('yyyy-MM-dd', $invariant)
        return $result
    }
    $result.Status = 'Check manually'
    return $result
}

# Reference file: optional. Missing default file means a warning, a missing given path stops the run.
$lifecycleRows = $null
$lifecycleGiven = $PSBoundParameters.ContainsKey('LifecyclePath')
if (-not $lifecycleGiven) {
    $LifecyclePath = Join-Path -Path (Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'reference') -ChildPath 'windows-lifecycle.csv'
}
if (Test-Path -LiteralPath $LifecyclePath -PathType Leaf) {
    $rows = @(Import-Csv -LiteralPath $LifecyclePath)
    $required = @('Product', 'Edition', 'Version', 'MainstreamEndDate', 'ExtendedEndDate')
    $columns = @()
    if ($rows.Count -gt 0) { $columns = @($rows[0].PSObject.Properties | ForEach-Object { $_.Name }) }
    $missingColumns = @($required | Where-Object { $columns -notcontains $_ })
    if ($rows.Count -eq 0 -or $missingColumns.Count -gt 0) {
        Write-Warning ('{0} is empty or lacks the columns {1}. Support dates are left empty.' -f $LifecyclePath, ($missingColumns -join ', '))
    }
    else {
        $lifecycleRows = $rows
        Write-Verbose ('Loaded {0} rows from {1}' -f $rows.Count, $LifecyclePath)
    }
}
elseif ($lifecycleGiven) {
    throw ('LifecyclePath "{0}" does not exist.' -f $LifecyclePath)
}
else {
    Write-Warning ('No reference file at {0}. SupportStatus is "No reference file" for every host.' -f $LifecyclePath)
}

# Find the snapshot folders.
$folders = New-Object -TypeName System.Collections.Generic.List[string]
foreach ($root in $Path) {
    if (-not (Test-Path -LiteralPath $root -PathType Container)) {
        Write-Warning ('Path "{0}" is not a folder. Skipped.' -f $root)
        continue
    }
    foreach ($summaryFile in @(Get-ChildItem -LiteralPath $root -Filter 'summary.json' -File -Recurse)) {
        if (-not $folders.Contains($summaryFile.DirectoryName)) { $folders.Add($summaryFile.DirectoryName) }
    }
}
if ($folders.Count -eq 0) {
    Write-Warning 'No snapshot folders (folders with summary.json) were found.'
    return
}

$rowsOut = foreach ($folder in $folders) {
    Write-Verbose ('Reading {0}' -f $folder)
    $integrity = Test-SnapshotIntegrity -Folder $folder
    $summary = $null
    $readError = ''
    try {
        $summary = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText((Join-Path -Path $folder -ChildPath 'summary.json')))
    }
    catch {
        $readError = 'summary.json could not be read: ' + $_.Exception.Message
        Write-Warning ('{0}: {1}' -f $folder, $readError)
    }

    $computerName = [string](Get-PropertyValue -InputObject $summary -Name 'ComputerName')
    if (-not $computerName) { $computerName = (Split-Path -Path $folder -Leaf) -replace '_[^_]*$', '' }
    $caption = [string](Get-PropertyValue -InputObject $summary -Name 'OperatingSystem')
    $osVersion = [string](Get-PropertyValue -InputObject $summary -Name 'OSVersion')
    $osBuild = [string](Get-PropertyValue -InputObject $summary -Name 'OSBuild')
    $collected = ConvertTo-DateValue -Value (Get-PropertyValue -InputObject $summary -Name 'CollectedAtUtc')
    $latestHotfix = ConvertTo-DateValue -Value (Get-PropertyValue -InputObject $summary -Name 'LatestHotfixDate')
    $daysSinceHotfix = $null
    if ($null -ne $collected -and $null -ne $latestHotfix) {
        $daysSinceHotfix = [int][math]::Floor(($collected.Date - $latestHotfix.Date).TotalDays)
    }

    $support = [pscustomobject]@{ Status = 'Not read'; Ends = ''; Product = ''; Candidates = '' }
    if ($null -ne $summary) {
        $support = Get-SupportInfo -Caption $caption -OSVersion $osVersion -OSBuild $osBuild
    }
    $detail = $integrity.Detail
    if ($readError) { $detail = (@($detail, $readError) | Where-Object { $_ }) -join '; ' }

    [pscustomobject]@{
        ComputerName                  = $computerName
        Zone                          = [string](Get-PropertyValue -InputObject $summary -Name 'Zone')
        CollectedAtUtc                = Format-DateText -Value (Get-PropertyValue -InputObject $summary -Name 'CollectedAtUtc') -Format "yyyy-MM-dd'T'HH:mm:ss'Z'"
        OperatingSystem               = $caption.Trim()
        OSVersion                     = $osVersion
        OSBuild                       = $osBuild
        InstallDate                   = Format-DateText -Value (Get-PropertyValue -InputObject $summary -Name 'InstallDate') -Format 'yyyy-MM-dd'
        LastBootUpTime                = Format-DateText -Value (Get-PropertyValue -InputObject $summary -Name 'LastBootUpTime') -Format "yyyy-MM-dd'T'HH:mm:ss"
        Manufacturer                  = [string](Get-PropertyValue -InputObject $summary -Name 'Manufacturer')
        Model                         = [string](Get-PropertyValue -InputObject $summary -Name 'Model')
        SupportStatus                 = $support.Status
        SupportEnds                   = $support.Ends
        SupportProduct                = $support.Product
        SupportCandidates             = $support.Candidates
        LatestHotfixDate              = Format-DateText -Value (Get-PropertyValue -InputObject $summary -Name 'LatestHotfixDate') -Format 'yyyy-MM-dd'
        DaysSinceLatestHotfix         = $daysSinceHotfix
        LocalAdministrators           = [string](Get-PropertyValue -InputObject $summary -Name 'LocalAdministrators')
        RemoteAccessListeningPorts    = [string](Get-PropertyValue -InputObject $summary -Name 'RemoteAccessListeningPorts')
        IndustrialListeningPorts      = [string](Get-PropertyValue -InputObject $summary -Name 'IndustrialListeningPorts')
        Shares                        = [string](Get-PropertyValue -InputObject $summary -Name 'Shares')
        ExpiredCertificateCount       = Get-PropertyValue -InputObject $summary -Name 'ExpiredCertificateCount'
        TimeSource                    = [string](Get-PropertyValue -InputObject $summary -Name 'TimeSource')
        AntivirusEnabled              = Get-PropertyValue -InputObject $summary -Name 'AntivirusEnabled'
        AntivirusSignatureLastUpdated = Format-DateText -Value (Get-PropertyValue -InputObject $summary -Name 'AntivirusSignatureLastUpdated') -Format "yyyy-MM-dd'T'HH:mm:ss"
        SectionsFailed                = [string](Get-PropertyValue -InputObject $summary -Name 'SectionsFailed')
        Integrity                     = $integrity.Status
        IntegrityDetail               = $detail
        OlderSnapshots                = 0
        Note                          = [string](Get-PropertyValue -InputObject $summary -Name 'Note')
        SnapshotFolder                = $folder
        SortTime                      = $collected
    }
}

$rowsOut = @($rowsOut)
if (-not $AllSnapshots) {
    # Keep the newest snapshot per host and count the older ones.
    $rowsOut = @($rowsOut | Group-Object -Property ComputerName | ForEach-Object {
            $newest = @($_.Group | Sort-Object -Property @{ Expression = { if ($null -eq $_.SortTime) { [datetime]::MinValue } else { $_.SortTime } } } -Descending)
            $newest[0].OlderSnapshots = $newest.Count - 1
            $newest[0]
        })
}

$order = @{ 'Out of support' = 1; 'Check manually' = 2; 'Not in reference file' = 3; 'Not read' = 4; 'No reference file' = 5; 'Supported' = 6 }
$result = @($rowsOut |
        Sort-Object -Property @{ Expression = { $order[$_.SupportStatus] } }, ComputerName |
        Select-Object -Property * -ExcludeProperty SortTime)

if ($OutputPath) {
    $result | Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8
    Write-Verbose ('Wrote {0} rows to {1}' -f $result.Count, $OutputPath)
}

$result
