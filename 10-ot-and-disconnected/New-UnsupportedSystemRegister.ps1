#Requires -Version 5.1

<#
.SYNOPSIS
    Creates the register of systems that cannot be updated: a CSV file with the columns a leadership
    decision needs, empty or pre-filled with hosts that are out of vendor support.

.DESCRIPTION
    The script writes a new CSV file. Without -SnapshotRegisterPath the file holds only the column
    names. With -SnapshotRegisterPath it adds one row per host from the CSV that
    Merge-OfflineHostSnapshot.ps1 wrote, for the hosts with SupportStatus "Out of support". With
    -IncludeUnconfirmed it also adds hosts with "Check manually", "Not in reference file", "No
    reference file" and "Not read". Only System, LocationOrZone, OSOrFirmware, VendorSupportEnds, Source
    and Notes are pre-filled. The decision columns stay empty: the owners fill them in.
    Rows from other sources, such as OTL-CM-01, OTL-MDE-02 or a walk-through of a control room, are
    added by hand. The script never overwrites an existing file.

    Columns:
      System                 host name, device name or tag
      Function               what the system does in the process
      Owner                  the person accountable for the system
      LocationOrZone         site, area or network zone
      OSOrFirmware           operating system or firmware, with version
      VendorSupportEnds      date the vendor stopped or stops security updates (yyyy-MM-dd)
      WhyNotUpdated          why it cannot be updated or replaced now
      IsolationInPlace       how it is isolated today: zone, firewall rules, no internet, no email
      CompensatingControls   other controls: allow-listing, monitoring, restricted remote access
      Decision               Replace, Retire, or Keep isolated until a date
      ResidualRiskAcceptedBy name and role of the leader who accepts the remaining risk
      AcceptedOn             date of that decision (yyyy-MM-dd)
      ReplacementDate        planned date for replacement or retirement (yyyy-MM-dd)
      BudgetOwner            who funds the replacement
      NextReviewDate         date the decision is reviewed again (yyyy-MM-dd)
      Source                 where the row came from
      Notes                  anything else, such as Extended Security Updates coverage

    WHY IT MATTERS
    In OT, safety and availability come first. NIST SP 800-82 Rev. 3 notes that updates there need
    testing and planned outages, and that OT systems stay in service for 10 to 15 years or longer,
    sometimes on operating systems the vendor no longer supports. The gap is then whole operating system
    versions and unsupported equipment, not single patches. UK NCSC asks that obsolete products are
    treated as untrusted, protected by compensating controls and covered by a replacement plan. The
    register makes that a decision: each system that is not updated has an owner, a reason, the controls
    in place, a leader who accepts the risk, a replacement date and a review date. Not updating is then
    a decision with an owner and a date, not a default.

    HOW TO READ THE RESULT
    The script returns the rows it wrote. A row is complete when every column from Function to
    NextReviewDate is filled in. Empty Owner, ResidualRiskAcceptedBy or ReplacementDate means that
    nobody has decided yet. A NextReviewDate in the past means the decision has expired.

    WHAT TO DO NEXT
    1. Send the file to the system owners through your normal document sharing and ask them to fill in
       the decision columns for their rows. Keep the register where changes are logged.
    2. Take the register to the leadership group that owns operational risk. Each row needs an accepted
       risk, a replacement date and a budget owner.
    3. Review the register on the NextReviewDate and when a snapshot or query finds new systems. This
       feeds the plan task "Review supply chains, firmware and critical infrastructure", and the rows
       without a replacement date feed the scorecard indicator "Ownership and visibility".

.PARAMETER OutputPath
    Path of the new register CSV file. Required. The script stops if the file exists.

.PARAMETER SnapshotRegisterPath
    Optional. The CSV file from Merge-OfflineHostSnapshot.ps1 -OutputPath. Hosts out of support are
    added as rows.

.PARAMETER IncludeUnconfirmed
    Also add hosts whose support status could not be confirmed: "Check manually", "Not in reference
    file", "No reference file" and "Not read".

.EXAMPLE
    .\New-UnsupportedSystemRegister.ps1 -OutputPath .\out\unsupported-system-register.csv

    Creates an empty register with the column names only.

.EXAMPLE
    .\New-UnsupportedSystemRegister.ps1 -OutputPath .\out\unsupported-system-register.csv -SnapshotRegisterPath .\out\ot-hosts.csv -IncludeUnconfirmed

    Creates the register and pre-fills one row per host that is out of support or not confirmed, from
    the output of Merge-OfflineHostSnapshot.ps1.

.OUTPUTS
    PSCustomObject per register row with System, Function, Owner, LocationOrZone, OSOrFirmware,
    VendorSupportEnds, WhyNotUpdated, IsolationInPlace, CompensatingControls, Decision,
    ResidualRiskAcceptedBy, AcceptedOn, ReplacementDate, BudgetOwner, NextReviewDate, Source, Notes.
    Nothing is returned for an empty register.

.NOTES
    ID          : OTL-PS-03
    Category    : 10-ot-and-disconnected
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-07)
    Requires    : Windows PowerShell 5.1 or PowerShell 7. No modules.
    Changes     : None. Read-only towards every system. Writes one new CSV file at -OutputPath and never
                  overwrites an existing file.
    Network     : None.
    Maps to     : Plan: review-dependencies, reassess-risk | Scorecard: Ownership and visibility |
                  NIST CSF 2.0: ID.RA-06, PR.PS-02, PR.PS-03 | NSM: 1.2.4, 2.2.4
    Limitations : Pre-fills only hosts that Merge-OfflineHostSnapshot.ps1 knows, which means Windows hosts
                  with a snapshot. Controllers, HMIs on embedded systems, network equipment and appliances
                  must be added by hand. The script does not check a register that has been filled in.
                  The register holds names of systems and people: store and share it as an internal
                  document.
    Validation  : static-checked 2026-12-07. Run on PowerShell 7.6 on macOS with synthetic input using
                  example.com names: empty register, pre-filled register, and refusal to overwrite.

.LINK
    https://doi.org/10.6028/NIST.SP.800-82r3

.LINK
    https://www.ncsc.gov.uk/collection/operational-technology/secure-connectivity/principle-1

.LINK
    https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles
#>
[CmdletBinding()]
param(
    [string]$OutputPath,

    [string]$SnapshotRegisterPath,

    [switch]$IncludeUnconfirmed
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $OutputPath) {
    throw 'OutputPath is required. Give the path of the new register CSV file.'
}
if (Test-Path -LiteralPath $OutputPath) {
    throw ('"{0}" already exists. The script never overwrites a register; choose a new file name.' -f $OutputPath)
}
$parent = Split-Path -Path $OutputPath -Parent
if ($parent -and -not (Test-Path -LiteralPath $parent -PathType Container)) {
    throw ('The folder "{0}" does not exist.' -f $parent)
}

$columns = @(
    'System', 'Function', 'Owner', 'LocationOrZone', 'OSOrFirmware', 'VendorSupportEnds', 'WhyNotUpdated',
    'IsolationInPlace', 'CompensatingControls', 'Decision', 'ResidualRiskAcceptedBy', 'AcceptedOn',
    'ReplacementDate', 'BudgetOwner', 'NextReviewDate', 'Source', 'Notes'
)

function ConvertTo-RegisterRow {
    # Builds one row in memory with every column present; columns without a value are empty.
    param([hashtable]$Value)
    $row = [ordered]@{}
    foreach ($column in $columns) {
        $row[$column] = ''
        if ($Value.ContainsKey($column) -and $null -ne $Value[$column]) { $row[$column] = [string]$Value[$column] }
    }
    return [pscustomobject]$row
}

function Get-PropertyValue {
    param($InputObject, [string]$Name)
    if ($null -eq $InputObject) { return $null }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

$rows = New-Object -TypeName System.Collections.Generic.List[object]

if ($SnapshotRegisterPath) {
    if (-not (Test-Path -LiteralPath $SnapshotRegisterPath -PathType Leaf)) {
        throw ('SnapshotRegisterPath "{0}" does not exist.' -f $SnapshotRegisterPath)
    }
    $hosts = @(Import-Csv -LiteralPath $SnapshotRegisterPath)
    if ($hosts.Count -gt 0) {
        $names = @($hosts[0].PSObject.Properties | ForEach-Object { $_.Name })
        $missing = @(@('ComputerName', 'SupportStatus') | Where-Object { $names -notcontains $_ })
        if ($missing.Count -gt 0) {
            throw ('"{0}" lacks the columns {1}. Use the CSV from Merge-OfflineHostSnapshot.ps1 -OutputPath.' -f $SnapshotRegisterPath, ($missing -join ', '))
        }
    }
    $statuses = @('Out of support')
    if ($IncludeUnconfirmed) { $statuses += @('Check manually', 'Not in reference file', 'No reference file', 'Not read') }
    $seen = @{}
    $leftOut = 0
    foreach ($hostRow in $hosts) {
        $status = [string](Get-PropertyValue -InputObject $hostRow -Name 'SupportStatus')
        $name = [string](Get-PropertyValue -InputObject $hostRow -Name 'ComputerName')
        if (-not $name -or $seen.ContainsKey($name)) { continue }
        if ($statuses -notcontains $status) {
            if ($status -ne 'Supported') { $leftOut++ }
            continue
        }
        $seen[$name] = $true
        $os = [string](Get-PropertyValue -InputObject $hostRow -Name 'OperatingSystem')
        $version = [string](Get-PropertyValue -InputObject $hostRow -Name 'OSVersion')
        if ($version) { $os = ('{0} ({1})' -f $os.Trim(), $version) }
        $notes = @()
        $candidates = [string](Get-PropertyValue -InputObject $hostRow -Name 'SupportCandidates')
        if ($candidates) { $notes += 'Candidates: ' + $candidates }
        $integrity = [string](Get-PropertyValue -InputObject $hostRow -Name 'Integrity')
        if ($integrity -and $integrity -ne 'Verified') { $notes += 'Snapshot integrity: ' + $integrity }
        $rows.Add((ConvertTo-RegisterRow -Value @{
                    System            = $name
                    LocationOrZone    = Get-PropertyValue -InputObject $hostRow -Name 'Zone'
                    OSOrFirmware      = $os
                    VendorSupportEnds = Get-PropertyValue -InputObject $hostRow -Name 'SupportEnds'
                    Source            = ('OTL-PS-02 snapshot {0}; {1}' -f (Get-PropertyValue -InputObject $hostRow -Name 'CollectedAtUtc'), $status)
                    Notes             = ($notes -join '; ')
                }))
    }
    if ($leftOut -gt 0) {
        Write-Warning ('{0} host(s) with an unconfirmed support status were left out. Add -IncludeUnconfirmed to include them.' -f $leftOut)
    }
}

if ($rows.Count -gt 0) {
    $rows | Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8 -NoClobber
}
else {
    # Export-Csv writes nothing for zero rows, so write the header line from an empty row.
    $header = @(ConvertTo-RegisterRow -Value @{} | ConvertTo-Csv -NoTypeInformation)[0]
    $header | Out-File -LiteralPath $OutputPath -Encoding utf8 -NoClobber
}
Write-Verbose ('Register written to {0} with {1} row(s).' -f $OutputPath, $rows.Count)

$rows
