#Requires -Version 5.1

<#
.SYNOPSIS
    Reads the Windows version of the local computer or of named computers and reports when
    security updates end for it.

.DESCRIPTION
    Reads Win32_OperatingSystem with Get-CimInstance, on the local computer by default or on the
    computers named in -ComputerName over WinRM (WS-Management). The script matches the caption,
    version, build number and product type to a product in reference/windows-lifecycle.csv and
    reports the last day of security updates without Extended Security Updates (ESU), the days
    left and a status. The dates come from the reference file, not from the script.

    WHY IT MATTERS
    Under Microsoft's Fixed Lifecycle Policy security updates end with Extended Support. After
    that they are only available through the paid ESU program, which Microsoft describes as a last
    resort and a temporary bridge, not a long-term solution. Windows 10 and 11 follow the Modern
    Lifecycle Policy, where each version has its own end of servicing. Inventory records can be
    weeks old; this script asks the computer itself.

    HOW TO READ THE RESULT
    One row per computer. LifecycleProduct and ServicingVersion name the matching row in the
    reference file. SecurityUpdatesEnd is the last day of security updates without ESU, and
    DaysLeft is negative when that day has passed. Status is Unsupported, EndsWithin12Months,
    EndsWithin24Months or Supported, from SecurityUpdatesEnd and the two horizons (the names
    assume the default horizons). NotInReference means that the system could not be matched to a
    row, and Detail says why. Error means that the computer could not be read, and Detail holds
    the error. EsuAvailable, LifecycleNote, SourceUrl and VerifiedOn come from the reference file.
    Rows are sorted by Priority (1 Unsupported to 5 Supported), then by DaysLeft.

    WHAT TO DO NEXT
    Put every Unsupported computer in the register of unsupported systems (see
    10-ot-and-disconnected) with an owner, isolation, compensating controls, a replacement date
    and a budget owner. Plan the upgrade or replacement of every EndsWithin12Months computer now.
    Check NotInReference and Error rows by hand. The result is evidence for the plan tasks
    reassess-risk and review-dependencies.

.PARAMETER ComputerName
    One or more computers to read over WinRM. Leave it out to read the local computer without
    network traffic. The account needs the right to read CIM data on each computer; the target's
    own access control decides what it may read.

.PARAMETER LifecyclePath
    Path to windows-lifecycle.csv. Default: reference/windows-lifecycle.csv in the toolkit.

.PARAMETER HorizonShortDays
    The first planning horizon in days. Default 365.

.PARAMETER HorizonLongDays
    The second planning horizon in days. Default 730.

.PARAMETER OutputPath
    Optional path to a CSV file. The objects are also written to the pipeline.

.EXAMPLE
    .\Get-OsSupportStatus.ps1

    Reads the local computer and shows its product, the end of security updates and the status.

.EXAMPLE
    .\Get-OsSupportStatus.ps1 -ComputerName srv01.example.com, srv02.example.com -OutputPath .\out\OSV-PS-01_os-support.csv

    Reads two servers over WinRM and saves the result as CSV.

.EXAMPLE
    .\Get-OsSupportStatus.ps1 -ComputerName (Get-Content .\servers.txt) | Where-Object Status -ne 'Supported' | Format-Table ComputerName, Status, LifecycleProduct, SecurityUpdatesEnd, DaysLeft

    Reads one computer name per line from a file and lists the rows that need attention.

.OUTPUTS
    PSCustomObject with ComputerName, CSName, Priority, Status, LifecycleProduct, ServicingVersion,
    SecurityUpdatesEnd, DaysLeft, EsuAvailable, LifecycleNote, Caption, Version, BuildNumber,
    ProductType, OperatingSystemSKU, InstallDate, LastBootUpTime, Detail, SourceUrl, VerifiedOn.

.NOTES
    ID          : OSV-PS-01
    Category    : 04-os-versions-and-end-of-support
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-07)
    Requires    : Windows PowerShell 5.1 or PowerShell 7, on Windows (Get-CimInstance from the
                  CimCmdlets module), and reference/windows-lifecycle.csv. For -ComputerName: WinRM
                  on the targets and an account that may read CIM data over it.
    Changes     : None. Read-only.
    Network     : None when run locally. With -ComputerName: WinRM (WS-Management) to each named computer.
    Maps to     : Plan: reassess-risk, review-dependencies | Scorecard: Ownership and visibility | NIST CSF 2.0: ID.AM-08, PR.PS-02 | NSM: 1.2.4, 2.3.1
    Limitations : The product is read from the caption, version, build number and product type.
                  The caption can be localised; product names and edition words (Home, Pro, SE,
                  Enterprise, Education, IoT, LTSC, LTSB) are matched in English. Builds that are
                  not in the build map of this script, IoT editions outside LTSC and server
                  products other than Windows Server are reported as NotInReference. The script
                  does not show whether ESU is active or which updates are installed. The dates
                  come from the reference file; check them before you act.
    Validation  : static-checked 2026-12-07. PSScriptAnalyzer reports no errors or warnings. The
                  matching logic was run on PowerShell 7.6 on macOS with mocked
                  Win32_OperatingSystem data. Not run on Windows by the maintainers.

.LINK
    https://learn.microsoft.com/en-us/powershell/module/cimcmdlets/get-ciminstance?view=powershell-5.1

.LINK
    https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-operatingsystem

.LINK
    https://learn.microsoft.com/en-us/windows/win32/sysinfo/operating-system-version

.LINK
    https://learn.microsoft.com/en-us/windows/release-health/supported-versions-windows-client

.LINK
    https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information

.LINK
    https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info

.LINK
    https://learn.microsoft.com/en-us/lifecycle/policies/fixed

.LINK
    https://learn.microsoft.com/en-us/lifecycle/policies/modern

.LINK
    https://learn.microsoft.com/en-us/lifecycle/faq/extended-security-updates
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName,

    [string]$LifecyclePath,

    [ValidateRange(1, 3650)]
    [int]$HorizonShortDays = 365,

    [ValidateRange(1, 3650)]
    [int]$HorizonLongDays = 730,

    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($HorizonLongDays -lt $HorizonShortDays) {
    throw '-HorizonLongDays must be equal to or greater than -HorizonShortDays.'
}
if (-not (Get-Command -Name Get-CimInstance -ErrorAction SilentlyContinue)) {
    throw 'Get-CimInstance is not available. Run the script on Windows.'
}

if (-not $LifecyclePath) {
    $toolkitRoot = Split-Path -Path $PSScriptRoot -Parent
    $LifecyclePath = Join-Path -Path (Join-Path -Path $toolkitRoot -ChildPath 'reference') -ChildPath 'windows-lifecycle.csv'
}
if (-not (Test-Path -LiteralPath $LifecyclePath -PathType Leaf)) {
    throw ('The lifecycle reference file was not found: {0}. Use -LifecyclePath.' -f $LifecyclePath)
}
$lifecycle = @(Import-Csv -LiteralPath $LifecyclePath)
$columns = @()
if ($lifecycle.Count -gt 0) {
    $columns = @($lifecycle[0].PSObject.Properties | ForEach-Object -Process { $_.Name })
}
$missingColumns = @(@('Product', 'Version', 'ExtendedEndDate', 'EsuAvailable', 'Notes', 'SourceUrl', 'VerifiedOn') | Where-Object -FilterScript { $columns -notcontains $_ })
if ($missingColumns.Count -gt 0) {
    throw ('The lifecycle reference file has no rows or lacks the column(s) {0}.' -f ($missingColumns -join ', '))
}

# Build numbers per version, from the Windows release health pages (see .LINK). Builds that are
# not listed here are reported as NotInReference.
$windows11Version = @{ 26300 = '26H2'; 28000 = '26H1'; 26200 = '25H2'; 26100 = '24H2'; 22631 = '23H2'; 22621 = '22H2'; 22000 = '21H2' }
$windows10Version = @{ 19045 = '22H2'; 19044 = '21H2' }
$ltscProduct = @{
    'Windows 11|26100'     = 'Windows 11 Enterprise LTSC 2024'
    'Windows 11|26100|IoT' = 'Windows 11 IoT Enterprise LTSC 2024'
    'Windows 10|19044'     = 'Windows 10 Enterprise LTSC 2021'
    'Windows 10|19044|IoT' = 'Windows 10 IoT Enterprise LTSC 2021'
    'Windows 10|17763'     = 'Windows 10 Enterprise LTSC 2019'
    'Windows 10|17763|IoT' = 'Windows 10 IoT Enterprise LTSC 2019'
    'Windows 10|14393'     = 'Windows 10 2016 LTSB'
    'Windows 10|14393|IoT' = 'Windows 10 IoT Enterprise LTSB 2016'
}
# Windows Server: version 6.x by kernel version, 10.0 by build number.
$serverKernel = @{ '2008 R2' = '6.1'; '2012' = '6.2'; '2012 R2' = '6.3' }
$serverBuild = @{ '2016' = 14393; '2019' = 17763; '2022' = 20348; '2025' = 26100 }
$priority = @{ Unsupported = 1; EndsWithin12Months = 2; EndsWithin24Months = 3; NotInReference = 4; Error = 4; Supported = 5 }

function Resolve-WindowsProduct {
    # Returns the product and version as named in the reference file, or the reason for no match.
    param(
        [string]$Caption,
        [string]$Version,
        [string]$BuildNumber,
        [uint32]$ProductType
    )

    $result = [ordered]@{ Product = $null; ServicingVersion = ''; Detail = '' }
    $kernel = ''
    $kernelMatch = [regex]::Match($Version, '^(\d+)\.(\d+)')
    if ($kernelMatch.Success) {
        $kernel = '{0}.{1}' -f $kernelMatch.Groups[1].Value, $kernelMatch.Groups[2].Value
    }
    $build = 0
    $null = [int]::TryParse($BuildNumber, [ref]$build)

    # Product type 2 is a domain controller and 3 is a server.
    if ($ProductType -eq 2 -or $ProductType -eq 3) {
        $serverMatch = [regex]::Match($Caption, 'Windows Server\W+(2008 R2|2012 R2|2012|2016|2019|2022|2025)\b')
        if (-not $serverMatch.Success) {
            $result.Detail = 'The caption does not name a Windows Server release in the reference file. Check the product and its lifecycle page.'
            return [pscustomobject]$result
        }
        $release = $serverMatch.Groups[1].Value
        if ($serverKernel.ContainsKey($release)) {
            $agrees = ($kernel -eq $serverKernel[$release])
        }
        else {
            $agrees = ($kernel -eq '10.0' -and $build -eq $serverBuild[$release])
        }
        if (-not $agrees) {
            $result.Detail = ('The caption names Windows Server {0}, but version {1} does not match it.' -f $release, $Version)
            return [pscustomobject]$result
        }
        $result.Product = 'Windows Server ' + $release
        return [pscustomobject]$result
    }

    if ($kernel -eq '6.1' -and $Caption -match 'Windows\W+7\b') {
        $result.Product = 'Windows 7'
        return [pscustomobject]$result
    }
    if ($kernel -eq '6.2' -and $Caption -match 'Windows\W+8(?![.\d])') {
        $result.Product = 'Windows 8'
        return [pscustomobject]$result
    }
    if ($kernel -eq '6.3' -and $Caption -match 'Windows\W+8\.1\b') {
        $result.Product = 'Windows 8.1'
        return [pscustomobject]$result
    }

    $family = ''
    if ($kernel -eq '10.0' -and $Caption -match 'Windows\W+11\b') {
        $family = 'Windows 11'
    }
    elseif ($kernel -eq '10.0' -and $Caption -match 'Windows\W+10\b') {
        $family = 'Windows 10'
    }
    if (-not $family) {
        $result.Detail = 'The caption and version do not match a Windows product in the reference file. Check the product and its lifecycle page.'
        return [pscustomobject]$result
    }

    if ($Caption -match '\bLTS[BC]\b') {
        $key = '{0}|{1}' -f $family, $build
        if ($Caption -match '\bIoT\b') {
            $key += '|IoT'
        }
        if ($ltscProduct.ContainsKey($key)) {
            $result.Product = $ltscProduct[$key]
        }
        else {
            $result.Detail = ('{0} LTSC or LTSB with build {1} is not in the build map of this script. Check its lifecycle page.' -f $family, $build)
        }
        return [pscustomobject]$result
    }
    if ($Caption -match '\bIoT\b') {
        $result.Detail = ('{0} IoT edition outside LTSC is not in the reference file. Check its lifecycle page.' -f $family)
        return [pscustomobject]$result
    }

    if ($Caption -match '\b(Home|Pro|SE)\b') {
        $edition = 'Home and Pro'
    }
    elseif ($Caption -match '\b(Enterprise|Education)\b') {
        $edition = 'Enterprise and Education'
    }
    else {
        $result.Detail = 'The edition in the caption is not Home, Pro, SE, Enterprise or Education. Check its lifecycle page.'
        return [pscustomobject]$result
    }

    $versionMap = $windows10Version
    if ($family -eq 'Windows 11') {
        $versionMap = $windows11Version
    }
    if (-not $versionMap.ContainsKey($build)) {
        $result.Detail = ('{0} build {1} is not in the build map of this script. Check the version on the release health page.' -f $family, $build)
        return [pscustomobject]$result
    }
    $result.Product = '{0} {1}' -f $family, $edition
    $result.ServicingVersion = $versionMap[$build]
    return [pscustomobject]$result
}

function Get-SupportBucket {
    # Returns the status for the last day of security updates.
    param(
        [datetime]$EndDate,
        [datetime]$Today,
        [int]$ShortDays,
        [int]$LongDays
    )

    if ($EndDate -lt $Today) { return 'Unsupported' }
    if ($EndDate -lt $Today.AddDays($ShortDays)) { return 'EndsWithin12Months' }
    if ($EndDate -lt $Today.AddDays($LongDays)) { return 'EndsWithin24Months' }
    return 'Supported'
}

$culture = [System.Globalization.CultureInfo]::InvariantCulture
$today = (Get-Date).Date
$cimProperties = @('Caption', 'Version', 'BuildNumber', 'ProductType', 'OperatingSystemSKU', 'CSName', 'InstallDate', 'LastBootUpTime')
$targets = @('')
if ($PSBoundParameters.ContainsKey('ComputerName')) {
    $targets = @($ComputerName)
}

$results = [System.Collections.Generic.List[object]]::new()
foreach ($target in $targets) {
    $label = 'localhost'
    if ($target) {
        $label = $target
    }
    $row = [ordered]@{
        ComputerName       = $label
        CSName             = $null
        Priority           = $priority['Error']
        Status             = 'Error'
        LifecycleProduct   = $null
        ServicingVersion   = $null
        SecurityUpdatesEnd = $null
        DaysLeft           = $null
        EsuAvailable       = $null
        LifecycleNote      = $null
        Caption            = $null
        Version            = $null
        BuildNumber        = $null
        ProductType        = $null
        OperatingSystemSKU = $null
        InstallDate        = $null
        LastBootUpTime     = $null
        Detail             = $null
        SourceUrl          = $null
        VerifiedOn         = $null
    }
    try {
        $cimParameters = @{ ClassName = 'Win32_OperatingSystem'; Property = $cimProperties; ErrorAction = 'Stop' }
        if ($target) {
            $cimParameters['ComputerName'] = $target
            Write-Verbose ('Reading {0} over WinRM' -f $target)
        }
        else {
            Write-Verbose 'Reading the local computer'
        }
        $os = @(Get-CimInstance @cimParameters)[0]
        if (-not $target) {
            $row.ComputerName = $os.CSName
        }
        $row.CSName = $os.CSName
        $row.Caption = ([string]$os.Caption).Trim()
        $row.Version = $os.Version
        $row.BuildNumber = $os.BuildNumber
        $row.ProductType = $os.ProductType
        $row.OperatingSystemSKU = $os.OperatingSystemSKU
        $row.InstallDate = $os.InstallDate
        $row.LastBootUpTime = $os.LastBootUpTime

        $match = Resolve-WindowsProduct -Caption $row.Caption -Version ([string]$os.Version) -BuildNumber ([string]$os.BuildNumber) -ProductType ([uint32]$os.ProductType)
        $row.LifecycleProduct = $match.Product
        $row.ServicingVersion = $match.ServicingVersion
        $row.Detail = $match.Detail
        $row.Status = 'NotInReference'
        if ($match.Product) {
            $entry = @($lifecycle | Where-Object -FilterScript { $_.Product -eq $match.Product -and $_.Version -eq $match.ServicingVersion })
            if ($entry.Count -ne 1) {
                $row.Detail = ('The reference file has {0} rows for {1} {2}; expected one.' -f $entry.Count, $match.Product, $match.ServicingVersion)
            }
            else {
                $end = [datetime]::ParseExact($entry[0].ExtendedEndDate, 'yyyy-MM-dd', $culture)
                $row.Status = Get-SupportBucket -EndDate $end -Today $today -ShortDays $HorizonShortDays -LongDays $HorizonLongDays
                $row.SecurityUpdatesEnd = $end.ToString('yyyy-MM-dd', $culture)
                $row.DaysLeft = [int]($end - $today).TotalDays
                $row.EsuAvailable = $entry[0].EsuAvailable
                $row.LifecycleNote = $entry[0].Notes
                $row.SourceUrl = $entry[0].SourceUrl
                $row.VerifiedOn = $entry[0].VerifiedOn
            }
        }
        $row.Priority = $priority[$row.Status]
    }
    catch {
        $row.Status = 'Error'
        $row.Priority = $priority['Error']
        $row.Detail = $_.Exception.Message
        Write-Warning ('{0}: {1}' -f $label, $_.Exception.Message)
    }
    $results.Add([pscustomobject]$row)
}

$sorted = @($results | Sort-Object -Property Priority, DaysLeft, ComputerName)

if ($OutputPath) {
    $folder = Split-Path -Path $OutputPath -Parent
    if ($folder -and -not (Test-Path -LiteralPath $folder)) {
        $null = New-Item -ItemType Directory -Path $folder
    }
    $sorted | Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8
    Write-Verbose ('Wrote {0} rows to {1}' -f $sorted.Count, $OutputPath)
}

$sorted
