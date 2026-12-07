#Requires -Version 3.0

<#
.SYNOPSIS
    Collects a read-only snapshot of a disconnected Windows host to a folder, for analysis on another
    computer. No network traffic is started by the script and nothing on the host is changed.

.DESCRIPTION
    Run the script locally on an isolated or disconnected Windows host, for example from removable media.
    Follow the site's rules for removable media: use approved media and scan it before it is connected to
    the host. The script creates one folder per run under -OutputPath, named <computer name>_<UTC time>,
    and writes each section as JSON and CSV:
      system                 OS name, version, build, install date, last boot, hardware vendor and model, BIOS
      hotfixes               installed updates with install dates (Win32_QuickFixEngineering)
      software               installed software from the 64-bit and 32-bit uninstall registry keys
      services               services with state, start mode and start account
      local-administrators   members of the built-in Administrators group
      network-adapters       IP-enabled adapters with addresses, gateways and DNS servers
      routes                 the IPv4 route table
      listening-ports        TCP and UDP ports the host listens on, with the owning process ID
      shares                 shared folders
      certificates           machine certificates (LocalMachine\My) with expiry, key algorithm and key size
      time-source            Windows Time configuration and current source
      defender               Microsoft Defender Antivirus status, where the Defender WMI class exists
    It also writes summary.json (one record for the host), errors.csv (sections that failed) and
    manifest.csv (SHA-256 of every file), so the analyst can check that nothing changed on the way.
    Each section runs on its own: one failure is recorded in errors.csv and the run continues.

    WHY IT MATTERS
    Central tools do not see hosts that are isolated, vendor-managed or too old for an agent. In OT,
    those can be the hosts that run the process. NIST SP 800-82 Rev. 3 notes that OT components stay in
    service for 10 to 15 years or longer and may run operating systems that the vendor no longer
    supports. UK NCSC asks that obsolete products without security updates are treated as untrusted,
    with compensating controls and a replacement plan. None of that can be decided without a record of
    what the host runs, who can log on to it and what it listens on.

    HOW TO READ THE RESULT
    Start with summary.json: operating system, last boot, number of updates and the date of the latest
    one, local administrators, listening ports (and which of them are industrial protocol ports),
    shares that are not administrative shares, expired certificates, time source and antivirus state.
    errors.csv lists sections that could not be read; an empty section is not proof that there is
    nothing to find. Findings to look for: an operating system without vendor support, no updates for a
    long time, unexpected local administrators, services that run as named accounts, listening remote
    access ports (3389, 5900, 22, 23, 5985, 5986), shares nobody can explain, and expired certificates.

    WHAT TO DO NEXT
    1. Bring the folder back on the same media and run Merge-OfflineHostSnapshot.ps1 on the analyst
       workstation. It checks the hashes and builds one register row per host.
    2. Enter hosts without vendor support in the register of systems that cannot be updated
       (New-UnsupportedSystemRegister.ps1), with owner, isolation, compensating controls, replacement
       date and budget owner. This feeds the plan task "Review supply chains, firmware and critical
       infrastructure".
    3. Keep the folders. A new snapshot after the next maintenance window shows what changed.

.PARAMETER OutputPath
    An existing folder, normally on removable media, where the snapshot folder is created. Required.
    The script does not create this folder and writes nothing outside the snapshot folder.

.PARAMETER Zone
    Optional. The network zone or area the host belongs to, as you name it. Recorded in summary.json.

.PARAMETER Note
    Optional. A short note, for example the asset tag or the reason for the snapshot. Recorded in
    summary.json. Do not enter passwords or personal data.

.EXAMPLE
    .\Get-OfflineHostSnapshot.ps1 -OutputPath E:\snapshots -Zone 'Area 2 control network'

    Writes a snapshot of the local host to a new folder under E:\snapshots and records the zone.

.EXAMPLE
    .\Get-OfflineHostSnapshot.ps1 -OutputPath E:\snapshots -Note 'Asset tag 0042, before the maintenance window' -Verbose

    Records a note with the snapshot and shows each section as it is collected. If the execution policy
    of the host blocks the script, follow the site's procedure; do not change the policy on the host for
    this.

.OUTPUTS
    PSCustomObject (the summary record) with ComputerName, CollectedAtUtc, Zone, Note, OperatingSystem,
    OSVersion, OSBuild, InstallDate, LastBootUpTime, Manufacturer, Model, HotfixCount, LatestHotfixDate,
    SoftwareCount, ServiceCount, LocalAdministrators, ListeningPortCount, IndustrialListeningPorts,
    RemoteAccessListeningPorts, ShareCount, Shares, CertificateCount, ExpiredCertificateCount,
    TimeSource, AntivirusEnabled, AntivirusSignatureLastUpdated, PowerShellVersion, ScriptVersion,
    SectionsFailed, SnapshotPath. A count is empty when its section failed.

.NOTES
    ID          : OTL-PS-01
    Category    : 10-ot-and-disconnected
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-07)
    Requires    : Windows PowerShell 3.0 or later on Windows. Run as administrator for complete results;
                  without elevation some sections are partial. Hosts that cannot run Windows PowerShell
                  3.0 need a manual record in the register.
    Changes     : None. Read-only. Registry keys and the certificate store are opened read-only. The only
                  thing the script writes is the snapshot folder under -OutputPath. Windows itself may
                  record the PowerShell session in its own logs.
    Network     : None started by the script. Windows may contact a domain controller to resolve domain
                  accounts that are members of the local Administrators group.
    Maps to     : Plan: review-dependencies, reassess-risk | Scorecard: Ownership and visibility |
                  NIST CSF 2.0: ID.AM-01, ID.AM-02, ID.AM-08 | NSM: 1.2.3, 1.2.4
    Limitations : Windows only. Firmware of controllers, HMIs on embedded systems and network equipment
                  is not read. Software that does not register in the uninstall keys is missed. Update
                  install dates are kept as reported; dates that are not in month/day/year form are left
                  unparsed. Antivirus state is read for Microsoft Defender Antivirus only; check the
                  services list for other products. Listening ports come from Get-NetTCPConnection and
                  Get-NetUDPEndpoint where they exist, otherwise from netstat output. A listening port
                  is marked as industrial on the port number alone. Share permissions are not read. The
                  script has not been tested on domain controllers.
    Validation  : static-checked 2026-12-07. Run on PowerShell 7 on macOS to test folder, JSON, CSV,
                  error and manifest handling only; the Windows sections were not run by the maintainers.

.LINK
    https://doi.org/10.6028/NIST.SP.800-82r3

.LINK
    https://www.ncsc.gov.uk/collection/operational-technology/secure-connectivity/principle-1

.LINK
    https://learn.microsoft.com/windows/win32/cimwin32prov/win32-operatingsystem

.LINK
    https://learn.microsoft.com/windows/win32/cimwin32prov/win32-computersystem

.LINK
    https://learn.microsoft.com/windows/win32/cimwin32prov/win32-bios

.LINK
    https://learn.microsoft.com/windows/win32/cimwin32prov/win32-quickfixengineering

.LINK
    https://learn.microsoft.com/windows/win32/msi/uninstall-registry-key

.LINK
    https://learn.microsoft.com/windows/win32/cimwin32prov/win32-service

.LINK
    https://learn.microsoft.com/windows/win32/cimwin32prov/win32-group

.LINK
    https://learn.microsoft.com/windows/win32/cimwin32prov/win32-groupuser

.LINK
    https://learn.microsoft.com/windows/win32/wmisdk/associators-of-statement

.LINK
    https://learn.microsoft.com/windows/win32/wmisdk/wmi-tasks--accounts-and-domains

.LINK
    https://learn.microsoft.com/windows/win32/secauthz/well-known-sids

.LINK
    https://learn.microsoft.com/windows/win32/cimwin32prov/win32-networkadapterconfiguration

.LINK
    https://learn.microsoft.com/en-us/previous-versions/windows/desktop/wmiiprouteprov/win32-ip4routetable

.LINK
    https://learn.microsoft.com/powershell/module/nettcpip/get-nettcpconnection

.LINK
    https://learn.microsoft.com/powershell/module/nettcpip/get-netudpendpoint

.LINK
    https://learn.microsoft.com/windows-server/administration/windows-commands/netstat

.LINK
    https://learn.microsoft.com/windows/win32/cimwin32prov/win32-share

.LINK
    https://learn.microsoft.com/dotnet/api/system.security.cryptography.x509certificates.x509store

.LINK
    https://learn.microsoft.com/dotnet/api/system.security.cryptography.x509certificates.publickey.key

.LINK
    https://learn.microsoft.com/windows-server/networking/windows-time-service/windows-time-service-tools-and-settings

.LINK
    https://learn.microsoft.com/en-us/previous-versions/windows/desktop/defender/msft-mpcomputerstatus

.LINK
    https://learn.microsoft.com/powershell/module/cimcmdlets/get-ciminstance

.LINK
    https://learn.microsoft.com/powershell/module/microsoft.powershell.management/get-wmiobject?view=powershell-5.1

.LINK
    https://learn.microsoft.com/dotnet/api/microsoft.win32.registrykey.openbasekey

.LINK
    https://learn.microsoft.com/dotnet/api/system.management.managementdatetimeconverter.todatetime

.LINK
    https://learn.microsoft.com/dotnet/api/system.security.cryptography.hashalgorithm.computehash
#>
# PSAvoidUsingWMICmdlet is suppressed on purpose: Get-WmiObject is the fallback when a CIM query fails
# on an old host. The script must keep working on the oldest hosts it is meant for.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWMICmdlet', '', Justification = 'Fallback for old hosts where CIM queries fail.')]
[CmdletBinding()]
param(
    [string]$OutputPath,

    [string]$Zone = '',

    [string]$Note = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $OutputPath) {
    throw 'OutputPath is required. Give an existing folder, for example on removable media.'
}
if (-not (Test-Path -LiteralPath $OutputPath -PathType Container)) {
    throw ('OutputPath "{0}" does not exist. Create it first; the script does not create it.' -f $OutputPath)
}

$scriptVersion = '1.0.0'
$collectedAt = (Get-Date).ToUniversalTime()
$computerName = [System.Environment]::MachineName
$snapshotName = '{0}_{1}' -f $computerName, $collectedAt.ToString("yyyyMMdd'T'HHmmss'Z'")
$resolvedOutput = (Resolve-Path -LiteralPath $OutputPath).ProviderPath
$snapshotPath = Join-Path -Path $resolvedOutput -ChildPath $snapshotName
if (Test-Path -LiteralPath $snapshotPath) {
    throw ('Snapshot folder "{0}" already exists.' -f $snapshotPath)
}
$null = New-Item -ItemType Directory -Path $snapshotPath

$utf8NoBom = New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
$sectionErrors = New-Object -TypeName System.Collections.Generic.List[object]
$sectionData = @{}

# IANA-registered industrial protocol ports, the same list as reference/ot-protocol-ports.csv.
$industrialPorts = @(102, 502, 802, 1089, 1090, 1091, 2222, 2404, 4840, 4843, 5094, 19998, 19999, 20000, 34962, 34963, 34964, 34980, 44818, 47808)
# Remote access: SSH, Telnet, Remote Desktop, VNC (Remote Framebuffer), WinRM over HTTP and HTTPS.
$remoteAccessPorts = @(22, 23, 3389, 5900, 5985, 5986)

function Get-PropertyValue {
    # Returns a property value, or $null when the object does not have the property (StrictMode safe).
    param($InputObject, [string]$Name)
    if ($null -eq $InputObject) { return $null }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

function ConvertTo-IsoDate {
    # Accepts a DateTime (CIM) or a DMTF string (WMI) and returns an ISO 8601 string, or ''.
    param($Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [datetime]) { return $Value.ToString('yyyy-MM-ddTHH:mm:ss') }
    $text = [string]$Value
    if ($text -match '^\d{14}\.\d{6}[+-]\d{3}$') {
        try {
            return ([System.Management.ManagementDateTimeConverter]::ToDateTime($text)).ToString('yyyy-MM-ddTHH:mm:ss')
        }
        catch {
            return $text
        }
    }
    return $text
}

function ConvertTo-JoinedText {
    # Joins array values with a semicolon so that they fit in one CSV cell.
    param($Value)
    if ($null -eq $Value) { return '' }
    return (@($Value) | ForEach-Object { [string]$_ }) -join ';'
}

function Get-ManagementObject {
    # CIM first, Get-WmiObject as the fallback for old hosts.
    param(
        [string]$ClassName,
        [string]$Filter,
        [string]$Namespace = 'root\cimv2'
    )
    try {
        if ($Filter) { return @(Get-CimInstance -ClassName $ClassName -Namespace $Namespace -Filter $Filter -ErrorAction Stop) }
        return @(Get-CimInstance -ClassName $ClassName -Namespace $Namespace -ErrorAction Stop)
    }
    catch {
        $cimError = $_.Exception.Message
        Write-Verbose ('CIM query for {0} failed, trying WMI: {1}' -f $ClassName, $cimError)
    }
    try {
        if ($Filter) { return @(Get-WmiObject -Class $ClassName -Namespace $Namespace -Filter $Filter -ErrorAction Stop) }
        return @(Get-WmiObject -Class $ClassName -Namespace $Namespace -ErrorAction Stop)
    }
    catch {
        throw ('{0}: CIM failed ({1}); WMI failed ({2})' -f $ClassName, $cimError, $_.Exception.Message)
    }
}

function Get-ManagementQueryResult {
    # Runs a WQL query, CIM first and Get-WmiObject as the fallback.
    param(
        [string]$Query,
        [string]$Namespace = 'root\cimv2'
    )
    try {
        return @(Get-CimInstance -Query $Query -Namespace $Namespace -ErrorAction Stop)
    }
    catch {
        $cimError = $_.Exception.Message
        Write-Verbose ('CIM query failed, trying WMI: {0}' -f $cimError)
    }
    try {
        return @(Get-WmiObject -Query $Query -Namespace $Namespace -ErrorAction Stop)
    }
    catch {
        throw ('Query failed: CIM ({0}); WMI ({1})' -f $cimError, $_.Exception.Message)
    }
}

function Get-ManagementClassName {
    # Class name of a CIM instance or a WMI object.
    param($InputObject)
    $systemProperties = Get-PropertyValue -InputObject $InputObject -Name 'CimSystemProperties'
    if ($null -ne $systemProperties) { return [string](Get-PropertyValue -InputObject $systemProperties -Name 'ClassName') }
    return [string](Get-PropertyValue -InputObject $InputObject -Name '__CLASS')
}

function Get-RegistryViewList {
    # Both registry views on 64-bit Windows, the default view on 32-bit Windows.
    if ([System.Environment]::Is64BitOperatingSystem) {
        return @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)
    }
    return @([Microsoft.Win32.RegistryView]::Default)
}

function Get-FileSha256 {
    param([string]$Path)
    $algorithm = [System.Security.Cryptography.SHA256]::Create()
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        $hash = $algorithm.ComputeHash($stream)
    }
    finally {
        $stream.Close()
        $algorithm.Clear()
    }
    return ([System.BitConverter]::ToString($hash) -replace '-', '')
}

function Add-SectionError {
    param([string]$Section, [string]$Message)
    $text = ($Message -replace '\s+', ' ').Trim()
    Write-Warning ('{0}: {1}' -f $Section, $text)
    $sectionErrors.Add([pscustomobject]@{ Section = $Section; Error = $text })
}

function Write-SectionFile {
    # Writes one section as JSON (always) and CSV (when it has rows).
    param([string]$Name, [object[]]$Item)
    $json = ConvertTo-Json -InputObject @($Item) -Depth 4
    [System.IO.File]::WriteAllText((Join-Path -Path $snapshotPath -ChildPath ($Name + '.json')), $json, $utf8NoBom)
    if (@($Item).Count -gt 0) {
        $Item | Export-Csv -LiteralPath (Join-Path -Path $snapshotPath -ChildPath ($Name + '.csv')) -NoTypeInformation -Encoding UTF8
    }
}

function Invoke-Section {
    # Runs one section. A failure is recorded and the run continues with the next section.
    param([string]$Name, [scriptblock]$Body)
    Write-Verbose ('Collecting {0}' -f $Name)
    try {
        $items = @(& $Body)
        Write-SectionFile -Name $Name -Item $items
        $sectionData[$Name] = $items
    }
    catch {
        Add-SectionError -Section $Name -Message $_.Exception.Message
    }
}

Invoke-Section -Name 'system' -Body {
    $os = @(Get-ManagementObject -ClassName Win32_OperatingSystem)[0]
    $cs = $null
    $bios = $null
    try { $cs = @(Get-ManagementObject -ClassName Win32_ComputerSystem)[0] }
    catch { Add-SectionError -Section 'system' -Message ('Win32_ComputerSystem: ' + $_.Exception.Message) }
    try { $bios = @(Get-ManagementObject -ClassName Win32_BIOS)[0] }
    catch { Add-SectionError -Section 'system' -Message ('Win32_BIOS: ' + $_.Exception.Message) }
    [pscustomobject]@{
        ComputerName            = $computerName
        OperatingSystem         = [string](Get-PropertyValue -InputObject $os -Name 'Caption')
        OSVersion               = [string](Get-PropertyValue -InputObject $os -Name 'Version')
        OSBuild                 = [string](Get-PropertyValue -InputObject $os -Name 'BuildNumber')
        OSArchitecture          = [string](Get-PropertyValue -InputObject $os -Name 'OSArchitecture')
        ServicePack             = [string](Get-PropertyValue -InputObject $os -Name 'CSDVersion')
        InstallDate             = ConvertTo-IsoDate -Value (Get-PropertyValue -InputObject $os -Name 'InstallDate')
        LastBootUpTime          = ConvertTo-IsoDate -Value (Get-PropertyValue -InputObject $os -Name 'LastBootUpTime')
        Manufacturer            = [string](Get-PropertyValue -InputObject $cs -Name 'Manufacturer')
        Model                   = [string](Get-PropertyValue -InputObject $cs -Name 'Model')
        Domain                  = [string](Get-PropertyValue -InputObject $cs -Name 'Domain')
        PartOfDomain            = Get-PropertyValue -InputObject $cs -Name 'PartOfDomain'
        BiosManufacturer        = [string](Get-PropertyValue -InputObject $bios -Name 'Manufacturer')
        BiosVersion             = [string](Get-PropertyValue -InputObject $bios -Name 'SMBIOSBIOSVersion')
        BiosReleaseDate         = ConvertTo-IsoDate -Value (Get-PropertyValue -InputObject $bios -Name 'ReleaseDate')
        SerialNumber            = [string](Get-PropertyValue -InputObject $bios -Name 'SerialNumber')
        PowerShellVersion       = $PSVersionTable.PSVersion.ToString()
    }
}

Invoke-Section -Name 'hotfixes' -Body {
    $invariant = [System.Globalization.CultureInfo]::InvariantCulture
    foreach ($fix in (Get-ManagementObject -ClassName Win32_QuickFixEngineering)) {
        $raw = [string](Get-PropertyValue -InputObject $fix -Name 'InstalledOn')
        $parsed = ''
        $date = [datetime]::MinValue
        if ($raw -and [datetime]::TryParseExact($raw, 'M/d/yyyy', $invariant, [System.Globalization.DateTimeStyles]::None, [ref]$date)) {
            $parsed = $date.ToString('yyyy-MM-dd')
        }
        [pscustomobject]@{
            HotFixID    = [string](Get-PropertyValue -InputObject $fix -Name 'HotFixID')
            Description = [string](Get-PropertyValue -InputObject $fix -Name 'Description')
            InstalledOn = $parsed
            InstalledOnAsReported = $raw
            InstalledBy = [string](Get-PropertyValue -InputObject $fix -Name 'InstalledBy')
        }
    }
}

Invoke-Section -Name 'software' -Body {
    $uninstallPath = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    foreach ($view in (Get-RegistryViewList)) {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
        try {
            # OpenSubKey with one argument opens the key read-only.
            $key = $base.OpenSubKey($uninstallPath)
            if ($null -eq $key) { continue }
            try {
                foreach ($subName in $key.GetSubKeyNames()) {
                    $sub = $key.OpenSubKey($subName)
                    if ($null -eq $sub) { continue }
                    try {
                        $displayName = $sub.GetValue('DisplayName')
                        if ($displayName) {
                            [pscustomobject]@{
                                DisplayName    = [string]$displayName
                                DisplayVersion = [string]$sub.GetValue('DisplayVersion')
                                Publisher      = [string]$sub.GetValue('Publisher')
                                InstallDate    = [string]$sub.GetValue('InstallDate')
                                RegistryView   = [string]$view
                                KeyName        = $subName
                            }
                        }
                    }
                    finally {
                        $sub.Close()
                    }
                }
            }
            finally {
                $key.Close()
            }
        }
        finally {
            $base.Close()
        }
    }
}

Invoke-Section -Name 'services' -Body {
    foreach ($service in (Get-ManagementObject -ClassName Win32_Service)) {
        [pscustomobject]@{
            Name        = [string](Get-PropertyValue -InputObject $service -Name 'Name')
            DisplayName = [string](Get-PropertyValue -InputObject $service -Name 'DisplayName')
            State       = [string](Get-PropertyValue -InputObject $service -Name 'State')
            StartMode   = [string](Get-PropertyValue -InputObject $service -Name 'StartMode')
            StartName   = [string](Get-PropertyValue -InputObject $service -Name 'StartName')
            ProcessId   = Get-PropertyValue -InputObject $service -Name 'ProcessId'
            PathName    = [string](Get-PropertyValue -InputObject $service -Name 'PathName')
        }
    }
}

Invoke-Section -Name 'local-administrators' -Body {
    # S-1-5-32-544 is the built-in Administrators group. LocalAccount = True keeps the query local.
    $groups = @(Get-ManagementObject -ClassName Win32_Group -Filter "LocalAccount = True AND SID = 'S-1-5-32-544'")
    foreach ($group in $groups) {
        $groupDomain = [string](Get-PropertyValue -InputObject $group -Name 'Domain')
        $groupName = [string](Get-PropertyValue -InputObject $group -Name 'Name')
        $query = "ASSOCIATORS OF {{Win32_Group.Domain='{0}',Name='{1}'}} WHERE AssocClass = Win32_GroupUser Role = GroupComponent" -f $groupDomain, $groupName
        foreach ($member in (Get-ManagementQueryResult -Query $query)) {
            [pscustomobject]@{
                Group        = '{0}\{1}' -f $groupDomain, $groupName
                Member       = '{0}\{1}' -f (Get-PropertyValue -InputObject $member -Name 'Domain'), (Get-PropertyValue -InputObject $member -Name 'Name')
                MemberClass  = Get-ManagementClassName -InputObject $member
                SID          = [string](Get-PropertyValue -InputObject $member -Name 'SID')
                LocalAccount = Get-PropertyValue -InputObject $member -Name 'LocalAccount'
            }
        }
    }
}

Invoke-Section -Name 'network-adapters' -Body {
    foreach ($adapter in (Get-ManagementObject -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = True')) {
        [pscustomobject]@{
            Index                = Get-PropertyValue -InputObject $adapter -Name 'Index'
            Description          = [string](Get-PropertyValue -InputObject $adapter -Name 'Description')
            MACAddress           = [string](Get-PropertyValue -InputObject $adapter -Name 'MACAddress')
            IPAddress            = ConvertTo-JoinedText -Value (Get-PropertyValue -InputObject $adapter -Name 'IPAddress')
            IPSubnet             = ConvertTo-JoinedText -Value (Get-PropertyValue -InputObject $adapter -Name 'IPSubnet')
            DefaultIPGateway     = ConvertTo-JoinedText -Value (Get-PropertyValue -InputObject $adapter -Name 'DefaultIPGateway')
            DNSServerSearchOrder = ConvertTo-JoinedText -Value (Get-PropertyValue -InputObject $adapter -Name 'DNSServerSearchOrder')
            DHCPEnabled          = Get-PropertyValue -InputObject $adapter -Name 'DHCPEnabled'
            DHCPServer           = [string](Get-PropertyValue -InputObject $adapter -Name 'DHCPServer')
        }
    }
}

Invoke-Section -Name 'routes' -Body {
    foreach ($route in (Get-ManagementObject -ClassName Win32_IP4RouteTable)) {
        [pscustomobject]@{
            Destination    = [string](Get-PropertyValue -InputObject $route -Name 'Destination')
            Mask           = [string](Get-PropertyValue -InputObject $route -Name 'Mask')
            NextHop        = [string](Get-PropertyValue -InputObject $route -Name 'NextHop')
            InterfaceIndex = Get-PropertyValue -InputObject $route -Name 'InterfaceIndex'
            Metric1        = Get-PropertyValue -InputObject $route -Name 'Metric1'
        }
    }
}

Invoke-Section -Name 'listening-ports' -Body {
    $serviceByProcessId = @{}
    if ($sectionData.ContainsKey('services')) {
        foreach ($service in $sectionData['services']) {
            if ($service.ProcessId -and $service.State -eq 'Running') {
                $key = [string]$service.ProcessId
                if ($serviceByProcessId.ContainsKey($key)) { $serviceByProcessId[$key] = $serviceByProcessId[$key] + ';' + $service.Name }
                else { $serviceByProcessId[$key] = $service.Name }
            }
        }
    }
    $endpoints = New-Object -TypeName System.Collections.Generic.List[object]
    if (Get-Command -Name Get-NetTCPConnection -ErrorAction SilentlyContinue) {
        foreach ($connection in @(Get-NetTCPConnection -State Listen -ErrorAction Stop)) {
            $endpoints.Add([pscustomobject]@{ Protocol = 'TCP'; LocalAddress = [string]$connection.LocalAddress; LocalPort = [int]$connection.LocalPort; OwningProcess = [string]$connection.OwningProcess; Source = 'Get-NetTCPConnection' })
        }
        foreach ($endpoint in @(Get-NetUDPEndpoint -ErrorAction Stop)) {
            $endpoints.Add([pscustomobject]@{ Protocol = 'UDP'; LocalAddress = [string]$endpoint.LocalAddress; LocalPort = [int]$endpoint.LocalPort; OwningProcess = [string]$endpoint.OwningProcess; Source = 'Get-NetUDPEndpoint' })
        }
    }
    else {
        # netstat fallback. The state column is localised, so a TCP line counts as listening when the
        # foreign address ends in :0. UDP lines have no state.
        foreach ($line in @(& netstat.exe -ano)) {
            $tcp = [regex]::Match([string]$line, '^\s*TCP\s+(?<local>\S+)\s+(?<foreign>\S+)\s+\S+\s+(?<owner>\d+)\s*$')
            $udp = [regex]::Match([string]$line, '^\s*UDP\s+(?<local>\S+)\s+\S+\s+(?<owner>\d+)\s*$')
            $match = $null
            $protocol = ''
            if ($tcp.Success -and $tcp.Groups['foreign'].Value -match ':0$') { $match = $tcp; $protocol = 'TCP' }
            elseif ($udp.Success) { $match = $udp; $protocol = 'UDP' }
            if ($null -eq $match) { continue }
            $local = $match.Groups['local'].Value
            $split = $local.LastIndexOf(':')
            if ($split -lt 1) { continue }
            $endpoints.Add([pscustomobject]@{ Protocol = $protocol; LocalAddress = $local.Substring(0, $split).Trim('[', ']'); LocalPort = [int]$local.Substring($split + 1); OwningProcess = $match.Groups['owner'].Value; Source = 'netstat' })
        }
    }
    foreach ($endpoint in $endpoints) {
        $services = ''
        if ($serviceByProcessId.ContainsKey($endpoint.OwningProcess)) { $services = $serviceByProcessId[$endpoint.OwningProcess] }
        [pscustomobject]@{
            Protocol       = $endpoint.Protocol
            LocalAddress   = $endpoint.LocalAddress
            LocalPort      = $endpoint.LocalPort
            OwningProcess  = $endpoint.OwningProcess
            Services       = $services
            IndustrialPort = ($industrialPorts -contains $endpoint.LocalPort)
            Source         = $endpoint.Source
        }
    }
}

Invoke-Section -Name 'shares' -Body {
    foreach ($share in (Get-ManagementObject -ClassName Win32_Share)) {
        $type = Get-PropertyValue -InputObject $share -Name 'Type'
        [pscustomobject]@{
            Name                = [string](Get-PropertyValue -InputObject $share -Name 'Name')
            Path                = [string](Get-PropertyValue -InputObject $share -Name 'Path')
            Description         = [string](Get-PropertyValue -InputObject $share -Name 'Description')
            Type                = $type
            # Win32_Share types from 2147483648 upwards are administrative shares.
            AdministrativeShare = (($null -ne $type) -and ([int64]$type -ge 2147483648))
        }
    }
}

Invoke-Section -Name 'certificates' -Body {
    $store = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Store -ArgumentList 'My', ([System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
    # ReadOnly and OpenExistingOnly: the store is never created or changed.
    $flags = [System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor [System.Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly
    $store.Open($flags)
    try {
        $now = Get-Date
        foreach ($certificate in $store.Certificates) {
            $keySize = $null
            try {
                # PublicKey.Key supports RSA and DSA keys only; other key types throw.
                $keySize = $certificate.PublicKey.Key.KeySize
            }
            catch {
                Write-Verbose ('Key size not read for {0}: {1}' -f $certificate.Thumbprint, $_.Exception.Message)
            }
            [pscustomobject]@{
                Subject            = $certificate.Subject
                Issuer             = $certificate.Issuer
                Thumbprint         = $certificate.Thumbprint
                NotBefore          = $certificate.NotBefore.ToString('yyyy-MM-ddTHH:mm:ss')
                NotAfter           = $certificate.NotAfter.ToString('yyyy-MM-ddTHH:mm:ss')
                Expired            = ($certificate.NotAfter -lt $now)
                KeyAlgorithm       = [string]$certificate.PublicKey.Oid.FriendlyName
                KeySize            = $keySize
                SignatureAlgorithm = [string]$certificate.SignatureAlgorithm.FriendlyName
                HasPrivateKey      = $certificate.HasPrivateKey
            }
        }
    }
    finally {
        $store.Close()
    }
}

Invoke-Section -Name 'time-source' -Body {
    $type = ''
    $ntpServer = ''
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Default)
    try {
        $key = $base.OpenSubKey('SYSTEM\CurrentControlSet\Services\W32Time\Parameters')
        if ($null -ne $key) {
            try {
                $type = [string]$key.GetValue('Type')
                $ntpServer = [string]$key.GetValue('NtpServer')
            }
            finally {
                $key.Close()
            }
        }
    }
    finally {
        $base.Close()
    }
    $currentSource = ''
    try {
        # w32tm /query only reads the state of the Windows Time service.
        $currentSource = (@(& w32tm.exe /query /source 2>&1) | ForEach-Object { [string]$_ }) -join ' '
    }
    catch {
        $currentSource = 'Not read: ' + $_.Exception.Message
    }
    [pscustomobject]@{
        Type          = $type
        NtpServer     = $ntpServer
        CurrentSource = $currentSource.Trim()
    }
}

Invoke-Section -Name 'defender' -Body {
    foreach ($status in (Get-ManagementObject -ClassName MSFT_MpComputerStatus -Namespace 'root\Microsoft\Windows\Defender')) {
        [pscustomobject]@{
            AMProductVersion              = [string](Get-PropertyValue -InputObject $status -Name 'AMProductVersion')
            AMServiceEnabled              = Get-PropertyValue -InputObject $status -Name 'AMServiceEnabled'
            AntivirusEnabled              = Get-PropertyValue -InputObject $status -Name 'AntivirusEnabled'
            RealTimeProtectionEnabled     = Get-PropertyValue -InputObject $status -Name 'RealTimeProtectionEnabled'
            AntivirusSignatureVersion     = [string](Get-PropertyValue -InputObject $status -Name 'AntivirusSignatureVersion')
            AntivirusSignatureLastUpdated = ConvertTo-IsoDate -Value (Get-PropertyValue -InputObject $status -Name 'AntivirusSignatureLastUpdated')
        }
    }
}

# Summary: one record for the host, built from the sections that worked.
function Get-SectionItem {
    param([string]$Name)
    if ($sectionData.ContainsKey($Name)) { return @($sectionData[$Name]) }
    return @()
}

function Get-SectionCount {
    # Number of rows, or $null when the section failed.
    param([string]$Name)
    if ($sectionData.ContainsKey($Name)) { return @($sectionData[$Name]).Count }
    return $null
}

$system = @(Get-SectionItem -Name 'system') | Select-Object -First 1
$hotfixDates = @(Get-SectionItem -Name 'hotfixes' | Where-Object { $_.InstalledOn } | ForEach-Object { $_.InstalledOn } | Sort-Object -Descending)
$listening = @(Get-SectionItem -Name 'listening-ports')
$time = @(Get-SectionItem -Name 'time-source') | Select-Object -First 1
$defender = @(Get-SectionItem -Name 'defender') | Select-Object -First 1
$admins = @(Get-SectionItem -Name 'local-administrators' | ForEach-Object { $_.Member })
$shares = @(Get-SectionItem -Name 'shares' | Where-Object { -not $_.AdministrativeShare } | ForEach-Object { $_.Name })
$expiredCertificates = $null
if ($sectionData.ContainsKey('certificates')) {
    $expiredCertificates = @(Get-SectionItem -Name 'certificates' | Where-Object { $_.Expired }).Count
}

$summary = [pscustomobject]@{
    ComputerName                  = $computerName
    CollectedAtUtc                = $collectedAt.ToString('yyyy-MM-ddTHH:mm:ssZ')
    Zone                          = $Zone
    Note                          = $Note
    OperatingSystem               = [string](Get-PropertyValue -InputObject $system -Name 'OperatingSystem')
    OSVersion                     = [string](Get-PropertyValue -InputObject $system -Name 'OSVersion')
    OSBuild                       = [string](Get-PropertyValue -InputObject $system -Name 'OSBuild')
    InstallDate                   = [string](Get-PropertyValue -InputObject $system -Name 'InstallDate')
    LastBootUpTime                = [string](Get-PropertyValue -InputObject $system -Name 'LastBootUpTime')
    Manufacturer                  = [string](Get-PropertyValue -InputObject $system -Name 'Manufacturer')
    Model                         = [string](Get-PropertyValue -InputObject $system -Name 'Model')
    HotfixCount                   = Get-SectionCount -Name 'hotfixes'
    LatestHotfixDate              = [string](@($hotfixDates) | Select-Object -First 1)
    SoftwareCount                 = Get-SectionCount -Name 'software'
    ServiceCount                  = Get-SectionCount -Name 'services'
    LocalAdministrators           = $admins -join ';'
    ListeningPortCount            = Get-SectionCount -Name 'listening-ports'
    IndustrialListeningPorts      = (@($listening | Where-Object { $_.IndustrialPort } | ForEach-Object { '{0}/{1}' -f $_.LocalPort, $_.Protocol }) | Select-Object -Unique) -join ';'
    RemoteAccessListeningPorts    = (@($listening | Where-Object { $remoteAccessPorts -contains $_.LocalPort } | ForEach-Object { '{0}/{1}' -f $_.LocalPort, $_.Protocol }) | Select-Object -Unique) -join ';'
    ShareCount                    = Get-SectionCount -Name 'shares'
    Shares                        = $shares -join ';'
    CertificateCount              = Get-SectionCount -Name 'certificates'
    ExpiredCertificateCount       = $expiredCertificates
    TimeSource                    = [string](Get-PropertyValue -InputObject $time -Name 'CurrentSource')
    AntivirusEnabled              = Get-PropertyValue -InputObject $defender -Name 'AntivirusEnabled'
    AntivirusSignatureLastUpdated = [string](Get-PropertyValue -InputObject $defender -Name 'AntivirusSignatureLastUpdated')
    PowerShellVersion             = $PSVersionTable.PSVersion.ToString()
    ScriptVersion                 = $scriptVersion
    SectionsFailed                = (@($sectionErrors | ForEach-Object { $_.Section }) | Select-Object -Unique) -join ';'
    SnapshotPath                  = $snapshotPath
}

[System.IO.File]::WriteAllText((Join-Path -Path $snapshotPath -ChildPath 'summary.json'), (ConvertTo-Json -InputObject $summary -Depth 4), $utf8NoBom)
$errorFile = Join-Path -Path $snapshotPath -ChildPath 'errors.csv'
if ($sectionErrors.Count -gt 0) {
    $sectionErrors | Export-Csv -LiteralPath $errorFile -NoTypeInformation -Encoding UTF8
}
else {
    [System.IO.File]::WriteAllText($errorFile, ('"Section","Error"' + [System.Environment]::NewLine), $utf8NoBom)
}

# Manifest last, so it covers every other file in the folder.
$manifest = foreach ($file in @(Get-ChildItem -LiteralPath $snapshotPath -File | Sort-Object -Property Name)) {
    [pscustomobject]@{
        File   = $file.Name
        Bytes  = $file.Length
        Sha256 = Get-FileSha256 -Path $file.FullName
    }
}
@($manifest) | Export-Csv -LiteralPath (Join-Path -Path $snapshotPath -ChildPath 'manifest.csv') -NoTypeInformation -Encoding UTF8
Write-Verbose ('Snapshot written to {0}' -f $snapshotPath)

$summary
