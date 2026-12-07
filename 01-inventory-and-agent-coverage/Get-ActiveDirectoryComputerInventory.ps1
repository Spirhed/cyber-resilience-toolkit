#Requires -Version 5.1

<#
.SYNOPSIS
    Lists the computer accounts in Active Directory with operating system, last logon, password age and
    whether each account looks stale.

.DESCRIPTION
    Reads computer objects from Active Directory with an LDAP search through System.DirectoryServices. It
    does not need the ActiveDirectory module or RSAT. For each computer account it returns the name, the
    DNS host name, the operating system, whether the account is enabled, the lastLogonTimestamp and
    pwdLastSet dates and the organisational unit. It only reads. Nothing in the directory is changed.

    WHY IT MATTERS
    Every domain-joined Windows machine has a computer account, so Active Directory is often the widest
    list of Windows machines an organisation has. NSM 1.2.3 and NIST CSF 2.0 ID.AM-01 ask for an inventory
    of the devices in use. Compared with the management and security planes (INV-PS-02), this list shows
    which domain machines no plane sees. It also shows accounts that nobody uses any more: by default a
    domain member changes its machine account password every 30 days, so a password that is much older
    points to a machine that is gone or broken.

    HOW TO READ THE RESULT
    One object per computer account. HostName is the name to compare with other sources: the first label
    of dNSHostName, or the account name (cn) when dNSHostName is empty. Enabled is false for disabled
    accounts. LastLogonTimestampUtc is only updated when the stored value is older than the
    msDS-LogonTimeSyncInterval setting, so treat it as accurate to within days, not hours.
    PasswordLastSetUtc shows when the machine last changed its account password. Stale is true when the
    account is disabled, or when both dates are older than -StaleDays (or missing). IsDomainController
    marks domain controllers. Stale accounts come first.

    WHAT TO DO NEXT
    Use the CSV as the Active Directory input to INV-PS-02 (-ActiveDirectoryPath, column HostName). Give
    the stale accounts to the directory owner for a decision within a month: confirm that the machine is
    retired and clean up the account under the normal change process, or find the machine and bring it
    under management. Keep the list and the decisions as evidence for plan task reassess-risk.

.PARAMETER Server
    A domain controller or the DNS name of the domain, for example dc01.example.com or example.com.
    Default: a domain controller of the domain of the computer that runs the script.

.PARAMETER SearchBase
    The distinguished name to search under, for example OU=Servers,DC=example,DC=com. Default: the whole
    domain (defaultNamingContext of the domain controller).

.PARAMETER Credential
    The account used to read the directory. Default: the signed-in account.

.PARAMETER StaleDays
    An account whose last logon and last password change are both older than this many days counts as
    stale. Default 60, which is two missed machine password changes at the default 30-day interval.

.PARAMETER OutputPath
    Optional path of a CSV file for the result. The folder is created if it does not exist.

.EXAMPLE
    .\Get-ActiveDirectoryComputerInventory.ps1 | Where-Object Stale | Format-Table HostName, OperatingSystem, DaysSinceLastLogon, DaysSincePasswordSet

    Lists the stale computer accounts in the current domain.

.EXAMPLE
    .\Get-ActiveDirectoryComputerInventory.ps1 -Server dc01.example.com -OutputPath .\out\ad-computers.csv

    Reads all computer accounts through the named domain controller and saves them as the Active
    Directory input to Compare-InventorySources.ps1.

.EXAMPLE
    .\Get-ActiveDirectoryComputerInventory.ps1 -Server example.com -SearchBase 'OU=Servers,DC=example,DC=com' -Credential (Get-Credential) -StaleDays 90

    Reads one OU with another account and uses a 90-day limit for stale accounts.

.OUTPUTS
    PSCustomObject with HostName, Name, DnsHostName, Enabled, Stale, OperatingSystem,
    OperatingSystemVersion, LastLogonTimestampUtc, DaysSinceLastLogon, PasswordLastSetUtc,
    DaysSincePasswordSet, IsDomainController, WhenCreated, OrganizationalUnit, DistinguishedName.

.NOTES
    ID          : INV-PS-01
    Category    : 01-inventory-and-agent-coverage
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-07)
    Requires    : Windows PowerShell 5.1 on Windows (System.DirectoryServices). Network access to a domain
                  controller. An account that can read computer objects in the domain.
    Changes     : None. Read-only. Writes a CSV file only when -OutputPath is given.
    Network     : LDAP queries to one domain controller: the one named in -Server, or one found by
                  serverless binding to the current domain.
    Maps to     : Plan: reassess-risk, validate-security | Scorecard: Ownership and visibility |
                  NIST CSF 2.0: ID.AM-01, ID.AM-08 | NSM: 1.2, 1.2.3
    Limitations : Covers one domain, or the -SearchBase subtree; run it once per domain in the forest.
                  Machines that are not joined to the domain (workgroup servers, most Linux machines,
                  appliances) are not here. lastLogonTimestamp can lag by days. A machine that was restored
                  from backup or joined again can show misleading dates.
    Validation  : static-checked 2026-12-07. Parses and passes PSScriptAnalyzer 1.25 (Error, Warning) and
                  its compatibility rules for Windows PowerShell 5.1 (syntax, commands, types), run on
                  PowerShell 7.6 on macOS. Not run on Windows or against a domain by the maintainers.

.LINK
    https://learn.microsoft.com/windows/win32/adschema/a-lastlogontimestamp

.LINK
    https://learn.microsoft.com/windows/win32/adschema/a-pwdlastset

.LINK
    https://learn.microsoft.com/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties

.LINK
    https://learn.microsoft.com/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions#domainmember_maximummachineaccountpasswordage

.LINK
    https://learn.microsoft.com/windows/win32/ad/serverless-binding-and-rootdse

.LINK
    https://learn.microsoft.com/dotnet/api/system.directoryservices.directorysearcher
#>
[CmdletBinding()]
param(
    [string]$Server,

    [string]$SearchBase,

    [System.Management.Automation.PSCredential]
    [System.Management.Automation.Credential()]
    $Credential = [System.Management.Automation.PSCredential]::Empty,

    [ValidateRange(1, 3650)]
    [int]$StaleDays = 60,

    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.DirectoryServices

function Get-DirectoryEntry {
    # Binds to a directory object with the signed-in account, or with the credential when one is given.
    [CmdletBinding()]
    [OutputType([System.DirectoryServices.DirectoryEntry])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [System.Management.Automation.PSCredential]
        [System.Management.Automation.Credential()]
        $Credential = [System.Management.Automation.PSCredential]::Empty
    )

    if ($Credential -ne [System.Management.Automation.PSCredential]::Empty) {
        $network = $Credential.GetNetworkCredential()
        return New-Object -TypeName System.DirectoryServices.DirectoryEntry -ArgumentList $Path, $Credential.UserName, $network.Password
    }
    return New-Object -TypeName System.DirectoryServices.DirectoryEntry -ArgumentList $Path
}

function Get-SearchResultValue {
    # Returns the first value of a property in a search result, or nothing when the property is absent.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.DirectoryServices.SearchResult]$Result,

        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    if ($Result.Properties.Contains($Name) -and $Result.Properties[$Name].Count -gt 0) {
        return $Result.Properties[$Name][0]
    }
    return $null
}

function ConvertFrom-LargeIntegerValue {
    # LargeInteger attributes arrive as Int64 from a search, or as a COM object (IADsLargeInteger).
    [CmdletBinding()]
    [OutputType([long])]
    param(
        [AllowNull()]
        [object]$Value
    )

    if ($null -eq $Value) { return $null }
    if ($Value -is [long] -or $Value -is [int]) { return [long]$Value }

    $type = $Value.GetType()
    $flags = [System.Reflection.BindingFlags]::GetProperty
    $high = [int]$type.InvokeMember('HighPart', $flags, $null, $Value, $null)
    $low = [int]$type.InvokeMember('LowPart', $flags, $null, $Value, $null)
    # LowPart is a signed 32-bit value; read its bits as unsigned before combining.
    $lowUnsigned = [System.BitConverter]::ToUInt32([System.BitConverter]::GetBytes($low), 0)
    return ([long]$high * 4294967296) + [long]$lowUnsigned
}

function ConvertFrom-FileTimeValue {
    # Converts a Windows file time to a UTC date. Zero, negative and out-of-range values mean "no date".
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object]$Value
    )

    $ticks = ConvertFrom-LargeIntegerValue -Value $Value
    if ($null -eq $ticks -or $ticks -le 0) { return $null }
    try {
        return [System.DateTime]::FromFileTimeUtc($ticks)
    }
    catch {
        Write-Verbose ('{0} is not a valid file time.' -f $ticks)
        return $null
    }
}

$propertyNames = @('cn', 'dnshostname', 'operatingsystem', 'operatingsystemversion', 'lastlogontimestamp',
    'pwdlastset', 'useraccountcontrol', 'distinguishedname', 'whencreated')

$rootDse = $null
$searchRoot = $null
$searcher = $null
$results = $null
$rows = New-Object -TypeName System.Collections.Generic.List[object]
$now = [System.DateTime]::UtcNow

try {
    $base = $SearchBase
    if (-not $base) {
        $rootPath = 'LDAP://RootDSE'
        if ($Server) { $rootPath = 'LDAP://{0}/RootDSE' -f $Server }
        $rootDse = Get-DirectoryEntry -Path $rootPath -Credential $Credential
        $base = [string]$rootDse.psbase.Properties['defaultNamingContext'].Value
        if (-not $base) {
            throw 'Could not read defaultNamingContext from RootDSE. Give -Server or -SearchBase.'
        }
    }

    $basePath = 'LDAP://{0}' -f $base
    if ($Server) { $basePath = 'LDAP://{0}/{1}' -f $Server, $base }
    Write-Verbose ('Searching {0}' -f $basePath)

    $searchRoot = Get-DirectoryEntry -Path $basePath -Credential $Credential
    $searcher = New-Object -TypeName System.DirectoryServices.DirectorySearcher -ArgumentList $searchRoot
    $searcher.Filter = '(objectCategory=computer)'
    $searcher.PageSize = 1000
    $searcher.SearchScope = [System.DirectoryServices.SearchScope]::Subtree
    foreach ($propertyName in $propertyNames) {
        $null = $searcher.PropertiesToLoad.Add($propertyName)
    }

    $results = $searcher.FindAll()
    foreach ($result in $results) {
        try {
            $name = [string](Get-SearchResultValue -Result $result -Name 'cn')
            $dnsHostName = [string](Get-SearchResultValue -Result $result -Name 'dnshostname')
            $operatingSystem = [string](Get-SearchResultValue -Result $result -Name 'operatingsystem')
            $operatingSystemVersion = [string](Get-SearchResultValue -Result $result -Name 'operatingsystemversion')
            $distinguishedName = [string](Get-SearchResultValue -Result $result -Name 'distinguishedname')
            $lastLogon = ConvertFrom-FileTimeValue -Value (Get-SearchResultValue -Result $result -Name 'lastlogontimestamp')
            $passwordSet = ConvertFrom-FileTimeValue -Value (Get-SearchResultValue -Result $result -Name 'pwdlastset')
            $accountControl = Get-SearchResultValue -Result $result -Name 'useraccountcontrol'
            $whenCreated = Get-SearchResultValue -Result $result -Name 'whencreated'

            # userAccountControl: 0x2 = account disabled, 0x2000 = domain controller (server trust account).
            $enabled = $true
            $isDomainController = $false
            if ($null -ne $accountControl) {
                $flags = [int]$accountControl
                $enabled = -not ($flags -band 0x2)
                $isDomainController = [bool]($flags -band 0x2000)
            }

            $hostName = $name
            if ($dnsHostName) { $hostName = $dnsHostName.Split('.')[0] }

            $daysSinceLogon = $null
            if ($null -ne $lastLogon) { $daysSinceLogon = [int][System.Math]::Floor(($now - $lastLogon).TotalDays) }
            $daysSincePassword = $null
            if ($null -ne $passwordSet) { $daysSincePassword = [int][System.Math]::Floor(($now - $passwordSet).TotalDays) }

            $logonOld = ($null -eq $daysSinceLogon) -or ($daysSinceLogon -gt $StaleDays)
            $passwordOld = ($null -eq $daysSincePassword) -or ($daysSincePassword -gt $StaleDays)
            $stale = (-not $enabled) -or ($logonOld -and $passwordOld)

            # The parent of the object: everything after the first unescaped comma in the DN.
            $organizationalUnit = ''
            $parentMatch = [regex]::Match($distinguishedName, '^(?:[^,\\]|\\.)*,(?<parent>.+)$')
            if ($parentMatch.Success) { $organizationalUnit = $parentMatch.Groups['parent'].Value }

            $created = $null
            if ($whenCreated -is [datetime]) { $created = $whenCreated.ToString('yyyy-MM-dd') }

            $rows.Add([pscustomobject]@{
                    HostName               = $hostName
                    Name                   = $name
                    DnsHostName            = $dnsHostName
                    Enabled                = $enabled
                    Stale                  = $stale
                    OperatingSystem        = $operatingSystem
                    OperatingSystemVersion = $operatingSystemVersion
                    LastLogonTimestampUtc  = $lastLogon
                    DaysSinceLastLogon     = $daysSinceLogon
                    PasswordLastSetUtc     = $passwordSet
                    DaysSincePasswordSet   = $daysSincePassword
                    IsDomainController     = $isDomainController
                    WhenCreated            = $created
                    OrganizationalUnit     = $organizationalUnit
                    DistinguishedName      = $distinguishedName
                })
        }
        catch {
            Write-Warning ('Skipped {0}: {1}' -f $result.Path, $_.Exception.Message)
        }
    }
}
finally {
    if ($null -ne $results) { $results.Dispose() }
    if ($null -ne $searcher) { $searcher.Dispose() }
    if ($null -ne $searchRoot) { $searchRoot.psbase.Dispose() }
    if ($null -ne $rootDse) { $rootDse.psbase.Dispose() }
}

Write-Verbose ('Read {0} computer accounts.' -f $rows.Count)
$sorted = @($rows | Sort-Object -Property @{ Expression = 'Stale'; Descending = $true }, 'HostName')

if ($OutputPath) {
    $folder = Split-Path -Path $OutputPath -Parent
    if ($folder -and -not (Test-Path -LiteralPath $folder)) {
        $null = New-Item -ItemType Directory -Path $folder
    }
    $sorted | Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8
    Write-Verbose ('Wrote {0} rows to {1}' -f $sorted.Count, $OutputPath)
}

$sorted
