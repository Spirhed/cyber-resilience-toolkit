#Requires -Version 5.1

<#
.SYNOPSIS
    Lists the direct members of the local Administrators group on Windows computers and flags members
    that need a closer look.

.DESCRIPTION
    For each computer the script finds the local Administrators group by its well-known SID
    (S-1-5-32-544), so it works on Windows in any language, and reads the direct members through the
    Win32_GroupUser association. Use it where CMPivot (IDN-CMP-01) is not available, for example on
    servers without the Configuration Manager client. Domain controllers are skipped: their
    Administrators group belongs to the domain. Nothing is changed.

    WHY IT MATTERS
    Every member of the local Administrators group has full control of the computer, including the
    credentials of other users who sign in to it. Rights granted for one task and never removed build
    up over time, and a broad group such as Domain Users in the Administrators group makes every member
    of that group an administrator on the computer. NSM ICT Security Principles 2.6.4 and 2.6.5 ask
    organisations to minimise the privileges of end users and of management accounts.

    HOW TO READ THE RESULT
    One row per member per computer. Member is DOMAIN\Name; for local accounts the domain is the
    computer name. MemberType comes from the SID type: User, Group, Domain, Alias, WellKnownGroup,
    DeletedAccount, Invalid, Unknown or Computer. LocalAccount is True for accounts defined on the
    computer itself. Disabled is filled in for user accounts. Finding is empty or holds one or more of
    these codes:
      BROAD_GROUP            Everyone, Authenticated Users, Interactive, Users, Domain Users or Domain
                             Computers: every member of that group is an administrator here.
      DIRECT_USER            A domain or cloud user account added directly instead of through a group.
      LOCAL_USER_ENABLED     An enabled local user account other than the built-in Administrator.
      BUILTIN_ADMIN_ENABLED  The built-in Administrator account (relative ID 500) is enabled.
      UNRESOLVED             The SID type is DeletedAccount, Invalid or Unknown: the member points to an
                             account that no longer exists or cannot be resolved.
    Note explains rows without members, skipped domain controllers and errors.

    WHAT TO DO NEXT
    1. Agree on the approved members for each type of computer, for example one group for workstation
       administrators and one group per server role.
    2. Remove broad groups and unresolved members first, then direct user accounts: grant administrator
       rights through centrally managed groups instead.
    3. Check that Windows LAPS manages the password of the local administrator account you keep
       (Get-HardeningSnapshot.ps1 in ../07-secure-configuration/), and disable local accounts that are
       not needed.
    4. Compare with IDN-MDE-01 to see which members actually sign in with administrator rights.
    5. Record the approved members for the plan task map-identities (see docs/plan-mapping.md), and run
       the script again after each change.

.PARAMETER ComputerName
    One or more remote computers to read, using PowerShell remoting (WinRM). When omitted, the local
    computer is read.

.PARAMETER OutputPath
    Optional path to a CSV file. The objects are also written to the pipeline.

.EXAMPLE
    .\Get-LocalAdministratorMember.ps1 | Format-Table Member, MemberType, LocalAccount, Disabled, Finding -AutoSize

    Lists the members of the local Administrators group on this computer.

.EXAMPLE
    .\Get-LocalAdministratorMember.ps1 -ComputerName srv01.example.com, srv02.example.com -OutputPath .\out\local-admins.csv

    Reads two servers over PowerShell remoting and saves the result as CSV.

.EXAMPLE
    Import-Csv .\out\local-admins.csv | Group-Object Member | Sort-Object Count -Descending | Select-Object Count, Name

    Shows on how many computers each member is an administrator.

.OUTPUTS
    PSCustomObject with ComputerName, Group, Member, MemberType, MemberSid, LocalAccount, Disabled,
    Finding, Note.

.NOTES
    ID          : IDN-PS-02
    Category    : 08-identities-and-secrets
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-07)
    Requires    : Windows PowerShell 5.1 or PowerShell 7, on Windows. Run as a local administrator.
                  Remote computers need PowerShell remoting and local administrator rights.
    Changes     : None. Read-only.
    Network     : Only when -ComputerName is used (WinRM to the named computers). Each computer resolves
                  domain members to names itself, which can involve its domain controllers.
    Maps to     : Plan: map-identities, review-boundaries | Scorecard: Privileged access |
                  NIST CSF 2.0: PR.AA-05 | NSM: 2.6.4, 2.6.5
    Limitations : Shows direct members only: members of a nested group must be looked up in Active
                  Directory or Microsoft Entra ID. Domain controllers are skipped. The script lists the
                  members that Windows returns through Win32_GroupUser. Before you rely on it, compare the
                  result for one computer of each type (server, domain-joined workstation, Microsoft
                  Entra joined device) with the group in Computer Management.
    Validation  : static-checked 2026-12-07. Not run on Windows by the maintainers.

.LINK
    https://learn.microsoft.com/windows/win32/cimwin32prov/win32-group

.LINK
    https://learn.microsoft.com/windows/win32/cimwin32prov/win32-groupuser

.LINK
    https://learn.microsoft.com/windows/win32/cimwin32prov/win32-account

.LINK
    https://learn.microsoft.com/windows/win32/cimwin32prov/win32-useraccount

.LINK
    https://learn.microsoft.com/powershell/module/cimcmdlets/get-cimassociatedinstance

.LINK
    https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-identifiers

.LINK
    https://learn.microsoft.com/windows/win32/secauthz/well-known-sids
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,

    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The collector is one script block so that the same code runs locally and through Invoke-Command.
$collector = {
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $rows = New-Object -TypeName System.Collections.Generic.List[object]
    $computer = [System.Environment]::MachineName

    # SID types as documented for Win32_Account.SIDType.
    $sidTypes = @{ 1 = 'User'; 2 = 'Group'; 3 = 'Domain'; 4 = 'Alias'; 5 = 'WellKnownGroup'; 6 = 'DeletedAccount'; 7 = 'Invalid'; 8 = 'Unknown'; 9 = 'Computer' }
    # Everyone, Authenticated Users, Interactive and the built-in Users group.
    $broadSids = @('S-1-1-0', 'S-1-5-11', 'S-1-5-4', 'S-1-5-32-545')
    # Domain Users and Domain Computers, by relative ID.
    $broadDomainRids = @('513', '515')

    function Add-Row {
        param(
            [string]$Group = '',
            [string]$Member = '',
            [string]$MemberType = '',
            [string]$MemberSid = '',
            [string]$LocalAccount = '',
            [string]$Disabled = '',
            [string]$Finding = '',
            [string]$Note = ''
        )

        $rows.Add([pscustomobject]@{
                ComputerName = $computer
                Group        = $Group
                Member       = $Member
                MemberType   = $MemberType
                MemberSid    = $MemberSid
                LocalAccount = $LocalAccount
                Disabled     = $Disabled
                Finding      = $Finding
                Note         = $Note
            })
    }

    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    if ([int]$os.ProductType -eq 2) {
        Add-Row -Note 'Domain controller: the Administrators group belongs to the domain. Review it in Active Directory; IDN-LAW-01 shows changes to it.'
    }
    else {
        $group = Get-CimInstance -ClassName Win32_Group -Filter "LocalAccount = TRUE AND SID = 'S-1-5-32-544'" | Select-Object -First 1
        if ($null -eq $group) {
            Add-Row -Note 'The local Administrators group (S-1-5-32-544) was not found.'
        }
        else {
            $members = @(Get-CimAssociatedInstance -InputObject $group -Association Win32_GroupUser)
            if ($members.Count -eq 0) {
                Add-Row -Group $group.Name -Note 'Windows returned no members for the group.'
            }
            foreach ($member in $members) {
                $sid = [string]$member.SID
                $sidType = 0
                if ($null -ne $member.SIDType) { $sidType = [int]$member.SIDType }
                $typeName = 'Unknown value'
                if ($sidTypes.ContainsKey($sidType)) { $typeName = $sidTypes[$sidType] }
                $isLocal = ($member.LocalAccount -eq $true)

                # Disabled exists only on user accounts.
                $disabled = ''
                $disabledProperty = $member.PSObject.Properties['Disabled']
                if ($null -ne $disabledProperty -and $null -ne $disabledProperty.Value) { $disabled = [string]$disabledProperty.Value }

                $findings = New-Object -TypeName System.Collections.Generic.List[string]
                $rid = ($sid -split '-')[-1]
                if ($broadSids -contains $sid -or ($sid -like 'S-1-5-21-*' -and -not $isLocal -and $broadDomainRids -contains $rid)) {
                    $findings.Add('BROAD_GROUP')
                }
                if ($sidType -eq 1 -and -not $isLocal) {
                    $findings.Add('DIRECT_USER')
                }
                if ($sidType -eq 1 -and $isLocal -and $disabled -ne 'True') {
                    if ($sid -like 'S-1-5-21-*-500') { $findings.Add('BUILTIN_ADMIN_ENABLED') }
                    else { $findings.Add('LOCAL_USER_ENABLED') }
                }
                if (@(6, 7, 8) -contains $sidType) {
                    $findings.Add('UNRESOLVED')
                }

                Add-Row -Group $group.Name -Member ('{0}\{1}' -f $member.Domain, $member.Name) -MemberType $typeName -MemberSid $sid -LocalAccount ([string]$member.LocalAccount) -Disabled $disabled -Finding ($findings -join ' ')
            }
        }
    }

    $rows
}

$properties = @('ComputerName', 'Group', 'Member', 'MemberType', 'MemberSid', 'LocalAccount', 'Disabled', 'Finding', 'Note')
$results = New-Object -TypeName System.Collections.Generic.List[object]

if ($ComputerName) {
    foreach ($computer in $ComputerName) {
        try {
            $remote = Invoke-Command -ComputerName $computer -ScriptBlock $collector
            foreach ($record in $remote) { $results.Add(($record | Select-Object -Property $properties)) }
        }
        catch {
            Write-Warning ('Could not read {0}: {1}' -f $computer, $_.Exception.Message)
            $results.Add([pscustomobject]@{
                    ComputerName = $computer
                    Group        = 'Error'
                    Member       = ''
                    MemberType   = ''
                    MemberSid    = ''
                    LocalAccount = ''
                    Disabled     = ''
                    Finding      = ''
                    Note         = $_.Exception.Message
                })
        }
    }
}
else {
    if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) {
        throw 'This script reads Windows group membership. Run it on Windows, or use -ComputerName to read Windows computers over PowerShell remoting.'
    }
    try {
        foreach ($record in (& $collector)) { $results.Add($record) }
    }
    catch {
        throw ('Could not read the local Administrators group: {0}' -f $_.Exception.Message)
    }
}

if ($OutputPath) {
    $folder = Split-Path -Path $OutputPath -Parent
    if ($folder -and -not (Test-Path -LiteralPath $folder)) {
        $null = New-Item -ItemType Directory -Path $folder
    }
    $results | Select-Object -Property $properties | Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8
    Write-Verbose ('Wrote {0} rows to {1}' -f $results.Count, $OutputPath)
}

$results | Select-Object -Property $properties
