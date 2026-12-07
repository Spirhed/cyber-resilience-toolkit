#Requires -Version 5.1

<#
.SYNOPSIS
    Lists the Windows services and scheduled tasks that run as named accounts, and flags those where
    Windows keeps the account's password on the computer.

.DESCRIPTION
    For each computer the script reads the account of every Windows service (Win32_Service) and the
    principal of every scheduled task (Get-ScheduledTask). By default it leaves out the built-in
    accounts (LocalSystem, Local Service, Network Service), virtual accounts (NT SERVICE\...) and tasks
    that run for a group, so that the result shows the service accounts that someone created. The script
    reads names, types and flags only. It never reads passwords, LSA secrets or task actions. Nothing is
    changed.

    WHY IT MATTERS
    Every service or scheduled task that runs as a named account is a service account: it needs an owner,
    a password that is changed, and no more rights than the task needs. Microsoft's reference on logon
    types lists the service and batch logons, which Windows services and scheduled tasks use, as storing
    the password as an LSA secret on the computer, where the credentials can be reused. The same account
    on many servers means that one stolen password can open all of them. Microsoft recommends group
    managed service accounts for on-premises services unless the service does not support them; Windows
    then manages the password. NSM ICT Security Principles 1.3 asks organisations to identify users and
    their access needs, and 2.6.5 to minimise the privileges of management accounts.

    HOW TO READ THE RESULT
    One row per service or scheduled task. Kind is Service or ScheduledTask. Name is the service name, or
    the task path and name. Account is the service's StartName, the task's UserId, or the task's GroupId
    when it runs for a group. AccountType is one of:
      Named    An ordinary user account, local or domain.
      Managed  The name ends with $: a managed service account or a computer account.
      BuiltIn  LocalSystem, Local Service or Network Service (shown only with -IncludeBuiltIn).
      Virtual  A virtual account, NT SERVICE\... (shown only with -IncludeBuiltIn).
      Group    The task runs for members of a group (shown only with -IncludeBuiltIn).
    LogonType and RunLevel are filled in for tasks. StartMode is filled in for services, and State for
    both. Finding is empty or STORED_PASSWORD: a service that runs as a named account, or a task with
    logon type Password and a named account. Windows keeps the password of these accounts on this
    computer. Note explains error rows.

    WHAT TO DO NEXT
    1. Give each named account an owner and a purpose. Group the CSV by Account to see which accounts run
       on many computers.
    2. Check what each account can do: an account in Domain Admins or in the local Administrators group
       of many servers is worth more to an attacker (IDN-LAW-01, Get-LocalAdministratorMember.ps1).
    3. Move services and tasks to group managed service accounts where the application supports them.
       For a service that only needs the computer's own network identity, a virtual account is enough.
    4. For the accounts that must stay, change the password, keep it in a password vault, and stop
       interactive sign-in with them. IDN-MDE-02 shows service accounts that sign in interactively.
    5. Add the accounts to the list for the plan task map-identities (see docs/plan-mapping.md), and run
       the script again after each change.

.PARAMETER ComputerName
    One or more remote computers to read, using PowerShell remoting (WinRM). When omitted, the local
    computer is read.

.PARAMETER IncludeBuiltIn
    Also list services and tasks that run as built-in accounts, virtual accounts or for a group.

.PARAMETER OutputPath
    Optional path to a CSV file. The objects are also written to the pipeline.

.EXAMPLE
    .\Get-ServiceAccountUsage.ps1 | Format-Table Kind, Name, Account, AccountType, LogonType, Finding -AutoSize

    Lists the services and tasks on this computer that run as named or managed accounts.

.EXAMPLE
    .\Get-ServiceAccountUsage.ps1 -ComputerName srv01.example.com, srv02.example.com -OutputPath .\out\service-accounts.csv

    Reads two servers over PowerShell remoting and saves the result as CSV.

.EXAMPLE
    Import-Csv .\out\service-accounts.csv | Group-Object Account | Sort-Object Count -Descending | Select-Object Count, Name

    Shows how many services and tasks each account runs, across all computers in a saved result.

.OUTPUTS
    PSCustomObject with ComputerName, Kind, Name, DisplayName, Account, AccountType, LogonType, RunLevel,
    StartMode, State, Finding, Note.

.NOTES
    ID          : IDN-PS-01
    Category    : 08-identities-and-secrets
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-07)
    Requires    : Windows PowerShell 5.1 or PowerShell 7, on Windows, with the ScheduledTasks module. Run
                  as a local administrator. Remote computers need PowerShell remoting and local
                  administrator rights.
    Changes     : None. Read-only. Passwords, LSA secrets and task actions are never read.
    Network     : Only when -ComputerName is used (WinRM to the named computers).
    Maps to     : Plan: map-identities | Scorecard: Privileged access | NIST CSF 2.0: PR.AA-01, PR.AA-05 |
                  NSM: 1.3, 2.6.5
    Limitations : Covers Windows services and scheduled tasks only. IIS application pools, database jobs,
                  COM+ applications and credentials kept inside applications are not read. STORED_PASSWORD
                  is derived from the logon type; the script does not look at the secret itself. Names
                  that end with $ are treated as managed accounts and get no finding. The script shows
                  where an account runs, not what rights it has.
    Validation  : static-checked 2026-12-07. Not run on Windows by the maintainers.

.LINK
    https://learn.microsoft.com/windows/win32/cimwin32prov/win32-service

.LINK
    https://learn.microsoft.com/powershell/module/scheduledtasks/get-scheduledtask

.LINK
    https://learn.microsoft.com/windows/win32/taskschd/principal-logontype

.LINK
    https://learn.microsoft.com/windows-server/identity/securing-privileged-access/reference-tools-logon-types

.LINK
    https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-service-accounts

.LINK
    https://learn.microsoft.com/entra/architecture/service-accounts-group-managed
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,

    [switch]$IncludeBuiltIn,

    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The collector is one script block so that the same code runs locally and through Invoke-Command.
$collector = {
    param([bool]$IncludeAll)

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $rows = New-Object -TypeName System.Collections.Generic.List[object]
    $computer = [System.Environment]::MachineName

    function Add-Row {
        param(
            [string]$Kind,
            [string]$Name = '',
            [string]$DisplayName = '',
            [string]$Account = '',
            [string]$AccountType = '',
            [string]$LogonType = '',
            [string]$RunLevel = '',
            [string]$StartMode = '',
            [string]$State = '',
            [string]$Finding = '',
            [string]$Note = ''
        )

        $rows.Add([pscustomobject]@{
                ComputerName = $computer
                Kind         = $Kind
                Name         = $Name
                DisplayName  = $DisplayName
                Account      = $Account
                AccountType  = $AccountType
                LogonType    = $LogonType
                RunLevel     = $RunLevel
                StartMode    = $StartMode
                State        = $State
                Finding      = $Finding
                Note         = $Note
            })
    }

    function Get-PropertyValue {
        param([object]$InputObject, [string]$Name)

        if ($null -eq $InputObject) { return $null }
        $property = $InputObject.PSObject.Properties[$Name]
        if ($null -eq $property) { return $null }
        $property.Value
    }

    function Get-AccountType {
        param([string]$Account)

        $value = ([string]$Account).Trim().ToUpperInvariant()
        $builtInNames = @('', 'LOCALSYSTEM', 'SYSTEM', 'LOCAL SERVICE', 'NETWORK SERVICE', 'LOCALSERVICE', 'NETWORKSERVICE', 'S-1-5-18', 'S-1-5-19', 'S-1-5-20')
        if ($builtInNames -contains $value) { return 'BuiltIn' }
        if ($value.StartsWith('NT AUTHORITY\')) { return 'BuiltIn' }
        if ($value.StartsWith('NT SERVICE\')) { return 'Virtual' }
        if ($value.EndsWith('$')) { return 'Managed' }
        'Named'
    }

    # Windows services. A named account means that Windows keeps its password as an LSA secret.
    try {
        foreach ($service in @(Get-CimInstance -ClassName Win32_Service)) {
            $account = [string]$service.StartName
            $accountType = Get-AccountType -Account $account
            if (-not $IncludeAll -and ($accountType -eq 'BuiltIn' -or $accountType -eq 'Virtual')) { continue }
            $finding = ''
            if ($accountType -eq 'Named') { $finding = 'STORED_PASSWORD' }
            Add-Row -Kind 'Service' -Name $service.Name -DisplayName $service.DisplayName -Account $account -AccountType $accountType -StartMode $service.StartMode -State $service.State -Finding $finding
        }
    }
    catch {
        Add-Row -Kind 'Service' -Note ('Could not read services: {0}' -f $_.Exception.Message)
    }

    # Scheduled tasks. Logon type Password means that Windows keeps the password as an LSA secret.
    try {
        foreach ($task in @(Get-ScheduledTask)) {
            $principal = Get-PropertyValue -InputObject $task -Name 'Principal'
            $userId = [string](Get-PropertyValue -InputObject $principal -Name 'UserId')
            $groupId = [string](Get-PropertyValue -InputObject $principal -Name 'GroupId')
            $logonType = [string](Get-PropertyValue -InputObject $principal -Name 'LogonType')
            $runLevel = [string](Get-PropertyValue -InputObject $principal -Name 'RunLevel')
            if ([string]::IsNullOrEmpty($userId) -and -not [string]::IsNullOrEmpty($groupId)) {
                $account = $groupId
                $accountType = 'Group'
            }
            else {
                $account = $userId
                $accountType = Get-AccountType -Account $userId
            }
            if (-not $IncludeAll -and @('BuiltIn', 'Virtual', 'Group') -contains $accountType) { continue }
            $finding = ''
            if ($accountType -eq 'Named' -and $logonType -eq 'Password') { $finding = 'STORED_PASSWORD' }
            Add-Row -Kind 'ScheduledTask' -Name ('{0}{1}' -f $task.TaskPath, $task.TaskName) -Account $account -AccountType $accountType -LogonType $logonType -RunLevel $runLevel -State ([string]$task.State) -Finding $finding
        }
    }
    catch {
        Add-Row -Kind 'ScheduledTask' -Note ('Could not read scheduled tasks: {0}' -f $_.Exception.Message)
    }

    $rows
}

$properties = @('ComputerName', 'Kind', 'Name', 'DisplayName', 'Account', 'AccountType', 'LogonType', 'RunLevel', 'StartMode', 'State', 'Finding', 'Note')
$results = New-Object -TypeName System.Collections.Generic.List[object]

if ($ComputerName) {
    foreach ($computer in $ComputerName) {
        try {
            $remote = Invoke-Command -ComputerName $computer -ScriptBlock $collector -ArgumentList $IncludeBuiltIn.IsPresent
            foreach ($record in $remote) { $results.Add(($record | Select-Object -Property $properties)) }
        }
        catch {
            Write-Warning ('Could not read {0}: {1}' -f $computer, $_.Exception.Message)
            $results.Add([pscustomobject]@{
                    ComputerName = $computer
                    Kind         = 'Error'
                    Name         = ''
                    DisplayName  = ''
                    Account      = ''
                    AccountType  = ''
                    LogonType    = ''
                    RunLevel     = ''
                    StartMode    = ''
                    State        = ''
                    Finding      = ''
                    Note         = $_.Exception.Message
                })
        }
    }
}
else {
    if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) {
        throw 'This script reads Windows services and scheduled tasks. Run it on Windows, or use -ComputerName to read Windows computers over PowerShell remoting.'
    }
    foreach ($record in (& $collector -IncludeAll $IncludeBuiltIn.IsPresent)) { $results.Add($record) }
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
