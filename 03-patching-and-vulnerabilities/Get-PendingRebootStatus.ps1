#Requires -Version 5.1

<#
.SYNOPSIS
    Reports per computer whether a restart is pending, which indicator says so, and when the computer last
    started.

.DESCRIPTION
    Reads the pending restart indicators that Configuration Manager documents, each on its own, and changes
    nothing:

      CbsRebootPending             Key HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based
                                   Servicing\RebootPending. Configuration Manager reports it as
                                   "Add or remove feature".
      WindowsUpdateRebootRequired  Key HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\
                                   Auto Update\RebootRequired. Configuration Manager reports it as
                                   "Windows Update": a restart is required for one or more updates.
      PendingFileRename            Value PendingFileRenameOperations under
                                   HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager, present and
                                   not empty. Configuration Manager reports it as "File rename".
      ServerManagerRebootAttempts  CurrentRebootAttempts under HKLM:\SOFTWARE\Microsoft\ServerManager,
                                   as a value or as a subkey.

    On the local computer it also reads RebootRequired from the Windows Update Agent
    (Microsoft.Update.SystemInfo). Learn lists that interface as not available to remote users, so the
    column is empty for remote computers. LastBootUpTime comes from the Win32_OperatingSystem class.

    Without -ComputerName it reads the local computer. With -ComputerName it runs the same read-only code
    on each named computer through PowerShell remoting (Invoke-Command). A computer that cannot be read
    still gets a row, so that it stays in the count.

    WHY IT MATTERS
    Learn describes the Windows Update Agent flag RebootRequired as a restart that is required to complete
    the installation of one or more updates. Until that restart, the installation is not complete, even if
    a report already counts the update as installed. NSM ICT Security Principles 2.3.1 asks for centrally
    managed practices for security updates, and NIST CSF 2.0 PR.PS-02 asks that software is maintained
    commensurate with risk. A restart that waits for weeks is exposure that the install date does not
    show.

    HOW TO READ THE RESULT
    One row per computer.
      PendingRestart     True when any indicator is True. Empty when no indicator is True and at least
                         one could not be read.
      PendingForUpdates  True when WindowsUpdateRebootRequired or WuaRebootRequired is True: updates wait
                         for a restart to complete.
      CbsRebootPending, WindowsUpdateRebootRequired, PendingFileRename, ServerManagerRebootAttempts,
      WuaRebootRequired  The individual indicators. Empty means not read.
      LastBootUpTime     When the operating system last started, in the computer's local time.
      UptimeDays         Days since LastBootUpTime.
      Errors             Indicators that could not be read, or Not collected with the reason.
    Findings: PendingForUpdates True, above all with a high UptimeDays; any other indicator True; and rows
    where PendingRestart is empty, because the state is unknown.

    WHAT TO DO NEXT
    1. For computers with PendingForUpdates True, agree the restart with the owner and a date inside the
       maintenance window of the patch policy. Afterwards, check that the indicator is gone and that the
       update shows as installed in PAT-ARG-01, PAT-CM-01 or PAT-MDE-01.
    2. A computer that cannot be restarted soon is an exception: record an owner, an interim control and a
       date.
    3. Count an update as mitigated only after the restart. That is the "installed and verified" stop
       point of the Mitigation latency indicator. The result is evidence for the plan task
       reduce-exposure.

.PARAMETER ComputerName
    Computers to read through PowerShell remoting. Without it, the local computer is read. Requires
    -AcknowledgeAuthorisation.

.PARAMETER Credential
    Credential for the remote computers. Without it, the current account is used.

.PARAMETER AcknowledgeAuthorisation
    Confirms that you are authorised to read the named computers. Required with -ComputerName.

.PARAMETER OutputPath
    Optional path to a CSV file. The rows are also written to the pipeline.

.EXAMPLE
    .\Get-PendingRebootStatus.ps1

    Reads the local computer, including the Windows Update Agent flag.

.EXAMPLE
    .\Get-PendingRebootStatus.ps1 -ComputerName app01.example.com, db01.example.com -AcknowledgeAuthorisation -OutputPath .\out\pending-restart.csv

    Reads two servers through PowerShell remoting and saves the result.

.EXAMPLE
    .\Get-PendingRebootStatus.ps1 -ComputerName (Get-Content .\servers.txt) -AcknowledgeAuthorisation | Where-Object PendingForUpdates | Sort-Object UptimeDays -Descending | Format-Table ComputerName, UptimeDays, LastBootUpTime

    Lists the servers where updates wait for a restart, longest uptime first.

.OUTPUTS
    PSCustomObject with ComputerName, PendingRestart, PendingForUpdates, CbsRebootPending,
    WindowsUpdateRebootRequired, PendingFileRename, ServerManagerRebootAttempts, WuaRebootRequired,
    LastBootUpTime, UptimeDays, Errors, CollectedAt.

.NOTES
    ID          : PAT-PS-02
    Category    : 03-patching-and-vulnerabilities
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-07)
    Requires    : Windows PowerShell 5.1 or PowerShell 7, on Windows. Remote computers need PowerShell
                  remoting and an account that may read the registry and WMI on the target.
    Changes     : None. Read-only. It reads registry keys and values, the Windows Update Agent flag and
                  Win32_OperatingSystem, and never restarts anything. Writes only the optional
                  -OutputPath file.
    Network     : Only when -ComputerName is used (WinRM to the named computers).
    Maps to     : Plan: reduce-exposure | Scorecard: Mitigation latency | NIST CSF 2.0: PR.PS-02 |
                  NSM: 2.3.1
    Limitations : Reads only the indicators named above. The Configuration Manager client's own restart
                  state (shown in the console as Pending Restart, Configuration Manager) is not read.
                  The two Learn pages spell the servicing key RebootPending and Reboot Pending, so both
                  names are checked; they do not say whether CurrentRebootAttempts is a value or a
                  subkey, so both are checked. An indicator that is False does not prove that every
                  update is complete: use the assessment items in this folder for that.
    Validation  : static-checked 2026-12-07. Only the platform check, the -AcknowledgeAuthorisation check
                  and the logic that combines the indicators were run, on PowerShell 7 on macOS. The
                  Windows reads were not run by the maintainers.

.LINK
    https://learn.microsoft.com/intune/configmgr/core/servers/deploy/install/list-of-prerequisite-checks#pending-system-restart

.LINK
    https://learn.microsoft.com/intune/configmgr/core/clients/manage/manage-clients#restart-clients

.LINK
    https://learn.microsoft.com/windows/win32/api/wuapi/nn-wuapi-isysteminformation

.LINK
    https://learn.microsoft.com/windows/win32/wua_sdk/using-wua-from-a-remote-computer

.LINK
    https://learn.microsoft.com/windows/win32/cimwin32prov/win32-operatingsystem

.LINK
    https://learn.microsoft.com/windows/win32/wmisdk/wmi-tasks--desktop-management
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,

    [pscredential]$Credential,

    [switch]$AcknowledgeAuthorisation,

    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($ComputerName -and -not $AcknowledgeAuthorisation) {
    throw 'With -ComputerName the script connects to the named computers over WinRM. Run it only against systems you are authorised to assess, and add -AcknowledgeAuthorisation to confirm.'
}
if ($Credential -and -not $ComputerName) {
    Write-Warning '-Credential is only used with -ComputerName. The local computer is read with the current account.'
}

# The collector is one script block so that the same code runs locally and through Invoke-Command.
$collector = {
    param([bool]$ReadWindowsUpdateAgent)

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    if ([System.Environment]::OSVersion.Platform -ne [System.PlatformID]::Win32NT) {
        throw 'This script reads the Windows registry and runs only on Windows.'
    }

    # True when any value is True, empty when none is True and one or more are unknown, otherwise False.
    function Get-CombinedIndicator {
        param([object[]]$Values)

        $unknown = $false
        foreach ($value in $Values) {
            if ($null -eq $value) { $unknown = $true }
            elseif ($value) { return $true }
        }
        if ($unknown) { return $null }
        return $false
    }

    $now = Get-Date
    $errors = New-Object -TypeName System.Collections.Generic.List[string]

    # Learn spells this key both RebootPending and Reboot Pending, so both names are checked.
    $cbs = $null
    try {
        $cbsWithoutSpace = Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
        $cbsWithSpace = Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Reboot Pending'
        $cbs = $cbsWithoutSpace -or $cbsWithSpace
    }
    catch {
        $errors.Add('CbsRebootPending: ' + $_.Exception.Message)
    }

    $windowsUpdate = $null
    try {
        $windowsUpdate = Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    }
    catch {
        $errors.Add('WindowsUpdateRebootRequired: ' + $_.Exception.Message)
    }

    $fileRename = $null
    try {
        $sessionManager = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
        $renames = $sessionManager.GetValue('PendingFileRenameOperations', $null)
        $fileRename = ($null -ne $renames) -and (@($renames | Where-Object { $_ }).Count -gt 0)
    }
    catch {
        $errors.Add('PendingFileRename: ' + $_.Exception.Message)
    }

    # Learn does not say whether CurrentRebootAttempts is a value or a subkey, so both are checked.
    $serverManager = $null
    try {
        $serverManagerPath = 'HKLM:\SOFTWARE\Microsoft\ServerManager'
        $serverManager = $false
        if (Test-Path -LiteralPath $serverManagerPath) {
            $serverManagerKey = Get-Item -LiteralPath $serverManagerPath
            $asValue = $null -ne $serverManagerKey.GetValue('CurrentRebootAttempts', $null)
            $asSubkey = Test-Path -LiteralPath ($serverManagerPath + '\CurrentRebootAttempts')
            $serverManager = $asValue -or $asSubkey
        }
    }
    catch {
        $serverManager = $null
        $errors.Add('ServerManagerRebootAttempts: ' + $_.Exception.Message)
    }

    # Learn lists ISystemInformation as not available to remote users, so it is read on the local computer only.
    $agent = $null
    if ($ReadWindowsUpdateAgent) {
        try {
            $systemInfo = New-Object -ComObject 'Microsoft.Update.SystemInfo'
            $agent = [bool]$systemInfo.RebootRequired
        }
        catch {
            $errors.Add('WuaRebootRequired: ' + $_.Exception.Message)
        }
    }

    $lastBoot = $null
    $uptimeDays = $null
    try {
        $lastBoot = (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime
        $uptimeDays = [math]::Round(($now - $lastBoot).TotalDays, 1)
    }
    catch {
        $errors.Add('LastBootUpTime: ' + $_.Exception.Message)
    }

    $allIndicators = @($cbs, $windowsUpdate, $fileRename, $serverManager)
    $updateIndicators = @($windowsUpdate)
    if ($ReadWindowsUpdateAgent) {
        $allIndicators += $agent
        $updateIndicators += $agent
    }

    [pscustomobject]@{
        ComputerName                = [System.Environment]::MachineName
        PendingRestart              = Get-CombinedIndicator -Values $allIndicators
        PendingForUpdates           = Get-CombinedIndicator -Values $updateIndicators
        CbsRebootPending            = $cbs
        WindowsUpdateRebootRequired = $windowsUpdate
        PendingFileRename           = $fileRename
        ServerManagerRebootAttempts = $serverManager
        WuaRebootRequired           = $agent
        LastBootUpTime              = $lastBoot
        UptimeDays                  = $uptimeDays
        Errors                      = ($errors -join '; ')
        CollectedAt                 = $now.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + 'Z'
    }
}

$properties = @(
    'ComputerName', 'PendingRestart', 'PendingForUpdates', 'CbsRebootPending', 'WindowsUpdateRebootRequired',
    'PendingFileRename', 'ServerManagerRebootAttempts', 'WuaRebootRequired', 'LastBootUpTime', 'UptimeDays',
    'Errors', 'CollectedAt'
)

function Get-NotCollectedRecord {
    param([string]$Name, [string]$Message)

    [pscustomobject]@{
        ComputerName = $Name
        Errors       = 'Not collected: ' + $Message
        CollectedAt  = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + 'Z'
    }
}

$results = New-Object -TypeName System.Collections.Generic.List[object]

if ($ComputerName) {
    foreach ($computer in $ComputerName) {
        $invokeParameters = @{
            ComputerName = $computer
            ScriptBlock  = $collector
            ArgumentList = @($false)
        }
        if ($Credential) { $invokeParameters['Credential'] = $Credential }
        try {
            foreach ($record in (Invoke-Command @invokeParameters)) { $results.Add(($record | Select-Object -Property $properties)) }
        }
        catch {
            Write-Warning ('Could not read the restart state of {0}: {1}' -f $computer, $_.Exception.Message)
            $results.Add((Get-NotCollectedRecord -Name $computer -Message $_.Exception.Message | Select-Object -Property $properties))
        }
    }
}
else {
    try {
        foreach ($record in (& $collector $true)) { $results.Add($record) }
    }
    catch {
        Write-Warning ('Could not read the restart state of the local computer: {0}' -f $_.Exception.Message)
        $results.Add((Get-NotCollectedRecord -Name ([System.Environment]::MachineName) -Message $_.Exception.Message | Select-Object -Property $properties))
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
