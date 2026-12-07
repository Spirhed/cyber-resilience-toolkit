#Requires -Version 5.1

<#
.SYNOPSIS
    Reports per computer when Windows last installed an update, whether recent installations failed, and
    the newest entry in the installed hotfix list.

.DESCRIPTION
    For each computer the script reads two sources on that computer and changes nothing:

      - The Windows Update Agent (WUA) history, through the Microsoft.Update.Searcher COM object
        (GetTotalHistoryCount and QueryHistory). Each event has a date, a title, the operation
        (installation or uninstallation) and the result, for example Succeeded or Failed.
      - The installed hotfix list from Get-HotFix, which uses the Win32_QuickFixEngineering class.

    Without -ComputerName it reads the local computer. With -ComputerName it runs the same read-only code
    on each named computer through PowerShell remoting (Invoke-Command). A computer that cannot be read
    still gets a row, marked Not collected, so that it stays in the count.

    Use it where no central patch tool reports, to check a machine that a tool shows as compliant, or to
    collect evidence from servers in a zone that cloud tools do not reach.

    WHY IT MATTERS
    A machine can stop installing updates without anyone noticing: a central tool shows what the machine
    last reported, and a machine without a working agent reports nothing. NSM ICT Security Principles
    2.3.1 asks for centrally managed practices for security updates, and NIST CSF 2.0 PR.PS-02 asks that
    software is maintained commensurate with risk. The last successful installation and the recent
    failures, read on the machine itself, show whether the patch process actually reaches it.

    HOW TO READ THE RESULT
    One row per computer, or one row per history event with -Detail.
      LastInstall, LastInstallTitle   Newest successful installation in the Windows Update history
                                      (result Succeeded or SucceededWithErrors).
      DaysSinceLastInstall            Calendar days from LastInstall to today.
      InstallsRecent, FailedRecent    Successful, and failed or aborted, installations in the last
                                      -RecentDays days.
      LastFailure, LastFailureTitle,  Newest failed or aborted installation in the history read, with
      LastFailureHResult              its error code.
      HistoryRead, HistoryTotal       Events read, and events recorded on the computer.
      LastHotFix, LastHotFixId,       Newest entry with a readable install date in the hotfix list,
      DaysSinceLastHotFix             and its age in days.
      HotFixCount                     Entries in the hotfix list.
      Findings                        Short reasons to look closer. Empty means no finding, not proof
                                      that the machine is up to date.
      Errors                          Sources that could not be read, with the message.
    The Windows Update history lists every update the agent processed, not only operating system updates,
    so LastInstall can be recent while the operating system is not. Read it together with LastHotFix, and
    use -TitleLike to count only the updates you care about.

    WHAT TO DO NEXT
    1. Computers with an old LastInstall or LastHotFix, or with no successful installation, get an owner
       and a date. Find out why the patch process does not reach them, and put an interim control (for
       example restricted network access) on those that cannot be fixed quickly.
    2. Look up repeated LastFailureHResult codes in the Windows Update error reference (see the links),
       fix the cause, and check that the next installation succeeds.
    3. Rows marked Not collected are machines you cannot verify. Count them as not measured in the
       Mitigation latency indicator and take them into the coverage work in
       ../01-inventory-and-agent-coverage/. The result is evidence for the plan tasks reduce-exposure
       and validate-security.

.PARAMETER ComputerName
    Computers to read through PowerShell remoting. Without it, the local computer is read. Requires
    -AcknowledgeAuthorisation.

.PARAMETER Credential
    Credential for the remote computers. Without it, the current account is used.

.PARAMETER AcknowledgeAuthorisation
    Confirms that you are authorised to read the named computers. Required with -ComputerName.

.PARAMETER RecentDays
    Window in days for InstallsRecent and FailedRecent. Default 30.

.PARAMETER MaxHistoryEntries
    Maximum number of history events to read per computer, newest first. Default 1000.

.PARAMETER TitleLike
    Wildcard pattern. Only history events whose title matches are counted. Default * (all events).

.PARAMETER MaxDaysSinceInstall
    Optional. Adds a finding when DaysSinceLastInstall or DaysSinceLastHotFix is above this number. Use
    the patch cycle in your own policy.

.PARAMETER Detail
    Returns one row per history event instead of one row per computer.

.PARAMETER OutputPath
    Optional path to a CSV file. The rows are also written to the pipeline.

.EXAMPLE
    .\Get-InstalledUpdateHistory.ps1 | Format-List

    Reads the local computer.

.EXAMPLE
    .\Get-InstalledUpdateHistory.ps1 -ComputerName app01.example.com, app02.example.com -AcknowledgeAuthorisation -MaxDaysSinceInstall 35 -OutputPath .\out\update-history.csv

    Reads two servers through PowerShell remoting, adds a finding where nothing was installed in the last
    35 days, and saves the result.

.EXAMPLE
    .\Get-InstalledUpdateHistory.ps1 -ComputerName app01.example.com -AcknowledgeAuthorisation -Detail | Where-Object Result -eq 'Failed' | Format-Table Date, Title, HResult

    Lists the failed installations on one server with their error codes.

.EXAMPLE
    .\Get-InstalledUpdateHistory.ps1 -TitleLike '*Cumulative Update*'

    Counts only history events whose title contains the words Cumulative Update. Use the wording your
    update titles have, in the language of the system.

.OUTPUTS
    PSCustomObject with ComputerName, LastInstall, LastInstallTitle, DaysSinceLastInstall, InstallsRecent,
    FailedRecent, LastFailure, LastFailureTitle, LastFailureHResult, HistoryRead, HistoryTotal,
    LastHotFix, LastHotFixId, DaysSinceLastHotFix, HotFixCount, Findings, Errors, CollectedAt.
    With -Detail: ComputerName, Date, Operation, Result, ResultCode, HResult, Title, ClientApplicationID.

.NOTES
    ID          : PAT-PS-01
    Category    : 03-patching-and-vulnerabilities
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-07)
    Requires    : Windows PowerShell 5.1 or PowerShell 7, on Windows. Remote computers need PowerShell
                  remoting and an account with administrator rights on the target; Learn requires
                  administrator rights for remote use of the Windows Update Agent API.
    Changes     : None. Read-only. It reads the update history and the hotfix list, and does not search
                  for, download or install updates. Writes only the optional -OutputPath file.
    Network     : Only when -ComputerName is used (WinRM to the named computers).
    Maps to     : Plan: reduce-exposure, validate-security | Scorecard: Mitigation latency |
                  NIST CSF 2.0: PR.PS-02, DE.CM-09 | NSM: 2.3.1
    Limitations : The history holds the events the Windows Update Agent recorded; updates installed in
                  other ways may be missing. Only the newest -MaxHistoryEntries events are read. Learn
                  does not state the time zone of the history date, so day counts can be one day off.
                  Learn states that Win32_QuickFixEngineering returns updates supplied by Component Based
                  Servicing and not those supplied by Windows Installer or the Windows Update site, and
                  InstalledOn is not always a readable date: check one machine you know before you rely
                  on LastHotFix. A recent installation does not prove that every needed update is
                  installed; the assessment items in this folder answer that.
    Validation  : static-checked 2026-12-07. Only the platform check and the -AcknowledgeAuthorisation
                  check were run, on PowerShell 7 on macOS. The Windows reads were not run by the
                  maintainers.

.LINK
    https://learn.microsoft.com/windows/win32/api/wuapi/nn-wuapi-iupdatesearcher

.LINK
    https://learn.microsoft.com/windows/win32/api/wuapi/nf-wuapi-iupdatesearcher-gettotalhistorycount

.LINK
    https://learn.microsoft.com/windows/win32/api/wuapi/nf-wuapi-iupdatesearcher-queryhistory

.LINK
    https://learn.microsoft.com/windows/win32/api/wuapi/nn-wuapi-iupdatehistoryentry

.LINK
    https://learn.microsoft.com/windows/win32/api/wuapi/ne-wuapi-updateoperation

.LINK
    https://learn.microsoft.com/windows/win32/api/wuapi/ne-wuapi-operationresultcode

.LINK
    https://learn.microsoft.com/windows/win32/wua_sdk/using-wua-from-a-remote-computer

.LINK
    https://learn.microsoft.com/powershell/module/microsoft.powershell.management/get-hotfix

.LINK
    https://learn.microsoft.com/windows/win32/cimwin32prov/win32-quickfixengineering

.LINK
    https://learn.microsoft.com/windows/deployment/update/windows-update-error-reference
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,

    [pscredential]$Credential,

    [switch]$AcknowledgeAuthorisation,

    [ValidateRange(1, 3650)]
    [int]$RecentDays = 30,

    [ValidateRange(1, 100000)]
    [int]$MaxHistoryEntries = 1000,

    [ValidateNotNullOrEmpty()]
    [string]$TitleLike = '*',

    [ValidateRange(1, 3650)]
    [int]$MaxDaysSinceInstall,

    [switch]$Detail,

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
    param([int]$MaxEntries, [int]$WindowDays, [string]$Pattern, [int]$MaxDays, [bool]$PerEvent)

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    if ([System.Environment]::OSVersion.Platform -ne [System.PlatformID]::Win32NT) {
        throw 'This script reads Windows Update data and runs only on Windows.'
    }

    $computer = [System.Environment]::MachineName
    $now = Get-Date
    $since = $now.Date.AddDays(-$WindowDays)
    $operationNames = @{ 1 = 'Installation'; 2 = 'Uninstallation' }
    $resultNames = @{ 0 = 'NotStarted'; 1 = 'InProgress'; 2 = 'Succeeded'; 3 = 'SucceededWithErrors'; 4 = 'Failed'; 5 = 'Aborted' }
    $errors = New-Object -TypeName System.Collections.Generic.List[string]
    $findings = New-Object -TypeName System.Collections.Generic.List[string]

    # Windows Update Agent history. QueryHistory needs a count above zero.
    $events = New-Object -TypeName System.Collections.Generic.List[object]
    $historyTotal = $null
    $historyRead = $false
    try {
        $searcher = New-Object -ComObject 'Microsoft.Update.Searcher'
        $historyTotal = [int]$searcher.GetTotalHistoryCount()
        $count = [math]::Min($historyTotal, $MaxEntries)
        if ($count -gt 0) {
            foreach ($entry in $searcher.QueryHistory(0, $count)) {
                $events.Add([pscustomobject]@{
                        Date                = $entry.Date
                        Operation           = [int]$entry.Operation
                        ResultCode          = [int]$entry.ResultCode
                        HResult             = [int]$entry.HResult
                        Title               = [string]$entry.Title
                        ClientApplicationID = [string]$entry.ClientApplicationID
                    })
            }
        }
        $historyRead = $true
    }
    catch {
        $errors.Add('Update history: ' + $_.Exception.Message)
    }

    if ($PerEvent) {
        if (-not $historyRead) { throw ($errors -join '; ') }
        foreach ($historyEvent in ($events | Sort-Object -Property Date -Descending)) {
            $operation = [string]$historyEvent.Operation
            if ($operationNames.ContainsKey($historyEvent.Operation)) { $operation = $operationNames[$historyEvent.Operation] }
            $result = [string]$historyEvent.ResultCode
            if ($resultNames.ContainsKey($historyEvent.ResultCode)) { $result = $resultNames[$historyEvent.ResultCode] }
            [pscustomobject]@{
                ComputerName        = $computer
                Date                = $historyEvent.Date
                Operation           = $operation
                Result              = $result
                ResultCode          = $historyEvent.ResultCode
                HResult             = ('0x{0:X8}' -f $historyEvent.HResult)
                Title               = $historyEvent.Title
                ClientApplicationID = $historyEvent.ClientApplicationID
            }
        }
        return
    }

    # Installations only (operation 1). Result 2 and 3 are successes, 4 and 5 are failures.
    $matching = @($events | Where-Object { $_.Title -like $Pattern -and $_.Operation -eq 1 })
    $installs = @($matching | Where-Object { $_.ResultCode -eq 2 -or $_.ResultCode -eq 3 } | Sort-Object -Property Date -Descending)
    $failures = @($matching | Where-Object { $_.ResultCode -eq 4 -or $_.ResultCode -eq 5 } | Sort-Object -Property Date -Descending)

    $lastInstall = $null
    $lastInstallTitle = $null
    $daysSinceInstall = $null
    $installsRecent = $null
    $failedRecent = $null
    $lastFailure = $null
    $lastFailureTitle = $null
    $lastFailureHResult = $null
    if ($historyRead) {
        $installsRecent = @($installs | Where-Object { $_.Date -ge $since }).Count
        $failedRecent = @($failures | Where-Object { $_.Date -ge $since }).Count
        if ($installs.Count -gt 0) {
            $lastInstall = $installs[0].Date
            $lastInstallTitle = $installs[0].Title
            $daysSinceInstall = [int]($now.Date - ([datetime]$lastInstall).Date).TotalDays
        }
        if ($failures.Count -gt 0) {
            $lastFailure = $failures[0].Date
            $lastFailureTitle = $failures[0].Title
            $lastFailureHResult = '0x{0:X8}' -f $failures[0].HResult
        }
    }

    # Installed hotfix list (Win32_QuickFixEngineering). InstalledOn is not always a readable date.
    $hotFixCount = $null
    $lastHotFix = $null
    $lastHotFixId = $null
    $daysSinceHotFix = $null
    $hotFixRead = $false
    try {
        $hotFixes = @(Get-HotFix)
        $hotFixCount = $hotFixes.Count
        $dated = @(foreach ($hotFix in $hotFixes) {
                $installedOn = $hotFix.InstalledOn -as [datetime]
                if ($null -ne $installedOn) {
                    [pscustomobject]@{ Id = [string]$hotFix.HotFixID; InstalledOn = $installedOn }
                }
            })
        if ($dated.Count -gt 0) {
            $newest = @($dated | Sort-Object -Property InstalledOn -Descending)[0]
            $lastHotFix = $newest.InstalledOn
            $lastHotFixId = $newest.Id
            $daysSinceHotFix = [int]($now.Date - $lastHotFix.Date).TotalDays
        }
        $hotFixRead = $true
    }
    catch {
        $errors.Add('Hotfix list: ' + $_.Exception.Message)
    }

    if (-not $historyRead) {
        $findings.Add('Update history could not be read')
    }
    elseif ($installs.Count -eq 0) {
        $findings.Add('No successful installation in the history read')
    }
    if ($failedRecent -gt 0) {
        $findings.Add(('{0} failed installation(s) in the last {1} days' -f $failedRecent, $WindowDays))
    }
    if (-not $hotFixRead) {
        $findings.Add('Hotfix list could not be read')
    }
    if ($MaxDays -gt 0) {
        if ($null -ne $daysSinceInstall -and $daysSinceInstall -gt $MaxDays) {
            $findings.Add(('Last successful installation is {0} days old' -f $daysSinceInstall))
        }
        if ($null -ne $daysSinceHotFix -and $daysSinceHotFix -gt $MaxDays) {
            $findings.Add(('Newest hotfix is {0} days old' -f $daysSinceHotFix))
        }
    }

    [pscustomobject]@{
        ComputerName         = $computer
        LastInstall          = $lastInstall
        LastInstallTitle     = $lastInstallTitle
        DaysSinceLastInstall = $daysSinceInstall
        InstallsRecent       = $installsRecent
        FailedRecent         = $failedRecent
        LastFailure          = $lastFailure
        LastFailureTitle     = $lastFailureTitle
        LastFailureHResult   = $lastFailureHResult
        HistoryRead          = $events.Count
        HistoryTotal         = $historyTotal
        LastHotFix           = $lastHotFix
        LastHotFixId         = $lastHotFixId
        DaysSinceLastHotFix  = $daysSinceHotFix
        HotFixCount          = $hotFixCount
        Findings             = ($findings -join '; ')
        Errors               = ($errors -join '; ')
        CollectedAt          = $now.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + 'Z'
    }
}

if ($Detail) {
    $properties = @('ComputerName', 'Date', 'Operation', 'Result', 'ResultCode', 'HResult', 'Title', 'ClientApplicationID')
}
else {
    $properties = @(
        'ComputerName', 'LastInstall', 'LastInstallTitle', 'DaysSinceLastInstall', 'InstallsRecent', 'FailedRecent',
        'LastFailure', 'LastFailureTitle', 'LastFailureHResult', 'HistoryRead', 'HistoryTotal', 'LastHotFix',
        'LastHotFixId', 'DaysSinceLastHotFix', 'HotFixCount', 'Findings', 'Errors', 'CollectedAt'
    )
}

function Get-NotCollectedRecord {
    param([string]$Name, [string]$Message)

    [pscustomobject]@{
        ComputerName = $Name
        Findings     = 'Not collected'
        Errors       = $Message
        CollectedAt  = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + 'Z'
    }
}

$maxDays = 0
if ($PSBoundParameters.ContainsKey('MaxDaysSinceInstall')) { $maxDays = $MaxDaysSinceInstall }
$arguments = @($MaxHistoryEntries, $RecentDays, $TitleLike, $maxDays, [bool]$Detail)

$results = New-Object -TypeName System.Collections.Generic.List[object]

if ($ComputerName) {
    foreach ($computer in $ComputerName) {
        $invokeParameters = @{
            ComputerName = $computer
            ScriptBlock  = $collector
            ArgumentList = $arguments
        }
        if ($Credential) { $invokeParameters['Credential'] = $Credential }
        try {
            foreach ($record in (Invoke-Command @invokeParameters)) { $results.Add(($record | Select-Object -Property $properties)) }
        }
        catch {
            Write-Warning ('Could not read update history from {0}: {1}' -f $computer, $_.Exception.Message)
            if (-not $Detail) { $results.Add((Get-NotCollectedRecord -Name $computer -Message $_.Exception.Message | Select-Object -Property $properties)) }
        }
    }
}
else {
    try {
        foreach ($record in (& $collector $MaxHistoryEntries $RecentDays $TitleLike $maxDays ([bool]$Detail))) { $results.Add($record) }
    }
    catch {
        Write-Warning ('Could not read update history from the local computer: {0}' -f $_.Exception.Message)
        if (-not $Detail) { $results.Add((Get-NotCollectedRecord -Name ([System.Environment]::MachineName) -Message $_.Exception.Message | Select-Object -Property $properties)) }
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
