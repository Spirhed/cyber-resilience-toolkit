#Requires -Version 5.1

<#
.SYNOPSIS
    Lists the listening TCP ports and the UDP endpoints on Windows computers, with the owning process,
    its Windows services and a flag for management ports.

.DESCRIPTION
    Reads the TCP ports in the Listen state (Get-NetTCPConnection) and the UDP endpoints
    (Get-NetUDPEndpoint) on the local computer, or on remote computers through PowerShell remoting.
    For each port it adds the owning process from Win32_Process and the running Windows services in
    that process from Win32_Service. It says whether the port is bound to all addresses, to one
    address or to the loopback address, and it marks the ports on the management port list
    (reference/management-ports.csv).

    WHY IT MATTERS
    Every listening port is a service someone can try to reach. A port bound to all addresses can be
    reached from every network the computer is attached to, unless a firewall stops it. NSM ICT
    Security Principles 2.3.3 asks to deactivate unnecessary functionality, and 2.4.1 asks for access
    control on as many network ports as possible. You need the list of listeners before you can do
    either. EXP-MDE-03 covers Linux servers only, and EXP-LAW-01 covers only machines with the
    Dependency agent. This script covers the Windows computers that neither of them sees.

    HOW TO READ THE RESULT
    One row per protocol, local address and port. Scope is one of:
      AllInterfaces  Bound to 0.0.0.0 or ::. Reachable on every interface of the computer.
      Specific       Bound to one address. Reachable only through that address.
      Loopback       Bound to 127.0.0.1 or ::1. Reachable only from the computer itself. These rows
                     are left out unless you use -IncludeLoopback.
    ProcessName, ExecutablePath and Services say who owns the port. ManagementPort is True for ports
    on the management list, and ManagementService names the service.
    UDP has no listening state, so every bound UDP endpoint is listed, including short-lived sockets
    on high port numbers that programs use to send queries. Ports owned by the System process
    (ProcessId 4) are opened by components in the Windows kernel, for example the SMB server on port
    445; Services is empty for them.
    Findings: management ports with Scope AllInterfaces, ports whose owner nobody can name, and
    services that the role of the computer does not need.

    WHAT TO DO NEXT
    1. The owner of the server confirms each port against the role of the server.
    2. Through the normal change process, stop and disable the services that are not needed, and bind
       the rest to the interfaces that need them.
    3. Limit who can reach the remaining ports with the host firewall (Get-WindowsFirewallExposure.ps1
       shows the current rules) and in the network.
    4. Keep the CSV as evidence for reduce-exposure and review-boundaries, and run the script again
       after the change.

.PARAMETER ComputerName
    One or more remote computers to read from, using PowerShell remoting (WinRM). When omitted, the
    local computer is read.

.PARAMETER TcpOnly
    Leave out UDP endpoints.

.PARAMETER IncludeLoopback
    Also list ports bound only to the loopback address.

.PARAMETER OutputPath
    Optional path to a CSV file. The objects are also written to the pipeline.

.EXAMPLE
    .\Get-ListeningPort.ps1 | Where-Object { $_.Scope -eq 'AllInterfaces' } | Format-Table Protocol, LocalPort, ProcessName, Services, ManagementService

    Lists the ports on the local computer that are reachable on every interface.

.EXAMPLE
    .\Get-ListeningPort.ps1 -ComputerName srv01.example.com, srv02.example.com -TcpOnly -OutputPath .\out\listening-ports.csv

    Reads the TCP listeners on two servers over PowerShell remoting and saves them as CSV.

.EXAMPLE
    .\Get-ListeningPort.ps1 | Where-Object ManagementPort | Sort-Object LocalPort

    Shows only the management ports, such as RDP, SMB and WinRM, on the local computer.

.OUTPUTS
    PSCustomObject with ComputerName, Protocol, LocalAddress, LocalPort, Scope, ProcessId,
    ProcessName, ExecutablePath, Services, ManagementPort, ManagementService, CreationTime,
    CollectedAtUtc.

.NOTES
    ID          : EXP-PS-02
    Category    : 02-exposure-and-network
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-07)
    Requires    : Windows PowerShell 5.1 or PowerShell 7, on Windows with the NetTCPIP module. Run it
                  in an elevated session; without elevation, ExecutablePath can be empty for processes
                  that run as other accounts. Remote computers need PowerShell remoting and local
                  administrator rights.
    Changes     : None. Read-only.
    Network     : Only when -ComputerName is used (WinRM to the named computers).
    Maps to     : Plan: reduce-exposure, review-boundaries | Scorecard: Ownership and visibility |
                  NIST CSF 2.0: PR.PS-01, DE.CM-09 | NSM: 2.3.3, 2.4.1
    Limitations : A snapshot of the moment it runs: a service that is stopped or starts on demand is
                  missing. It shows what listens, not who can reach it; the host firewall and the
                  network decide that. A process can exit between the port list and the process list,
                  which leaves ProcessName empty. Services lists the running services in the owning
                  process; for a shared service host it cannot say which of them owns the port.
    Validation  : static-checked 2026-12-07. The logic was run with PowerShell 7 on macOS against
                  stand-in data shaped like the cmdlet output. Not run on Windows by the maintainers:
                  the cmdlets it uses exist only on Windows.

.LINK
    https://learn.microsoft.com/powershell/module/nettcpip/get-nettcpconnection

.LINK
    https://learn.microsoft.com/powershell/module/nettcpip/get-netudpendpoint

.LINK
    https://learn.microsoft.com/windows/win32/cimwin32prov/win32-process

.LINK
    https://learn.microsoft.com/windows/win32/cimwin32prov/win32-service
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,

    [switch]$TcpOnly,

    [switch]$IncludeLoopback,

    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The collector is one script block so that the same code runs locally and through Invoke-Command.
$collector = {
    param(
        [bool]$IncludeUdp,
        [bool]$KeepLoopback
    )

    # Copy of reference/management-ports.csv. The key is port/protocol.
    $managementPorts = @{
        '21/TCP'   = 'FTP control'
        '22/TCP'   = 'SSH'
        '23/TCP'   = 'Telnet'
        '135/TCP'  = 'RPC endpoint mapper'
        '137/UDP'  = 'NetBIOS name service'
        '138/UDP'  = 'NetBIOS datagram service'
        '139/TCP'  = 'NetBIOS session service'
        '161/UDP'  = 'SNMP'
        '389/TCP'  = 'LDAP'
        '445/TCP'  = 'SMB'
        '1433/TCP' = 'Microsoft SQL Server'
        '3389/TCP' = 'Remote Desktop (RDP)'
        '3389/UDP' = 'Remote Desktop (RDP)'
        '5900/TCP' = 'VNC (RFB)'
        '5985/TCP' = 'WinRM over HTTP'
        '5986/TCP' = 'WinRM over HTTPS'
    }

    $endpoints = New-Object -TypeName System.Collections.Generic.List[object]
    try {
        # Get-NetTCPConnection returns an error when nothing matches, so it runs inside try.
        foreach ($connection in @(Get-NetTCPConnection -State Listen -ErrorAction Stop)) {
            $endpoints.Add([pscustomobject]@{
                    Protocol     = 'TCP'
                    LocalAddress = [string]$connection.LocalAddress
                    LocalPort    = [int]$connection.LocalPort
                    ProcessId    = [int]$connection.OwningProcess
                    CreationTime = $connection.CreationTime
                })
        }
    }
    catch {
        Write-Warning ('No TCP listeners were read: {0}' -f $_.Exception.Message)
    }

    if ($IncludeUdp) {
        try {
            foreach ($endpoint in @(Get-NetUDPEndpoint -ErrorAction Stop)) {
                $endpoints.Add([pscustomobject]@{
                        Protocol     = 'UDP'
                        LocalAddress = [string]$endpoint.LocalAddress
                        LocalPort    = [int]$endpoint.LocalPort
                        ProcessId    = [int]$endpoint.OwningProcess
                        CreationTime = $endpoint.CreationTime
                    })
            }
        }
        catch {
            Write-Warning ('No UDP endpoints were read: {0}' -f $_.Exception.Message)
        }
    }

    $processById = @{}
    foreach ($process in @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)) {
        $processById[[int]$process.ProcessId] = $process
    }
    $servicesByProcessId = @{}
    foreach ($service in @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)) {
        if ([string]$service.State -ne 'Running' -or [int]$service.ProcessId -eq 0) { continue }
        $key = [int]$service.ProcessId
        if (-not $servicesByProcessId.ContainsKey($key)) {
            $servicesByProcessId[$key] = New-Object -TypeName System.Collections.Generic.List[string]
        }
        $servicesByProcessId[$key].Add([string]$service.Name)
    }

    $computer = [System.Environment]::MachineName
    $collectedAt = [datetime]::UtcNow.ToString('s') + 'Z'
    foreach ($item in $endpoints) {
        $scope = 'Specific'
        if ($item.LocalAddress -eq '0.0.0.0' -or $item.LocalAddress -eq '::') { $scope = 'AllInterfaces' }
        elseif ($item.LocalAddress -eq '::1' -or $item.LocalAddress -like '127.*') { $scope = 'Loopback' }
        if ($scope -eq 'Loopback' -and -not $KeepLoopback) { continue }

        $processName = ''
        $executablePath = ''
        if ($processById.ContainsKey($item.ProcessId)) {
            $processName = [string]$processById[$item.ProcessId].Name
            $executablePath = [string]$processById[$item.ProcessId].ExecutablePath
        }
        $services = ''
        if ($servicesByProcessId.ContainsKey($item.ProcessId)) {
            $services = (@($servicesByProcessId[$item.ProcessId]) | Sort-Object) -join '; '
        }
        $managementService = ''
        $portKey = '{0}/{1}' -f $item.LocalPort, $item.Protocol
        if ($managementPorts.ContainsKey($portKey)) { $managementService = $managementPorts[$portKey] }

        [pscustomobject]@{
            ComputerName      = $computer
            Protocol          = $item.Protocol
            LocalAddress      = $item.LocalAddress
            LocalPort         = $item.LocalPort
            Scope             = $scope
            ProcessId         = $item.ProcessId
            ProcessName       = $processName
            ExecutablePath    = $executablePath
            Services          = $services
            ManagementPort    = [bool]$managementService
            ManagementService = $managementService
            CreationTime      = $item.CreationTime
            CollectedAtUtc    = $collectedAt
        }
    }
}

$properties = @(
    'ComputerName', 'Protocol', 'LocalAddress', 'LocalPort', 'Scope', 'ProcessId', 'ProcessName',
    'ExecutablePath', 'Services', 'ManagementPort', 'ManagementService', 'CreationTime', 'CollectedAtUtc'
)

$includeUdp = -not $TcpOnly.IsPresent
$keepLoopback = $IncludeLoopback.IsPresent
$results = New-Object -TypeName System.Collections.Generic.List[object]

if ($ComputerName) {
    foreach ($computer in $ComputerName) {
        try {
            $remote = Invoke-Command -ComputerName $computer -ScriptBlock $collector -ArgumentList $includeUdp, $keepLoopback
            foreach ($record in $remote) { $results.Add(($record | Select-Object -Property $properties)) }
        }
        catch {
            Write-Warning ('Could not read listening ports from {0}: {1}' -f $computer, $_.Exception.Message)
        }
    }
}
else {
    if (-not (Get-Command -Name Get-NetTCPConnection -ErrorAction SilentlyContinue)) {
        throw 'Get-NetTCPConnection is not available. Run the script on Windows, or use -ComputerName.'
    }
    foreach ($record in (& $collector $includeUdp $keepLoopback)) { $results.Add($record) }
}

# Management ports and ports reachable on every interface first.
$sorted = @($results | Sort-Object -Property @(
        @{ Expression = { $_.ManagementPort }; Descending = $true },
        @{ Expression = { $_.Scope -eq 'AllInterfaces' }; Descending = $true },
        @{ Expression = { $_.ComputerName }; Descending = $false },
        @{ Expression = { $_.Protocol }; Descending = $false },
        @{ Expression = { $_.LocalPort }; Descending = $false }
    ))

if ($OutputPath) {
    $folder = Split-Path -Path $OutputPath -Parent
    if ($folder -and -not (Test-Path -LiteralPath $folder)) {
        $null = New-Item -ItemType Directory -Path $folder
    }
    $sorted | Select-Object -Property $properties | Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8
    Write-Verbose ('Wrote {0} rows to {1}' -f $sorted.Count, $OutputPath)
}

$sorted | Select-Object -Property $properties
