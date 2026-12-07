#Requires -Version 5.1

<#
.SYNOPSIS
    Tests whether listed TCP ports on listed targets accept a connection from this computer, and
    compares each result with the state the network design expects.

.DESCRIPTION
    For each target and port, the script asks the operating system to open a TCP connection, waits for
    an answer or for the timeout, and closes the connection at once. It sends no data, reads nothing
    from the service and does not try to identify it. Targets are host names or single IP addresses
    that you list. The script does not expand address ranges and does not look for hosts or ports that
    you did not list.

    Run it from each network zone that should or should not reach a service, for example a client
    network, a server network and the administration zone, with a CSV file that states what the design
    expects. Rows where the result differs from the design are findings.

    WHY IT MATTERS
    Firewall rules, network security groups and segmentation drawings describe what should be
    reachable. A connection attempt from the source zone shows what is reachable. NSM ICT Security
    Principles 2.2.3 asks for a network segmented in line with the risk profile, and 2.4.1 for access
    control on as many network ports as possible. The plan task review-boundaries asks you to review
    segmentation and administrative access, and validate-security asks for checks that are repeated on
    a schedule. The same file, run again from each zone after every change, gives evidence for both.

    HOW TO READ THE RESULT
    One row per target and port. State is one of:
      Open                  The TCP handshake completed. The port is reachable from this computer.
      Closed                Something answered with a reset: nothing listens on the port, or a
                            firewall on the path rejects the connection.
      FilteredOrNoResponse  No answer before the timeout. Usually a firewall drops the packets. The
                            host can also be down.
      Unreachable           The network reported that the host or the network cannot be reached.
      NameNotResolved       The name did not resolve from this computer.
      Error                 Anything else, including invalid input. Read Detail.
    MatchesExpected is True or False when an expected state is given and the test ran. Open matches
    Open. Closed, FilteredOrNoResponse and Unreachable match Blocked. It is empty when there is nothing
    to compare. ManagementService names the service when the port is on the management port list
    (reference/management-ports.csv).
    Findings: rows where MatchesExpected is False, and Open on a management port from a zone that
    should not administer the target. A Closed result meets Blocked today, but if the target host
    itself sent the reset, the network path is open and a service that starts later on that port
    becomes reachable. Ask the network owner which device rejects the connection.

    WHAT TO DO NEXT
    1. Give each row with MatchesExpected False to the owner of the firewall or network security group
       on the path, with the source zone, the target and the port.
    2. Change the rule or the design so that the two agree, and record which one was wrong.
    3. Run the same file again from the same zone and keep both CSV files as evidence for
       review-boundaries. Repeat the run on a schedule and after firewall changes (validate-security).

.PARAMETER Target
    One or more host names or single IP addresses. Address ranges, lists and wildcards are not
    accepted.

.PARAMETER Port
    One or more TCP ports, 1 to 65535. At most 100 ports per run.

.PARAMETER ExpectedState
    Open or Blocked. Applies to every target and port given with -Target and -Port. Optional.

.PARAMETER TargetPath
    A CSV file with the columns Target and Port, and optionally ExpectedState and Description. One row
    per target and port. ExpectedState is Open, Blocked or empty. Description is copied to the output,
    for example the firewall rule or the design decision the row tests.

.PARAMETER SourceZone
    A label for the network zone you run the test from, for example "Client network". It is copied to
    every row, so that results from several zones can be combined.

.PARAMETER TimeoutMilliseconds
    How long to wait for an answer to each connection attempt. Default 2000. A short timeout can turn
    a slow answer into FilteredOrNoResponse.

.PARAMETER DelayMilliseconds
    Pause between connection attempts. Default 100.

.PARAMETER AcknowledgeAuthorisation
    Confirms that you are authorised to connect to the targets. The script stops without it.

.PARAMETER OutputPath
    Optional path to a CSV file. The objects are also written to the pipeline.

.EXAMPLE
    .\Test-TcpPortReachability.ps1 -Target srv01.example.com, 192.0.2.10 -Port 22, 445, 3389, 5985 -ExpectedState Blocked -SourceZone 'Client network' -AcknowledgeAuthorisation

    Checks from a client network that four management ports on two servers are blocked.

.EXAMPLE
    .\Test-TcpPortReachability.ps1 -TargetPath .\expected-flows.csv -SourceZone 'Admin zone' -AcknowledgeAuthorisation -OutputPath .\out\reachability-admin-zone.csv

    Tests every row in a file of expected flows from the administration zone and saves the result.
    A file can look like this:
        Target,Port,ExpectedState,Description
        srv01.example.com,5986,Open,WinRM over HTTPS from the admin zone
        198.51.100.20,3389,Open,RDP to the jump host
        203.0.113.15,445,Blocked,No SMB to the DMZ

.EXAMPLE
    .\Test-TcpPortReachability.ps1 -TargetPath .\expected-flows.csv -SourceZone 'Server network' -AcknowledgeAuthorisation | Where-Object { $_.MatchesExpected -eq $false }

    Shows only the rows where the network does not behave as designed.

.OUTPUTS
    PSCustomObject with SourceHost, SourceZone, SourceAddress, Target, ResolvedAddress, Port, State,
    ExpectedState, MatchesExpected, ManagementService, LatencyMs, Description, Detail, TimestampUtc.

.NOTES
    ID          : EXP-PS-01
    Category    : 02-exposure-and-network
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-07)
    Requires    : Windows PowerShell 5.1 or PowerShell 7. No elevation. Run it on a computer in the
                  network zone you want to test from.
    Changes     : None. Read-only. Each connection is closed as soon as it is set up.
    Network     : One TCP connection attempt per target and port, to the targets and ports the operator
                  lists, one at a time. Nothing is sent after the connection is set up. Host names are
                  resolved through this computer's DNS settings.
    Maps to     : Plan: review-boundaries, validate-security | Scorecard: Ownership and visibility |
                  NIST CSF 2.0: PR.IR-01, ID.RA-01 | NSM: 2.2.3, 2.4.1
    Limitations : TCP only. UDP services such as SNMP (161) cannot be tested this way. The result holds
                  for this computer, its source address and this moment. A firewall that allows traffic
                  by source address, user or application can give another result from another
                  computer in the same zone. When a name resolves to several addresses, only the first
                  is tested, IPv4 first: list the addresses as separate targets to test each one. The
                  script cannot tell a reset from a firewall from a reset from the host, or a dropped
                  packet from a host that is down. Intrusion prevention systems may log or block the
                  attempts: tell the security operations team before a large run.
    Validation  : static-checked 2026-12-07. Run with PowerShell 7 on macOS against the loopback
                  address 127.0.0.1 only: Open, Closed, input errors, the CSV mode and the stop without
                  -AcknowledgeAuthorisation were checked. Not run on Windows or across network zones by
                  the maintainers.

.LINK
    https://learn.microsoft.com/dotnet/api/system.net.sockets.tcpclient.beginconnect

.LINK
    https://learn.microsoft.com/dotnet/api/system.net.sockets.socketerror

.LINK
    https://learn.microsoft.com/dotnet/api/system.net.dns.gethostaddresses

.LINK
    https://learn.microsoft.com/dotnet/api/system.net.sockets.socket.localendpoint

.LINK
    https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles
#>
[CmdletBinding(DefaultParameterSetName = 'Direct')]
param(
    [Parameter(ParameterSetName = 'Direct', Position = 0)]
    [string[]]$Target,

    [Parameter(ParameterSetName = 'Direct')]
    [ValidateCount(1, 100)]
    [ValidateRange(1, 65535)]
    [int[]]$Port,

    [Parameter(ParameterSetName = 'Direct')]
    [ValidateSet('Open', 'Blocked')]
    [string]$ExpectedState,

    [Parameter(ParameterSetName = 'File')]
    [string]$TargetPath,

    [string]$SourceZone = '',

    [ValidateRange(500, 30000)]
    [int]$TimeoutMilliseconds = 2000,

    [ValidateRange(0, 10000)]
    [int]$DelayMilliseconds = 100,

    [switch]$AcknowledgeAuthorisation,

    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $AcknowledgeAuthorisation) {
    throw 'This script connects to the targets over the network. Run it only against systems you are authorised to test, and add -AcknowledgeAuthorisation to confirm.'
}

# Copy of the TCP rows in reference/management-ports.csv.
$managementPorts = @{
    21   = 'FTP control'
    22   = 'SSH'
    23   = 'Telnet'
    135  = 'RPC endpoint mapper'
    139  = 'NetBIOS session service'
    389  = 'LDAP'
    445  = 'SMB'
    1433 = 'Microsoft SQL Server'
    3389 = 'Remote Desktop (RDP)'
    5900 = 'VNC (RFB)'
    5985 = 'WinRM over HTTP'
    5986 = 'WinRM over HTTPS'
}

function Get-InnermostMessage {
    param([System.Exception]$Exception)

    while ($null -ne $Exception.InnerException) { $Exception = $Exception.InnerException }
    $Exception.Message
}

function Get-SocketErrorName {
    param([System.Exception]$Exception)

    # PowerShell wraps .NET exceptions. The SocketException inside carries the reason.
    $cause = $Exception
    while ($null -ne $cause) {
        if ($cause -is [System.Net.Sockets.SocketException]) { return [string]$cause.SocketErrorCode }
        $cause = $cause.InnerException
    }
    ''
}

function Resolve-TargetAddress {
    param([string]$Name)

    $parsed = $null
    if ([System.Net.IPAddress]::TryParse($Name, [ref]$parsed)) {
        return [pscustomobject]@{ Address = $parsed; Count = 1 }
    }
    $addresses = @([System.Net.Dns]::GetHostAddresses($Name))
    if ($addresses.Count -eq 0) { throw ('No address found for {0}.' -f $Name) }
    $ipv4 = @($addresses | Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork })
    $chosen = $addresses[0]
    if ($ipv4.Count -gt 0) { $chosen = $ipv4[0] }
    [pscustomobject]@{ Address = $chosen; Count = $addresses.Count }
}

function Test-TcpPort {
    param(
        [System.Net.IPAddress]$Address,
        [int]$PortNumber,
        [int]$Timeout
    )

    $client = New-Object -TypeName System.Net.Sockets.TcpClient -ArgumentList $Address.AddressFamily
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $connect = $client.BeginConnect($Address, $PortNumber, $null, $null)
        if (-not $connect.AsyncWaitHandle.WaitOne($Timeout)) {
            return [pscustomobject]@{ State = 'FilteredOrNoResponse'; LatencyMs = $null; SourceAddress = ''; Detail = ('No answer within {0} ms.' -f $Timeout) }
        }
        $client.EndConnect($connect)
        $timer.Stop()
        $localAddress = ''
        try {
            $localAddress = [string]$client.Client.LocalEndPoint.Address
        }
        catch {
            Write-Verbose ('Local address not available: {0}' -f $_.Exception.Message)
        }
        [pscustomobject]@{ State = 'Open'; LatencyMs = [int]$timer.ElapsedMilliseconds; SourceAddress = $localAddress; Detail = '' }
    }
    catch {
        $timer.Stop()
        $socketError = Get-SocketErrorName -Exception $_.Exception
        $state = switch ($socketError) {
            'ConnectionRefused' { 'Closed' }
            'TimedOut' { 'FilteredOrNoResponse' }
            'HostUnreachable' { 'Unreachable' }
            'NetworkUnreachable' { 'Unreachable' }
            'HostDown' { 'Unreachable' }
            default { 'Error' }
        }
        $detail = Get-InnermostMessage -Exception $_.Exception
        if ($socketError) { $detail = '{0}: {1}' -f $socketError, $detail }
        [pscustomobject]@{ State = $state; LatencyMs = [int]$timer.ElapsedMilliseconds; SourceAddress = ''; Detail = $detail }
    }
    finally {
        $client.Close()
    }
}

# Build the list of checks, either from -Target and -Port or from the CSV file.
$checks = New-Object -TypeName System.Collections.Generic.List[object]
if ($PSCmdlet.ParameterSetName -eq 'File') {
    if (-not $TargetPath) { throw 'Give -TargetPath, or -Target and -Port.' }
    if (-not (Test-Path -LiteralPath $TargetPath -PathType Leaf)) { throw ('File not found: {0}' -f $TargetPath) }
    $rows = @(Import-Csv -LiteralPath $TargetPath)
    if ($rows.Count -eq 0) { throw ('{0} has no rows.' -f $TargetPath) }
    $columns = @($rows[0].PSObject.Properties | ForEach-Object { $_.Name })
    foreach ($required in @('Target', 'Port')) {
        if ($columns -notcontains $required) {
            throw ('{0} has no column {1}. Expected columns: Target, Port, ExpectedState, Description.' -f $TargetPath, $required)
        }
    }
    $rowNumber = 1
    foreach ($row in $rows) {
        $rowNumber++
        $rowExpected = ''
        if ($columns -contains 'ExpectedState') { $rowExpected = [string]$row.ExpectedState }
        $rowDescription = ''
        if ($columns -contains 'Description') { $rowDescription = [string]$row.Description }
        $checks.Add([pscustomobject]@{
                Reference     = ('Row {0}: ' -f $rowNumber)
                Target        = [string]$row.Target
                PortText      = [string]$row.Port
                ExpectedState = $rowExpected
                Description   = $rowDescription
            })
    }
}
else {
    if (-not $Target -or -not $Port) { throw 'Give -Target and -Port, or -TargetPath.' }
    foreach ($name in $Target) {
        foreach ($number in $Port) {
            $checks.Add([pscustomobject]@{
                    Reference     = ''
                    Target        = [string]$name
                    PortText      = [string]$number
                    ExpectedState = [string]$ExpectedState
                    Description   = ''
                })
        }
    }
}

$properties = @(
    'SourceHost', 'SourceZone', 'SourceAddress', 'Target', 'ResolvedAddress', 'Port', 'State', 'ExpectedState',
    'MatchesExpected', 'ManagementService', 'LatencyMs', 'Description', 'Detail', 'TimestampUtc'
)
$sourceHost = [System.Environment]::MachineName
$resolvedNames = @{}
$attempts = 0
$results = New-Object -TypeName System.Collections.Generic.List[object]

foreach ($check in $checks) {
    $name = $check.Target.Trim()
    $portText = $check.PortText.Trim()
    $expectedText = $check.ExpectedState.Trim()
    $portNumber = 0
    $expected = ''
    $problem = ''

    if (-not $name) {
        $problem = 'Target is empty.'
    }
    elseif ($name -match '[/*,\s]') {
        $problem = ('"{0}" looks like a range, a list or a wildcard. List each host name or address as its own target.' -f $name)
    }
    if (-not $problem) {
        $isNumber = [int]::TryParse($portText, [ref]$portNumber)
        if (-not $isNumber -or $portNumber -lt 1 -or $portNumber -gt 65535) {
            $problem = ('Port "{0}" is not a number from 1 to 65535.' -f $portText)
        }
    }
    if ($expectedText -eq 'Open') { $expected = 'Open' }
    elseif ($expectedText -eq 'Blocked') { $expected = 'Blocked' }
    elseif ($expectedText -and -not $problem) { $problem = ('ExpectedState "{0}" is not Open, Blocked or empty.' -f $expectedText) }

    $state = 'Error'
    $detail = ''
    $resolvedAddress = ''
    $sourceAddress = ''
    $latency = $null

    if ($problem) {
        $detail = $check.Reference + $problem
        Write-Warning -Message $detail
    }
    else {
        if (-not $resolvedNames.ContainsKey($name)) {
            try {
                $resolution = Resolve-TargetAddress -Name $name
                $resolvedNames[$name] = [pscustomobject]@{ Address = $resolution.Address; Count = $resolution.Count; Problem = '' }
            }
            catch {
                $resolvedNames[$name] = [pscustomobject]@{ Address = $null; Count = 0; Problem = (Get-InnermostMessage -Exception $_.Exception) }
            }
        }
        $lookup = $resolvedNames[$name]
        if ($null -eq $lookup.Address) {
            $state = 'NameNotResolved'
            $detail = $lookup.Problem
        }
        else {
            if ($attempts -gt 0 -and $DelayMilliseconds -gt 0) { Start-Sleep -Milliseconds $DelayMilliseconds }
            $attempts++
            $resolvedAddress = [string]$lookup.Address
            Write-Verbose ('Connecting to {0} ({1}) port {2}' -f $name, $resolvedAddress, $portNumber)
            $outcome = Test-TcpPort -Address $lookup.Address -PortNumber $portNumber -Timeout $TimeoutMilliseconds
            $state = $outcome.State
            $detail = $outcome.Detail
            $sourceAddress = $outcome.SourceAddress
            $latency = $outcome.LatencyMs
            if ($lookup.Count -gt 1) {
                $note = ('{0} has {1} addresses; {2} was tested.' -f $name, $lookup.Count, $resolvedAddress)
                if ($detail) { $detail = $note + ' ' + $detail } else { $detail = $note }
            }
        }
    }

    $matchesExpected = $null
    if ($expected -and @('Open', 'Closed', 'FilteredOrNoResponse', 'Unreachable') -contains $state) {
        if ($expected -eq 'Open') { $matchesExpected = ($state -eq 'Open') }
        else { $matchesExpected = ($state -ne 'Open') }
    }

    $managementService = ''
    if ($portNumber -gt 0 -and $managementPorts.ContainsKey($portNumber)) { $managementService = $managementPorts[$portNumber] }

    $reportedPort = $portText
    if ($portNumber -gt 0) { $reportedPort = $portNumber }

    $results.Add([pscustomobject]@{
            SourceHost        = $sourceHost
            SourceZone        = $SourceZone
            SourceAddress     = $sourceAddress
            Target            = $name
            ResolvedAddress   = $resolvedAddress
            Port              = $reportedPort
            State             = $state
            ExpectedState     = $expected
            MatchesExpected   = $matchesExpected
            ManagementService = $managementService
            LatencyMs         = $latency
            Description       = $check.Description
            Detail            = $detail
            TimestampUtc      = ([datetime]::UtcNow.ToString('s') + 'Z')
        })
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
