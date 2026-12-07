#Requires -Version 3.0

<#
.SYNOPSIS
    Tests from a host inside a zone whether TCP connections to the targets in your own list are blocked
    or allowed as designed. No built-in targets, no application data, no industrial protocol ports.

.DESCRIPTION
    Run the script on a host inside the zone you want to test. It reads a CSV list that you write, tries
    one TCP connection per row with a short timeout, closes the connection at once and compares the
    result with the expected result in the row. Only the TCP handshake and the close are sent; no
    application data. The script has no built-in targets and stops without a list. It does not accept
    address ranges or wildcards, refuses lists with more than 100 rows, and refuses the industrial
    protocol ports listed in reference/ot-protocol-ports.csv.

    Do not point the script at controllers, PLCs, RTUs, safety systems, field devices or other OT
    equipment. Some of them react badly to connections they do not expect. Test the boundary like this
    instead:
      - From the OT side, test towards IT and internet targets: for example the office web proxy, a file
        server or mail server in the office network, and an internet address on port 443. These should
        be blocked unless the design allows them.
      - From the IT side, test towards the jump hosts and historians in the OT DMZ: only the agreed
        ports should answer.
    Agree the list and the time of the test with the owner of the zone, and tell the SOC before you
    start: firewalls and sensors will log the attempts.

    The CSV list has these columns:
      Target    a host name or one IP address (no ranges, no wildcards)
      Port      a TCP port number, 1 to 65535
      Expected  Blocked or Allowed
      Purpose   optional: why the row is in the list
    Example of a list for a test from the OT side:
      Target,Port,Expected,Purpose
      proxy.example.com,8080,Blocked,OT hosts must not use the office proxy
      fs01.example.com,445,Blocked,No file shares from OT to IT
      198.51.100.10,443,Blocked,OT hosts must not reach the internet
      hist01.example.com,443,Allowed,Historian replication to the DMZ

    WHY IT MATTERS
    Firewall rules and zone drawings describe the design. Only a test from inside the zone shows what
    actually gets through. NSM ICT Security Principles ask that the most critical subnets are isolated
    (measure 2.2.4) and that data flows are controlled (principle 2.5). UK NCSC asks that obsolete OT
    products are treated as untrusted and protected by compensating controls. Isolation is the main
    compensating control for systems that cannot be updated, so it has to be tested, not assumed.

    HOW TO READ THE RESULT
    One row per line in the list. Observed is one of:
      Connected        the handshake completed: the path is open.
      TimedOut         no answer within -TimeoutMs, typical of a firewall that drops the traffic.
      Refused          a reset came back: either the target has no service on the port, or a firewall
                       rejects the connection.
      Unreachable      no route from this host.
      NameNotResolved  the host name did not resolve.
      Error            something else; see Detail.
    MatchesDesign is No when Blocked was expected and the connection was made, or when Allowed was
    expected and it was not. These rows are the findings. Yes means the result matches the design.
    Unclear means Refused when Blocked was expected, a name that did not resolve, or an error: find out
    where the answer came from before you count the path as blocked.

    WHAT TO DO NEXT
    1. Give every row with MatchesDesign No to the owner of the zone and agree a fix with a date: close
       the path in the firewall, or update the design if the path is needed and approved.
    2. Run the same list again after the fix and after every firewall change, and keep the output.
    3. Record the accepted paths in the zone and conduit documentation. This feeds the plan task "Review
       segmentation, administrative access and lateral movement risk".

.PARAMETER TargetPath
    CSV file with the columns Target, Port, Expected and, optionally, Purpose. Required.

.PARAMETER AcknowledgeAuthorisation
    Required. Confirms that you are authorised to make these connections from this host, that the owner
    of the zone has agreed to the test, and that no target is a controller or a field device.

.PARAMETER TimeoutMs
    How long to wait for each connection, in milliseconds. Default 3000. Allowed 100 to 30000.

.PARAMETER DelayMs
    Pause between two connections, in milliseconds. Default 500. Allowed 0 to 60000.

.PARAMETER OutputPath
    Optional. Writes the result to this CSV file as well.

.EXAMPLE
    .\Test-ZoneBoundary.ps1 -TargetPath .\ot-to-it.csv -AcknowledgeAuthorisation -OutputPath .\out\ot-to-it-result.csv

    Runs the agreed list from a host inside the OT zone and saves the result.

.EXAMPLE
    .\Test-ZoneBoundary.ps1 -TargetPath .\it-to-dmz.csv -AcknowledgeAuthorisation | Where-Object MatchesDesign -ne 'Yes'

    Runs the list from the IT side towards the jump hosts and historians and shows only the rows that
    need attention.

.OUTPUTS
    PSCustomObject per row with Source, Target, Port, Purpose, Expected, Observed, MatchesDesign,
    Detail, ElapsedMs, LocalAddress and TestedAtUtc.

.NOTES
    ID          : OTL-PS-04
    Category    : 10-ot-and-disconnected
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-07)
    Requires    : Windows PowerShell 3.0 or later, or PowerShell 7. No modules and no administrator
                  rights.
    Changes     : None. Read-only. Writes a CSV file only when -OutputPath is given.
    Network     : One TCP connection attempt per row in -TargetPath, only to the listed target and port,
                  closed at once without application data. Host names are resolved through the normal
                  name resolution of the host, which can send DNS queries.
    Maps to     : Plan: review-boundaries | Scorecard: Ownership and visibility |
                  NIST CSF 2.0: PR.IR-01, ID.IM-01 | NSM: 2.2.4, 2.5
    Limitations : TCP only: UDP paths such as DNS, NTP and industrial protocols over UDP are not tested.
                  The result is the path from this host at this moment, not from other hosts in the zone.
                  Refused cannot tell a closed port from a firewall that rejects. Proxies, address
                  translation and intrusion prevention can make a path look open or closed. Industrial
                  protocol ports are refused by design: test those paths in the firewall rule set with the
                  owner of the zone.
    Validation  : static-checked 2026-12-07. Run on PowerShell 7.6 on macOS against 127.0.0.1 and
                  localhost only: refusal without a list, without -AcknowledgeAuthorisation and with
                  invalid or too many rows; an open port and a closed port, each with both expected
                  results. The TimedOut result was not exercised. Not run on Windows by the maintainers.

.LINK
    https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles

.LINK
    https://www.ncsc.gov.uk/collection/operational-technology/secure-connectivity/principle-1

.LINK
    https://learn.microsoft.com/dotnet/api/system.net.sockets.tcpclient.beginconnect

.LINK
    https://learn.microsoft.com/dotnet/api/system.net.sockets.tcpclient.endconnect

.LINK
    https://learn.microsoft.com/dotnet/api/system.net.sockets.socketexception.socketerrorcode

.LINK
    https://learn.microsoft.com/dotnet/api/system.net.sockets.socketerror
#>
[CmdletBinding()]
param(
    [string]$TargetPath,

    [switch]$AcknowledgeAuthorisation,

    [ValidateRange(100, 30000)]
    [int]$TimeoutMs = 3000,

    [ValidateRange(0, 60000)]
    [int]$DelayMs = 500,

    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $TargetPath) {
    throw 'TargetPath is required. The script has no built-in targets: write a CSV list with Target, Port, Expected and Purpose, agreed with the owner of the zone.'
}
if (-not $AcknowledgeAuthorisation) {
    throw 'Add -AcknowledgeAuthorisation to confirm that you are authorised to make these connections, that the owner of the zone has agreed, and that no target is a controller or field device.'
}
if (-not (Test-Path -LiteralPath $TargetPath -PathType Leaf)) {
    throw ('TargetPath "{0}" does not exist.' -f $TargetPath)
}

$maxRows = 100
# IANA-registered industrial protocol ports, the same list as reference/ot-protocol-ports.csv.
$industrialPorts = @(102, 502, 802, 1089, 1090, 1091, 2222, 2404, 4840, 4843, 5094, 19998, 19999, 20000, 34962, 34963, 34964, 34980, 44818, 47808)

# Read and check the whole list before any connection is made.
$list = @(Import-Csv -LiteralPath $TargetPath)
if ($list.Count -eq 0) {
    throw 'The target list is empty.'
}
if ($list.Count -gt $maxRows) {
    throw ('The target list has {0} rows. The limit is {1}: this is a boundary test, not a scan.' -f $list.Count, $maxRows)
}
$columns = @($list[0].PSObject.Properties | ForEach-Object { $_.Name })
foreach ($required in @('Target', 'Port', 'Expected')) {
    if ($columns -notcontains $required) {
        throw ('The target list has no column "{0}". Expected columns: Target, Port, Expected, Purpose.' -f $required)
    }
}

$problems = New-Object -TypeName System.Collections.Generic.List[string]
$tests = New-Object -TypeName System.Collections.Generic.List[object]
$lineNumber = 1
foreach ($row in $list) {
    $lineNumber++
    $target = ([string]$row.Target).Trim()
    $portText = ([string]$row.Port).Trim()
    $expectedText = ([string]$row.Expected).Trim()
    $purpose = ''
    if ($columns -contains 'Purpose') { $purpose = ([string]$row.Purpose).Trim() }

    $port = 0
    $valid = $true
    if (-not $target -or $target -notmatch '^[A-Za-z0-9._:\-]+$') {
        $problems.Add(('Line {0}: Target "{1}" is not one host name or IP address. Ranges, lists and wildcards are not accepted.' -f $lineNumber, $target))
        $valid = $false
    }
    if (-not [int]::TryParse($portText, [ref]$port) -or $port -lt 1 -or $port -gt 65535) {
        $problems.Add(('Line {0}: Port "{1}" is not a number from 1 to 65535.' -f $lineNumber, $portText))
        $valid = $false
    }
    elseif ($industrialPorts -contains $port) {
        $problems.Add(('Line {0}: port {1} is an industrial protocol port. The script does not connect to industrial protocol ports.' -f $lineNumber, $port))
        $valid = $false
    }
    $expected = ''
    if ($expectedText -eq 'Blocked') { $expected = 'Blocked' }
    elseif ($expectedText -eq 'Allowed') { $expected = 'Allowed' }
    else {
        $problems.Add(('Line {0}: Expected "{1}" must be Blocked or Allowed.' -f $lineNumber, $expectedText))
        $valid = $false
    }
    if ($valid) {
        $tests.Add([pscustomobject]@{ Line = $lineNumber; Target = $target; Port = $port; Expected = $expected; Purpose = $purpose })
    }
}
if ($problems.Count -gt 0) {
    throw ('The target list has problems, so nothing was tested:' + [System.Environment]::NewLine + ($problems -join [System.Environment]::NewLine))
}

function Test-TcpPath {
    # One TCP handshake with a timeout, closed at once. No data is sent.
    param([string]$Target, [int]$Port, [int]$Timeout)
    $observed = 'Error'
    $detail = ''
    $localAddress = ''
    $started = [datetime]::UtcNow
    $client = New-Object -TypeName System.Net.Sockets.TcpClient
    try {
        $pending = $client.BeginConnect($Target, $Port, $null, $null)
        if ($pending.AsyncWaitHandle.WaitOne($Timeout)) {
            $client.EndConnect($pending)
            $observed = 'Connected'
            $localAddress = [string]$client.Client.LocalEndPoint
        }
        else {
            $observed = 'TimedOut'
            $detail = ('No answer within {0} ms' -f $Timeout)
        }
    }
    catch {
        $detail = ($_.Exception.Message -replace '\s+', ' ').Trim()
        $exception = $_.Exception
        while ($null -ne $exception) {
            if ($exception -is [System.Net.Sockets.SocketException]) {
                $code = [string]$exception.SocketErrorCode
                $detail = $code
                switch ($code) {
                    'ConnectionRefused' { $observed = 'Refused' }
                    'ConnectionReset' { $observed = 'Refused' }
                    'TimedOut' { $observed = 'TimedOut' }
                    'HostUnreachable' { $observed = 'Unreachable' }
                    'NetworkUnreachable' { $observed = 'Unreachable' }
                    'HostNotFound' { $observed = 'NameNotResolved' }
                    'NoData' { $observed = 'NameNotResolved' }
                    'TryAgain' { $observed = 'NameNotResolved' }
                    default { $observed = 'Error' }
                }
                break
            }
            $exception = $exception.InnerException
        }
    }
    finally {
        $client.Close()
    }
    [pscustomobject]@{
        Observed     = $observed
        Detail       = $detail
        ElapsedMs    = [int]([datetime]::UtcNow - $started).TotalMilliseconds
        LocalAddress = $localAddress
    }
}

$source = [System.Environment]::MachineName
$first = $true
$results = foreach ($test in $tests) {
    if (-not $first -and $DelayMs -gt 0) { Start-Sleep -Milliseconds $DelayMs }
    $first = $false
    Write-Verbose ('Line {0}: {1} port {2}, expected {3}' -f $test.Line, $test.Target, $test.Port, $test.Expected)
    try {
        $outcome = Test-TcpPath -Target $test.Target -Port $test.Port -Timeout $TimeoutMs
    }
    catch {
        $outcome = [pscustomobject]@{ Observed = 'Error'; Detail = $_.Exception.Message; ElapsedMs = 0; LocalAddress = '' }
    }

    $verdict = 'Unclear'
    if ($test.Expected -eq 'Blocked') {
        if ($outcome.Observed -eq 'Connected') { $verdict = 'No' }
        elseif ($outcome.Observed -eq 'TimedOut' -or $outcome.Observed -eq 'Unreachable') { $verdict = 'Yes' }
    }
    else {
        if ($outcome.Observed -eq 'Connected') { $verdict = 'Yes' }
        elseif ($outcome.Observed -eq 'TimedOut' -or $outcome.Observed -eq 'Refused' -or $outcome.Observed -eq 'Unreachable') { $verdict = 'No' }
    }

    [pscustomobject]@{
        Source        = $source
        Target        = $test.Target
        Port          = $test.Port
        Purpose       = $test.Purpose
        Expected      = $test.Expected
        Observed      = $outcome.Observed
        MatchesDesign = $verdict
        Detail        = $outcome.Detail
        ElapsedMs     = $outcome.ElapsedMs
        LocalAddress  = $outcome.LocalAddress
        TestedAtUtc   = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
}

if ($OutputPath) {
    @($results) | Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8
    Write-Verbose ('Result written to {0}' -f $OutputPath)
}

$results
