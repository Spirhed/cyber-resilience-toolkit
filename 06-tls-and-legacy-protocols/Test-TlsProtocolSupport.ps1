#Requires -Version 5.1

<#
.SYNOPSIS
    Tests which TLS protocol versions (1.0, 1.1, 1.2 and 1.3) each endpoint accepts, with one
    handshake per version.

.DESCRIPTION
    For each target the script opens one TLS handshake per protocol version, offering only that
    version, and records whether the endpoint accepted it. It closes each connection after the
    handshake and sends no application data. The result shows endpoints that still accept TLS 1.0 or
    1.1, endpoints that cannot do TLS 1.2 or later, and endpoints without TLS 1.3.

    WHY IT MATTERS
    Microsoft's Schannel protocol table lists TLS 1.0 and 1.1 as enabled by default on Windows up to
    Windows 11 24H2 and Windows Server 2025, while another Microsoft page says they are disabled by
    default in Windows Server 2025. Appliances and other platforms have their own defaults. Only a
    test of the endpoint shows what it accepts. The IETF deprecated TLS 1.0 and 1.1 in RFC 8996
    (2021). TLS 1.3 is the version that post-quantum hybrid key exchange builds on, so an endpoint
    without it cannot use post-quantum key exchange in TLS. NSM and NIST asked organisations in
    December 2026 to speed up the move to post-quantum cryptography. NSM ICT Security Principles
    2.7.2 asks for encryption with recommended algorithms and key lengths in every service that
    offers it.

    HOW TO READ THE RESULT
    One row per endpoint. The columns Tls10, Tls11, Tls12 and Tls13 hold:
      Accepted       The handshake with only this version succeeded.
      NotNegotiated  The handshake failed. Usually the endpoint refused the version, but this
                     computer may also have refused to offer it. Details holds the error.
      NotTested      This computer cannot offer the version: the PowerShell version cannot
                     request it, or the operating system reports that it does not support it.
      NoConnection   No TCP connection was made. Error holds the reason.
    Highest is the newest version that was accepted. CipherSuite is the suite negotiated with that
    version. Findings is a semicolon-separated list:
      TLS10_ACCEPTED                  The endpoint accepts TLS 1.0.
      TLS11_ACCEPTED                  The endpoint accepts TLS 1.1.
      NO_TLS12_OR_LATER               The endpoint refused both TLS 1.2 and TLS 1.3.
      TLS12_REFUSED_TLS13_NOT_TESTED  The endpoint refused TLS 1.2 and this computer could not test
                                      TLS 1.3. The endpoint accepts only TLS 1.3, or nothing newer
                                      than TLS 1.1. Test again from a computer that supports TLS 1.3.
      NO_TLS13                        Informational: TLS 1.3 was tested and not accepted.

    WHAT TO DO NEXT
    1. For TLS10_ACCEPTED and TLS11_ACCEPTED, find the owner and the clients that still need the old
       version. On Windows servers, Get-SchannelConfiguration.ps1 shows whether the versions are
       disabled in Schannel or left at the default.
    2. Disable TLS 1.0 and 1.1 in a test first. Old clients, embedded devices and applications built
       on old frameworks are the usual reasons a change has to be rolled back.
    3. For NO_TLS12_OR_LATER, treat the endpoint as a platform that needs replacement or a
       compensating control such as a TLS-terminating proxy.
    4. Keep the CSV as evidence for the plan tasks map-exposure and inventory-cryptography (see
       docs/plan-mapping.md), and run the script again after each change.

    Some OT and embedded devices handle unexpected connections badly. Test them only with the
    owner's consent and in an agreed time window.

.PARAMETER Target
    One or more endpoints as host, host:port or [IPv6 address]:port. The default port is 443.

.PARAMETER ServerName
    The name to send as Server Name Indication. Default: the host part of each target.

.PARAMETER TimeoutSeconds
    Time allowed for each TCP connection and handshake. Default 10.

.PARAMETER DelayMilliseconds
    Pause between handshakes to the same endpoint. Default 200.

.PARAMETER AcknowledgeAuthorisation
    Confirms that you are authorised to connect to the targets. The script stops without it.

.PARAMETER OutputPath
    Optional path to a CSV file. The objects are also written to the pipeline.

.EXAMPLE
    .\Test-TlsProtocolSupport.ps1 -Target www.example.com, legacy.example.no:8443 -AcknowledgeAuthorisation | Format-Table Target, Tls10, Tls11, Tls12, Tls13, Findings

    Tests two endpoints and shows which versions each accepts.

.EXAMPLE
    .\Test-TlsProtocolSupport.ps1 -Target (Get-Content .\endpoints.txt) -AcknowledgeAuthorisation -OutputPath .\out\tls-versions.csv

    Tests every endpoint in a file and saves the result as CSV.

.OUTPUTS
    PSCustomObject with Target, HostName, Port, Address, ServerName, Tls10, Tls11, Tls12, Tls13,
    Highest, CipherSuite, Findings, Details, Error.

.NOTES
    ID          : TLS-PS-01
    Category    : 06-tls-and-legacy-protocols
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-07)
    Requires    : Windows PowerShell 5.1 or PowerShell 7. No elevation. Network access to the targets.
    Changes     : None. Read-only. Each connection is closed after the handshake.
    Network     : Up to four TCP connections and TLS handshakes per target, one per protocol version.
    Maps to     : Plan: map-exposure, inventory-cryptography | Scorecard: Cryptographic visibility |
                  NIST CSF 2.0: PR.DS-02, PR.PS-01 | NSM: 2.7.2, 2.7.4
    Limitations : The test uses this computer's TLS stack. If this computer does not offer a version,
                  for example TLS 1.0 on a hardened client or TLS 1.3 on Windows Server 2019, the
                  result for that version says NotNegotiated even if the endpoint supports it. Run it
                  from a computer whose own TLS settings you know, and read Details. Windows supports
                  TLS 1.3 only from Windows Server 2022 and Windows 11. In the maintainers' test,
                  PowerShell 7 on macOS reported TLS 1.3 as not supported, so the TLS 1.3 column
                  says NotTested there. SSL 2.0 and 3.0 are not tested. The script does not list every
                  cipher suite the endpoint accepts; for that, use a dedicated scanner such as the
                  nmap script ssl-enum-ciphers or testssl.sh from an authorised host. Some services
                  enforce the minimum TLS version after the handshake. Microsoft documents this for
                  Azure Storage: a protocol-level test such as this one can report older versions as
                  accepted, although requests that use them fail. For Azure resources, also check the
                  configured minimum with TLS-ARG-01.
    Validation  : run-verified 2026-12-07, PowerShell 7 on macOS, against local OpenSSL test servers
                  limited to different protocol versions. TLS 1.0, 1.1 and 1.2 results verified.
                  TLS 1.3 detection not verified, see Limitations. Not run on Windows by the
                  maintainers.

.LINK
    https://learn.microsoft.com/windows/win32/secauthn/protocols-in-tls-ssl--schannel-ssp-

.LINK
    https://learn.microsoft.com/windows/win32/secauthn/tls-10-11-deprecation-in-windows

.LINK
    https://learn.microsoft.com/azure/storage/common/transport-layer-security-configure-minimum-version

.LINK
    https://learn.microsoft.com/dotnet/api/system.net.security.sslstream.authenticateasclient

.LINK
    https://nsm.no/aktuelt/nsm-anbefaler-en-rask-overgang-til-kvantesikker-kryptografi
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string[]]$Target,

    [string]$ServerName,

    [ValidateRange(1, 120)]
    [int]$TimeoutSeconds = 10,

    [ValidateRange(0, 10000)]
    [int]$DelayMilliseconds = 200,

    [switch]$AcknowledgeAuthorisation,

    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $AcknowledgeAuthorisation) {
    throw 'This script connects to the targets over the network. Run it only against systems you are authorised to test, and add -AcknowledgeAuthorisation to confirm.'
}

function ConvertTo-Endpoint {
    param([string]$Value)

    $match = [regex]::Match($Value.Trim(), '^(?<host>\[[0-9A-Fa-f:.%]+\]|[^:\[\]\s]+)(:(?<port>\d{1,5}))?$')
    if (-not $match.Success) {
        throw ('"{0}" is not a valid target. Use host, host:port or [IPv6 address]:port.' -f $Value)
    }
    $port = 443
    if ($match.Groups['port'].Success) { $port = [int]$match.Groups['port'].Value }
    if ($port -lt 1 -or $port -gt 65535) { throw ('"{0}" has a port outside 1-65535.' -f $Value) }
    [pscustomobject]@{
        HostName = $match.Groups['host'].Value.Trim('[', ']')
        Port     = $port
    }
}

function Get-InnermostMessage {
    param([System.Exception]$Exception)

    # TLS errors are wrapped two or three levels deep. The innermost message names the cause.
    while ($null -ne $Exception.InnerException) { $Exception = $Exception.InnerException }
    $Exception.Message
}

function Resolve-EndpointAddress {
    param([string]$HostName)

    $address = $null
    if ([System.Net.IPAddress]::TryParse($HostName, [ref]$address)) { return $address }
    $resolved = @([System.Net.Dns]::GetHostAddresses($HostName))
    $ordered = @($resolved | Sort-Object -Property { if ($_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { 0 } else { 1 } })
    if ($ordered.Count -eq 0) { throw ('No address found for {0}.' -f $HostName) }
    $ordered[0]
}

function Test-ProtocolVersion {
    param(
        [System.Net.IPAddress]$Address,
        [int]$Port,
        [string]$Sni,
        [System.Security.Authentication.SslProtocols]$Protocol,
        [int]$TimeoutMilliseconds
    )

    # Accept any certificate: this test is about protocol versions, not trust.
    $callback = [System.Net.Security.RemoteCertificateValidationCallback] { $true }
    $client = New-Object -TypeName System.Net.Sockets.TcpClient -ArgumentList $Address.AddressFamily
    try {
        $client.ReceiveTimeout = $TimeoutMilliseconds
        $client.SendTimeout = $TimeoutMilliseconds
        $connect = $client.BeginConnect($Address, $Port, $null, $null)
        $connected = $connect.AsyncWaitHandle.WaitOne($TimeoutMilliseconds)
        if ($connected) {
            try { $client.EndConnect($connect) } catch { $connected = $false }
        }
        if (-not $connected) {
            return [pscustomobject]@{ Result = 'NoConnection'; CipherSuite = ''; Detail = ('No TCP connection to {0} port {1}.' -f $Address, $Port) }
        }

        $ssl = New-Object -TypeName System.Net.Security.SslStream -ArgumentList $client.GetStream(), $false, $callback
        try {
            $ssl.AuthenticateAsClient($Sni, $null, $Protocol, $false)
            $cipherSuite = ''
            try {
                if ($ssl.PSObject.Properties['NegotiatedCipherSuite']) {
                    $cipherSuite = [string]$ssl.NegotiatedCipherSuite
                }
                else {
                    $cipherSuite = '{0} {1}-bit, {2}, {3}' -f $ssl.CipherAlgorithm, $ssl.CipherStrength, $ssl.HashAlgorithm, $ssl.KeyExchangeAlgorithm
                }
            }
            catch {
                Write-Verbose ('Cipher suite not available: {0}' -f $_.Exception.Message)
            }
            [pscustomobject]@{ Result = 'Accepted'; CipherSuite = $cipherSuite; Detail = ('Negotiated {0}' -f $ssl.SslProtocol) }
        }
        catch {
            # NotSupportedException (and PlatformNotSupportedException) means this computer cannot offer
            # the version at all. That says nothing about the endpoint, so it is reported as NotTested.
            $clientCannotOffer = $false
            $cause = $_.Exception
            while ($null -ne $cause) {
                if ($cause -is [System.NotSupportedException]) { $clientCannotOffer = $true }
                $cause = $cause.InnerException
            }
            $message = Get-InnermostMessage -Exception $_.Exception
            if ($clientCannotOffer) {
                [pscustomobject]@{ Result = 'NotTested'; CipherSuite = ''; Detail = ('this computer cannot offer the version: ' + $message) }
            }
            else {
                [pscustomobject]@{ Result = 'NotNegotiated'; CipherSuite = ''; Detail = $message }
            }
        }
        finally {
            $ssl.Dispose()
        }
    }
    finally {
        $client.Close()
    }
}

# Column name and SslProtocols member name for each version, oldest first.
$versions = @(
    @{ Column = 'Tls10'; Member = 'Tls'; Label = 'TLS 1.0' },
    @{ Column = 'Tls11'; Member = 'Tls11'; Label = 'TLS 1.1' },
    @{ Column = 'Tls12'; Member = 'Tls12'; Label = 'TLS 1.2' },
    @{ Column = 'Tls13'; Member = 'Tls13'; Label = 'TLS 1.3' }
)
$knownMembers = [enum]::GetNames([System.Security.Authentication.SslProtocols])

$properties = @(
    'Target', 'HostName', 'Port', 'Address', 'ServerName', 'Tls10', 'Tls11', 'Tls12', 'Tls13', 'Highest',
    'CipherSuite', 'Findings', 'Details', 'Error'
)
$results = New-Object -TypeName System.Collections.Generic.List[object]

foreach ($item in $Target) {
    $row = [ordered]@{}
    foreach ($name in $properties) { $row[$name] = $null }
    $row['Target'] = $item

    try {
        $endpoint = ConvertTo-Endpoint -Value $item
        $sni = $endpoint.HostName
        if ($ServerName) { $sni = $ServerName }
        $row['HostName'] = $endpoint.HostName
        $row['Port'] = $endpoint.Port
        $row['ServerName'] = $sni
        $address = Resolve-EndpointAddress -HostName $endpoint.HostName
        $row['Address'] = $address.ToString()

        $details = @()
        $first = $true
        foreach ($version in $versions) {
            if ($knownMembers -notcontains $version.Member) {
                $row[$version.Column] = 'NotTested'
                $details += ('{0}: not available in this PowerShell version' -f $version.Label)
                continue
            }
            if (-not $first -and $DelayMilliseconds -gt 0) { Start-Sleep -Milliseconds $DelayMilliseconds }
            $first = $false
            Write-Verbose ('Testing {0} on {1} port {2}' -f $version.Label, $address, $endpoint.Port)
            $protocol = [System.Security.Authentication.SslProtocols]$version.Member
            $outcome = Test-ProtocolVersion -Address $address -Port $endpoint.Port -Sni $sni -Protocol $protocol -TimeoutMilliseconds ($TimeoutSeconds * 1000)
            $row[$version.Column] = $outcome.Result
            $details += ('{0}: {1}' -f $version.Label, $outcome.Detail)
            if ($outcome.Result -eq 'Accepted') {
                $row['Highest'] = $version.Label
                $row['CipherSuite'] = $outcome.CipherSuite
            }
        }
        $row['Details'] = ($details -join ' | ')

        $tested = @($versions | ForEach-Object { $row[$_.Column] } | Where-Object { $_ -in @('Accepted', 'NotNegotiated') })
        if ($tested.Count -eq 0) {
            $row['Error'] = 'No handshake could be attempted. See Details.'
        }
        else {
            $findings = @()
            if ($row['Tls10'] -eq 'Accepted') { $findings += 'TLS10_ACCEPTED' }
            if ($row['Tls11'] -eq 'Accepted') { $findings += 'TLS11_ACCEPTED' }
            if ($row['Tls12'] -eq 'NotNegotiated' -and $row['Tls13'] -eq 'NotNegotiated') { $findings += 'NO_TLS12_OR_LATER' }
            if ($row['Tls12'] -eq 'NotNegotiated' -and $row['Tls13'] -eq 'NotTested') { $findings += 'TLS12_REFUSED_TLS13_NOT_TESTED' }
            if ($row['Tls13'] -eq 'NotNegotiated') { $findings += 'NO_TLS13' }
            $row['Findings'] = ($findings -join ';')
        }
    }
    catch {
        $message = Get-InnermostMessage -Exception $_.Exception
        Write-Warning ('{0}: {1}' -f $item, $message)
        $row['Error'] = $message
    }
    $results.Add([pscustomobject]$row)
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
