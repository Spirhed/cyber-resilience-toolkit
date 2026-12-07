#Requires -Version 5.1

<#
.SYNOPSIS
    Connects to TLS endpoints and reports the certificate chain each one presents: expiry, lifetime,
    key type and size, curve, signature hash, trust, name match, protocol, cipher suite and findings.

.DESCRIPTION
    Opens one TLS connection to each target (host or host:port), reads the certificate chain and
    closes the connection after the handshake. No application data is sent. For each endpoint the
    script reports the leaf certificate, the CA certificates in the chain, the protocol version and
    cipher suite that were negotiated, and findings that point to work.

    WHY IT MATTERS
    A certificate store tells you what is installed on a server you can log on to. A connection tells
    you what clients actually receive, including load balancers, appliances, OT gateways and cloud
    services. Three dated changes make this urgent:
      - Public TLS certificates issued from 15 March 2026 may live at most 200 days, from
        15 March 2027 at most 100 days and from 15 March 2029 at most 47 days (CA/Browser Forum
        Baseline Requirements, section 6.3.2). Renewal by hand no longer scales.
      - Chrome intends to stop trusting CA keys that use ECDSA P-256 from 15 March 2027.
        Certificates that chain to such a CA need replacing before then.
      - NSM and NIST both asked organisations on 3 December 2026 to speed up the move to
        post-quantum cryptography. NSM's first steps are to assess the risk and to map systems and
        the use of cryptography. Every endpoint you scan is one line in that map.

    HOW TO READ THE RESULT
    By default one row per endpoint. With -ExpandChain one row per certificate in the chain, with
    the endpoint findings repeated on each row. Findings is a semicolon-separated list:
      EXPIRED                       The leaf certificate has expired.
      EXPIRES_SOON                  The leaf expires within -ExpiryWarningDays.
      NOT_YET_VALID                 The leaf is not valid yet.
      NAME_MISMATCH                 The name you connected to is not in the certificate.
      CHAIN_NOT_TRUSTED             This computer could not build a trusted chain. ChainStatus says
                                    why, for example UntrustedRoot or PartialChain.
      SELF_SIGNED_LEAF              The endpoint presents a self-signed certificate.
      RSA_KEY_UNDER_2048            A certificate in the chain has an RSA key shorter than 2048 bits.
      WEAK_SIGNATURE_HASH           A certificate in the chain, other than a self-signed root, is
                                    signed with SHA-1, MD5 or MD2.
      P256_CA_IN_CHAIN              A CA certificate in the chain has an ECDSA P-256 key. If the CA is
                                    publicly trusted, replace the certificate before 15 March 2027.
      P256_LEAF_KEY                 The leaf has an ECDSA P-256 key. Chrome encourages moving server
                                    keys away from P-256. Plan it; there is no announced deadline.
      LIFETIME_OVER_PUBLIC_MAXIMUM  The leaf lives longer than a publicly trusted CA may issue for its
                                    issue date (398, 200, 100 or 47 days). From a public CA this
                                    should not happen. From a private CA it shows where renewal is
                                    still long-lived and probably manual.
      NO_TLS12_OR_LATER             The connection used a protocol version older than TLS 1.2.
    LifetimeDays is counted the way the Baseline Requirements count it: from notBefore through
    notAfter inclusive, where any part of a day counts as a day. PublicMaximumDays is the maximum a
    public CA may issue for the leaf's issue date.

    WHAT TO DO NEXT
    1. Fix EXPIRED, EXPIRES_SOON, NAME_MISMATCH and CHAIN_NOT_TRUSTED on endpoints that are in use.
    2. Give every endpoint with a public certificate an owner and a renewal method. With 100-day
       certificates from March 2027, renewal has to be automated, for example with ACME.
    3. For P256_CA_IN_CHAIN, ask the CA or the supplier of the service for a chain without a P-256
       CA key and replace the certificate before 15 March 2027.
    4. Keep the CSV. It is evidence for the tasks "Map all internet-exposed infrastructure" and
       "Begin a cryptographic inventory" in the 90-day plan, and the baseline for the next run.

.PARAMETER Target
    One or more endpoints as host, host:port or [IPv6 address]:port. The default port is 443.

.PARAMETER ServerName
    The name to send as Server Name Indication and to check the certificate against. Default: the
    host part of each target. Use it when you connect to an IP address but want the certificate that
    the endpoint serves for a name.

.PARAMETER TimeoutSeconds
    Time allowed for the TCP connection and for the handshake, per target. Default 10.

.PARAMETER ExpiryWarningDays
    The leaf gets the finding EXPIRES_SOON when it expires within this many days. Default 30.

.PARAMETER ExpandChain
    Return one row per certificate in the chain instead of one row per endpoint.

.PARAMETER AcknowledgeAuthorisation
    Confirms that you are authorised to connect to the targets. The script stops without it.

.PARAMETER OutputPath
    Optional path to a CSV file. The objects are also written to the pipeline.

.EXAMPLE
    .\Get-TlsCertificateChain.ps1 -Target www.example.com, mail.example.com:443 -AcknowledgeAuthorisation

    Shows the leaf certificate, the chain and the findings for two endpoints.

.EXAMPLE
    .\Get-TlsCertificateChain.ps1 -Target (Get-Content .\endpoints.txt) -AcknowledgeAuthorisation -OutputPath .\out\tls-chain.csv

    Reads one endpoint per line from a file and saves the result as CSV.

.EXAMPLE
    .\Get-TlsCertificateChain.ps1 -Target 192.0.2.10:8443 -ServerName portal.example.no -ExpandChain -AcknowledgeAuthorisation | Format-Table Position, Subject, KeyAlgorithm, KeySize, Curve, NotAfter

    Connects to an address, asks for the certificate for portal.example.no and lists each
    certificate in the chain.

.OUTPUTS
    PSCustomObject. Per endpoint: Target, HostName, Port, Address, ServerName, Protocol, CipherSuite,
    Subject, Issuer, SubjectAlternativeName, NotBefore, NotAfter, DaysLeft, LifetimeDays,
    PublicMaximumDays, KeyAlgorithm, KeySize, Curve, SignatureAlgorithm, Thumbprint, ChainLength,
    ChainSubjects, ChainStatus, PolicyErrors, Findings, Error. With -ExpandChain the certificate
    columns describe each chain element, and Position, IsCA, SelfSigned and ElementStatus are added.

.NOTES
    ID          : CRT-PS-02
    Category    : 05-certificates
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-07)
    Requires    : Windows PowerShell 5.1 or PowerShell 7. No elevation. Network access to the targets.
    Changes     : None. Read-only. Each connection is closed after the handshake.
    Network     : One TCP connection and one TLS handshake per target. While it builds the chain, the
                  operating system may download missing CA certificates from the address given in the
                  certificate (Authority Information Access). Revocation is not checked.
    Maps to     : Plan: map-exposure, inventory-cryptography, plan-pqc | Scorecard: Cryptographic visibility |
                  NIST CSF 2.0: ID.AM-08, PR.DS-02 | NSM: 2.7.1, 2.7.2
    Limitations : The chain is the one this computer builds from what the server sent, its own trust
                  store and any CA certificates it downloads. It is not always the exact list the
                  server sent, so a server that leaves out an intermediate CA can look correct from a
                  Windows client. The script does not show the key exchange group, so it cannot tell
                  whether an endpoint offers a post-quantum hybrid group such as X25519MLKEM768; the
                  category README shows an OpenSSL command that can. It does not check revocation and
                  cannot tell whether a CA is publicly trusted. The P-256 rule in Chrome concerns CAs
                  that Chrome trusts by default. When a name resolves to both IPv4 and IPv6, the first
                  IPv4 address is used. The handshake uses this computer's TLS settings: an endpoint
                  that accepts only versions this computer has disabled gives an error row. Windows
                  PowerShell 5.1 offers TLS 1.0 to 1.2, so it never negotiates TLS 1.3. In the
                  maintainers' test, PowerShell 7 on macOS could not connect to a server that
                  accepted only TLS 1.3.
    Validation  : run-verified 2026-12-07, PowerShell 7 on macOS, against local OpenSSL test servers
                  with generated certificates. Not run on Windows by the maintainers.

.LINK
    https://github.com/cabforum/servercert/blob/main/docs/BR.md

.LINK
    https://blog.google/security/keeping-https-connections-safe-in-chrome/

.LINK
    https://nsm.no/aktuelt/nsm-anbefaler-en-rask-overgang-til-kvantesikker-kryptografi

.LINK
    https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security

.LINK
    https://learn.microsoft.com/dotnet/api/system.net.security.sslstream
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string[]]$Target,

    [string]$ServerName,

    [ValidateRange(1, 120)]
    [int]$TimeoutSeconds = 10,

    [ValidateRange(1, 3650)]
    [int]$ExpiryWarningDays = 30,

    [switch]$ExpandChain,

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

function Invoke-TlsHandshake {
    param(
        [string]$HostName,
        [int]$Port,
        [string]$Sni,
        [int]$TimeoutMilliseconds
    )

    # Resolve the name ourselves so that IPv4 and IPv6 behave the same on every PowerShell version.
    $address = $null
    if (-not [System.Net.IPAddress]::TryParse($HostName, [ref]$address)) {
        $resolved = @([System.Net.Dns]::GetHostAddresses($HostName))
        $ordered = @($resolved | Sort-Object -Property { if ($_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { 0 } else { 1 } })
        if ($ordered.Count -eq 0) { throw ('No address found for {0}.' -f $HostName) }
        $address = $ordered[0]
    }

    # The validation callback copies the chain that the client built, then accepts the certificate so
    # that untrusted and expired chains can be reported instead of failing the handshake.
    $captured = @{
        Elements     = New-Object -TypeName System.Collections.Generic.List[object]
        PolicyErrors = ''
        ChainStatus  = ''
    }
    $validation = {
        # Arguments from SslStream: sender, certificate, chain, policy errors.
        $presented = $args[1]
        $builtChain = $args[2]
        $captured.PolicyErrors = [string]$args[3]
        if ($null -ne $builtChain) {
            foreach ($element in $builtChain.ChainElements) {
                $status = @($element.ChainElementStatus | ForEach-Object { $_.Status.ToString() }) -join ','
                $captured.Elements.Add([pscustomobject]@{ RawData = $element.Certificate.RawData; Status = $status })
            }
            $captured.ChainStatus = @($builtChain.ChainStatus | ForEach-Object { $_.Status.ToString() }) -join ','
        }
        if ($captured.Elements.Count -eq 0 -and $null -ne $presented) {
            $captured.Elements.Add([pscustomobject]@{ RawData = $presented.GetRawCertData(); Status = '' })
        }
        $true
    }.GetNewClosure()
    $callback = [System.Net.Security.RemoteCertificateValidationCallback]$validation

    $client = New-Object -TypeName System.Net.Sockets.TcpClient -ArgumentList $address.AddressFamily
    try {
        $client.ReceiveTimeout = $TimeoutMilliseconds
        $client.SendTimeout = $TimeoutMilliseconds
        $connect = $client.BeginConnect($address, $Port, $null, $null)
        if (-not $connect.AsyncWaitHandle.WaitOne($TimeoutMilliseconds)) {
            throw ('No TCP connection to {0} port {1} within {2} ms.' -f $address, $Port, $TimeoutMilliseconds)
        }
        $client.EndConnect($connect)

        $ssl = New-Object -TypeName System.Net.Security.SslStream -ArgumentList $client.GetStream(), $false, $callback
        try {
            if ($PSVersionTable.PSEdition -eq 'Desktop') {
                # Windows PowerShell 5.1 runs on .NET Framework, where the default protocol versions depend
                # on the registry values SchUseStrongCrypto and SystemDefaultTlsVersions and may leave out
                # TLS 1.2. Offer TLS 1.0 to 1.2 explicitly so that endpoints that accept only TLS 1.2 can be read.
                $protocols = [System.Security.Authentication.SslProtocols]'Tls, Tls11, Tls12'
                $ssl.AuthenticateAsClient($Sni, $null, $protocols, $false)
            }
            else {
                # PowerShell 7: let the operating system choose the protocol versions.
                $ssl.AuthenticateAsClient($Sni)
            }
            $cipherSuite = ''
            try {
                if ($ssl.PSObject.Properties['NegotiatedCipherSuite']) {
                    $cipherSuite = [string]$ssl.NegotiatedCipherSuite
                }
                else {
                    # Windows PowerShell 5.1 (.NET Framework) has no NegotiatedCipherSuite property.
                    $cipherSuite = '{0} {1}-bit, {2}, {3}' -f $ssl.CipherAlgorithm, $ssl.CipherStrength, $ssl.HashAlgorithm, $ssl.KeyExchangeAlgorithm
                }
            }
            catch {
                Write-Verbose ('Cipher suite not available: {0}' -f $_.Exception.Message)
            }
            [pscustomobject]@{
                Address      = $address.ToString()
                Protocol     = [string]$ssl.SslProtocol
                CipherSuite  = $cipherSuite
                Elements     = $captured.Elements.ToArray()
                PolicyErrors = $captured.PolicyErrors
                ChainStatus  = $captured.ChainStatus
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

function ConvertTo-CertificateDetail {
    param([byte[]]$RawData)

    $certificate = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $RawData)
    # DER-encoded named curve parameters, as hex.
    $curveByParameters = @{
        '06082A8648CE3D030107' = @{ Name = 'P-256'; Size = 256 }
        '06052B81040022'       = @{ Name = 'P-384'; Size = 384 }
        '06052B81040023'       = @{ Name = 'P-521'; Size = 521 }
    }
    $keyAlgorithm = $certificate.PublicKey.Oid.FriendlyName
    if (-not $keyAlgorithm) { $keyAlgorithm = $certificate.PublicKey.Oid.Value }
    $keySize = $null
    $curve = ''
    switch ($certificate.PublicKey.Oid.Value) {
        '1.2.840.113549.1.1.1' {
            $keyAlgorithm = 'RSA'
            $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($certificate)
            if ($rsa) {
                $keySize = $rsa.KeySize
                $rsa.Dispose()
            }
        }
        '1.2.840.10045.2.1' {
            $keyAlgorithm = 'ECC'
            $parameters = ([System.BitConverter]::ToString($certificate.PublicKey.EncodedParameters.RawData)) -replace '-', ''
            if ($curveByParameters.ContainsKey($parameters)) {
                $curve = $curveByParameters[$parameters].Name
                $keySize = $curveByParameters[$parameters].Size
            }
            else {
                $curve = 'Other (parameters ' + $parameters + ')'
            }
        }
        '1.2.840.10040.4.1' { $keyAlgorithm = 'DSA' }
        default { }
    }

    $isCa = $false
    $ekuOids = @()
    $san = ''
    foreach ($extension in $certificate.Extensions) {
        if ($extension -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]) {
            $isCa = $extension.CertificateAuthority
        }
        elseif ($extension -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
            foreach ($usage in $extension.EnhancedKeyUsages) { $ekuOids += $usage.Value }
        }
        elseif ($extension.Oid.Value -eq '2.5.29.17') {
            $san = $extension.Format($false)
        }
    }

    # Baseline Requirements: the validity period runs from notBefore through notAfter inclusive, a day
    # is 86,400 seconds and any part of a day counts as an additional day.
    $notBeforeUtc = $certificate.NotBefore.ToUniversalTime()
    $notAfterUtc = $certificate.NotAfter.ToUniversalTime()
    $lifetimeDays = [int][math]::Ceiling((($notAfterUtc - $notBeforeUtc).TotalSeconds + 1) / 86400)

    [pscustomobject]@{
        Subject                = $certificate.Subject
        Issuer                 = $certificate.Issuer
        SubjectAlternativeName = $san
        NotBefore              = $certificate.NotBefore
        NotAfter               = $certificate.NotAfter
        NotBeforeUtc           = $notBeforeUtc
        NotAfterUtc            = $notAfterUtc
        LifetimeDays           = $lifetimeDays
        KeyAlgorithm           = $keyAlgorithm
        KeySize                = $keySize
        Curve                  = $curve
        SignatureAlgorithm     = $certificate.SignatureAlgorithm.FriendlyName
        SignatureAlgorithmOid  = $certificate.SignatureAlgorithm.Value
        Thumbprint             = $certificate.Thumbprint
        IsCA                   = $isCa
        SelfSigned             = ($certificate.Subject -eq $certificate.Issuer)
        EkuOids                = $ekuOids
    }
}

function Get-PublicMaximumDay {
    param([datetime]$NotBeforeUtc)

    # CA/Browser Forum Baseline Requirements section 6.3.2: maximum validity by issue date.
    if ($NotBeforeUtc -ge [datetime]'2029-03-15') { return 47 }
    if ($NotBeforeUtc -ge [datetime]'2027-03-15') { return 100 }
    if ($NotBeforeUtc -ge [datetime]'2026-03-15') { return 200 }
    398
}

$weakSignatureOids = @(
    '1.2.840.113549.1.1.5',  # sha1RSA
    '1.3.14.3.2.29',         # sha1RSA (OIW)
    '1.2.840.113549.1.1.4',  # md5RSA
    '1.2.840.113549.1.1.2',  # md2RSA
    '1.2.840.10045.4.1',     # sha1ECDSA
    '1.2.840.10040.4.3'      # sha1DSA
)

if ($ExpandChain) {
    $properties = @(
        'Target', 'HostName', 'Port', 'Address', 'ServerName', 'Protocol', 'CipherSuite', 'Position',
        'Subject', 'Issuer', 'SubjectAlternativeName', 'NotBefore', 'NotAfter', 'DaysLeft', 'LifetimeDays',
        'PublicMaximumDays', 'KeyAlgorithm', 'KeySize', 'Curve', 'SignatureAlgorithm', 'Thumbprint', 'IsCA',
        'SelfSigned', 'ElementStatus', 'ChainStatus', 'PolicyErrors', 'Findings', 'Error'
    )
}
else {
    $properties = @(
        'Target', 'HostName', 'Port', 'Address', 'ServerName', 'Protocol', 'CipherSuite', 'Subject', 'Issuer',
        'SubjectAlternativeName', 'NotBefore', 'NotAfter', 'DaysLeft', 'LifetimeDays', 'PublicMaximumDays',
        'KeyAlgorithm', 'KeySize', 'Curve', 'SignatureAlgorithm', 'Thumbprint', 'ChainLength', 'ChainSubjects',
        'ChainStatus', 'PolicyErrors', 'Findings', 'Error'
    )
}

$results = New-Object -TypeName System.Collections.Generic.List[object]
$now = (Get-Date).ToUniversalTime()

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
        Write-Verbose ('Connecting to {0} port {1}, server name {2}' -f $endpoint.HostName, $endpoint.Port, $sni)

        $handshake = Invoke-TlsHandshake -HostName $endpoint.HostName -Port $endpoint.Port -Sni $sni -TimeoutMilliseconds ($TimeoutSeconds * 1000)
        $row['Address'] = $handshake.Address
        $row['Protocol'] = $handshake.Protocol
        $row['CipherSuite'] = $handshake.CipherSuite
        $row['ChainStatus'] = $handshake.ChainStatus
        $row['PolicyErrors'] = $handshake.PolicyErrors

        $chain = @($handshake.Elements | ForEach-Object {
                $detail = ConvertTo-CertificateDetail -RawData $_.RawData
                $detail | Add-Member -NotePropertyName ElementStatus -NotePropertyValue $_.Status -PassThru
            })
        if ($chain.Count -eq 0) { throw 'The endpoint presented no certificate.' }
        $leaf = $chain[0]

        $daysLeft = [int][math]::Floor(($leaf.NotAfterUtc - $now).TotalDays)
        $publicMaximum = Get-PublicMaximumDay -NotBeforeUtc $leaf.NotBeforeUtc
        $isServerCertificate = ($leaf.EkuOids.Count -eq 0 -or $leaf.EkuOids -contains '1.3.6.1.5.5.7.3.1')

        $findings = @()
        if ($leaf.NotAfterUtc -lt $now) { $findings += 'EXPIRED' }
        elseif ($daysLeft -le $ExpiryWarningDays) { $findings += 'EXPIRES_SOON' }
        if ($leaf.NotBeforeUtc -gt $now) { $findings += 'NOT_YET_VALID' }
        if ($handshake.PolicyErrors -match 'RemoteCertificateNameMismatch') { $findings += 'NAME_MISMATCH' }
        if ($handshake.PolicyErrors -match 'RemoteCertificateChainErrors') { $findings += 'CHAIN_NOT_TRUSTED' }
        if ($leaf.SelfSigned) { $findings += 'SELF_SIGNED_LEAF' }
        if (@($chain | Where-Object { $_.KeyAlgorithm -eq 'RSA' -and $null -ne $_.KeySize -and $_.KeySize -lt 2048 }).Count -gt 0) {
            $findings += 'RSA_KEY_UNDER_2048'
        }
        if (@($chain | Where-Object { -not $_.SelfSigned -and $weakSignatureOids -contains $_.SignatureAlgorithmOid }).Count -gt 0) {
            $findings += 'WEAK_SIGNATURE_HASH'
        }
        if (@($chain | Where-Object { $_.IsCA -and $_.Curve -eq 'P-256' }).Count -gt 0) { $findings += 'P256_CA_IN_CHAIN' }
        if (-not $leaf.IsCA -and $leaf.Curve -eq 'P-256') { $findings += 'P256_LEAF_KEY' }
        if (-not $leaf.SelfSigned -and -not $leaf.IsCA -and $isServerCertificate -and $leaf.LifetimeDays -gt $publicMaximum) {
            $findings += 'LIFETIME_OVER_PUBLIC_MAXIMUM'
        }
        if ($handshake.Protocol -in @('Ssl2', 'Ssl3', 'Tls', 'Tls11')) { $findings += 'NO_TLS12_OR_LATER' }
        $row['Findings'] = ($findings -join ';')

        if ($ExpandChain) {
            for ($position = 0; $position -lt $chain.Count; $position++) {
                $element = $chain[$position]
                $elementRow = [ordered]@{}
                foreach ($name in $properties) { $elementRow[$name] = $row[$name] }
                $elementRow['Position'] = $position
                foreach ($name in @('Subject', 'Issuer', 'SubjectAlternativeName', 'NotBefore', 'NotAfter', 'LifetimeDays', 'KeyAlgorithm', 'KeySize', 'Curve', 'SignatureAlgorithm', 'Thumbprint', 'IsCA', 'SelfSigned', 'ElementStatus')) {
                    $elementRow[$name] = $element.$name
                }
                $elementRow['DaysLeft'] = [int][math]::Floor(($element.NotAfterUtc - $now).TotalDays)
                if ($position -eq 0) { $elementRow['PublicMaximumDays'] = $publicMaximum }
                $results.Add([pscustomobject]$elementRow)
            }
        }
        else {
            foreach ($name in @('Subject', 'Issuer', 'SubjectAlternativeName', 'NotBefore', 'NotAfter', 'LifetimeDays', 'KeyAlgorithm', 'KeySize', 'Curve', 'SignatureAlgorithm', 'Thumbprint')) {
                $row[$name] = $leaf.$name
            }
            $row['DaysLeft'] = $daysLeft
            $row['PublicMaximumDays'] = $publicMaximum
            $row['ChainLength'] = $chain.Count
            $row['ChainSubjects'] = (@($chain | ForEach-Object { $_.Subject }) -join ' | ')
            $results.Add([pscustomobject]$row)
        }
    }
    catch {
        # TLS errors are wrapped two or three levels deep. The innermost message names the cause.
        $exception = $_.Exception
        while ($null -ne $exception.InnerException) { $exception = $exception.InnerException }
        $message = $exception.Message
        Write-Warning ('{0}: {1}' -f $item, $message)
        $row['Error'] = $message
        $results.Add([pscustomobject]$row)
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
