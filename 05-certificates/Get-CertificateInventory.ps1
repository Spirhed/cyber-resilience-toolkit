#Requires -Version 5.1

<#
.SYNOPSIS
    Lists certificates in Windows certificate stores or in certificate files, with key type, key size,
    curve, signature algorithm, lifetime, expiry and a set of findings.

.DESCRIPTION
    Reads certificates from the LocalMachine certificate stores on the local computer or on remote
    computers (PowerShell remoting), or from exported certificate files (.cer, .crt, .pem, .der).
    For each certificate it reports who it was issued to and by, how long it lives, when it expires,
    which public key algorithm and size it uses, which elliptic curve (for ECC keys), and how it was
    signed. It then adds findings that point to work: expired, expiring, weak key, weak signature hash,
    CA certificate with an ECDSA P-256 key, server certificate that lives longer than a public CA may
    issue today.

    WHY IT MATTERS
    You cannot renew, replace or migrate certificates you do not know about. Three developments make the
    inventory urgent. Public TLS certificates issued from 15 March 2026 may live at most 200 days, from
    15 March 2027 at most 100 days and from 15 March 2029 at most 47 days (CA/Browser Forum Baseline
    Requirements, section 6.3.2), so renewal by hand no longer scales. Chrome intends to stop trusting
    CA keys that use ECDSA P-256 from 15 March 2027, so sites whose certificates chain to such a CA need
    a new certificate before that date. And NSM and NIST both asked organisations on 3 December 2026 to
    speed up the move to post-quantum cryptography. NSM's first steps are to assess the risk and to map
    systems and the use of cryptography. NSM ICT Security Principles 2.7.1 and 2.7.2 ask for a crypto
    strategy and for recommended algorithms and key lengths.

    HOW TO READ THE RESULT
    One row per certificate. Findings is a semicolon-separated list:
      EXPIRED                       NotAfter has passed.
      EXPIRES_SOON                  Expires within -ExpiryWarningDays.
      NOT_YET_VALID                 NotBefore is in the future.
      RSA_KEY_UNDER_2048            RSA key shorter than 2048 bits.
      WEAK_SIGNATURE_HASH           Signed with SHA-1, MD5 or MD2. Not reported for self-signed
                                    certificates, where the signature is not what trust rests on.
      P256_CA_KEY                   CA certificate with an ECDSA P-256 key. If the CA is publicly
                                    trusted, certificates that chain to it need replacing before
                                    15 March 2027.
      P256_LEAF_KEY                 End-entity certificate with a P-256 key. Chrome encourages moving
                                    server keys away from P-256. Plan it; it has no announced deadline.
      LIFETIME_OVER_PUBLIC_MAXIMUM  Server authentication certificate, not self-signed, that lives
                                    longer than a public CA may issue for its issue date (398, 200,
                                    100 or 47 days). From a public CA this should not happen. From a
                                    private CA it shows where renewal is still long-lived and
                                    probably manual.
      SELF_SIGNED_LEAF              Self-signed end-entity certificate.
    LifetimeDays is counted the way the Baseline Requirements count it: from NotBefore through
    NotAfter inclusive, where any part of a day counts as a day. PublicMaximumDays is filled in for
    server authentication certificates that are not CA certificates: the maximum a public CA may
    issue for the certificate's issue date.
    QuantumVulnerable is True for RSA, ECC and DSA keys. Today that is nearly every certificate. The
    value of the column is the count per owner and system when you plan the migration.

    WHAT TO DO NEXT
    1. Give every certificate with a private key an owner and a renewal method (automated or manual).
    2. Fix EXPIRED and EXPIRES_SOON on systems in use. Check bindings before removing anything.
    3. For P256_CA_KEY, find out whether the CA is publicly trusted. If it is, order replacement
       certificates from a CA that does not use P-256. If it is your own CA, record it for the
       PQC migration plan and ask your PKI vendor about their roadmap.
    4. Keep the CSV. It is evidence for the task "Begin a cryptographic inventory" in the 90-day plan,
       and the baseline for the next run.

.PARAMETER ComputerName
    One or more remote computers to read from, using PowerShell remoting (WinRM). When omitted, the
    local computer is read.

.PARAMETER StoreName
    The LocalMachine stores to read. Default: My, WebHosting and Remote Desktop, where server and
    service certificates live. Stores that do not exist are skipped.

.PARAMETER IncludeTrustStores
    Also read Root, CA (intermediate CAs) and AuthRoot. Use it to list the CA certificates the computer
    trusts, for example to find CA certificates with P-256 keys.

.PARAMETER CertificatePath
    One or more certificate files to analyse instead of stores. PEM files may hold several
    certificates. Use it for certificates exported from appliances, Linux servers and OT equipment.

.PARAMETER ExpiryWarningDays
    Certificates that expire within this many days get the finding EXPIRES_SOON. Default 90.

.PARAMETER OutputPath
    Optional path to a CSV file. The objects are also written to the pipeline.

.EXAMPLE
    .\Get-CertificateInventory.ps1 | Where-Object Findings | Format-Table Subject, NotAfter, KeyAlgorithm, KeySize, Curve, Findings

    Reads the server certificate stores on the local computer and shows the certificates with findings.

.EXAMPLE
    .\Get-CertificateInventory.ps1 -ComputerName web01.example.com, web02.example.com -OutputPath .\out\certificates.csv

    Reads two remote servers over PowerShell remoting and saves the inventory as CSV.

.EXAMPLE
    .\Get-CertificateInventory.ps1 -IncludeTrustStores | Where-Object { $_.Findings -match 'P256_CA_KEY' }

    Lists CA certificates with an ECDSA P-256 key in the local trust stores.

.EXAMPLE
    .\Get-CertificateInventory.ps1 -CertificatePath .\exported\plc-gateway.pem, .\exported\firewall.cer

    Analyses certificate files exported from equipment that cannot run the script.

.OUTPUTS
    PSCustomObject with ComputerName, Source, Subject, Issuer, Thumbprint, SerialNumber, NotBefore,
    NotAfter, DaysLeft, LifetimeDays, PublicMaximumDays, KeyAlgorithm, KeySize, Curve,
    SignatureAlgorithm, SignatureAlgorithmOid, IsCA, SelfSigned, HasPrivateKey, EnhancedKeyUsage,
    SubjectAlternativeName, QuantumVulnerable, Findings.

.NOTES
    ID          : CRT-PS-01
    Category    : 05-certificates
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-07)
    Requires    : Windows PowerShell 5.1 or PowerShell 7. Reading machine stores needs no elevation.
                  Remote computers need PowerShell remoting and local administrator rights.
    Changes     : None. Read-only. Stores are opened read-only and never created.
    Network     : Only when -ComputerName is used (WinRM to the named computers).
    Maps to     : Plan: inventory-cryptography, plan-pqc | Scorecard: Cryptographic visibility |
                  NIST CSF 2.0: ID.AM-08, PR.AA-01, PR.DS-02 | NSM: 2.7.1, 2.7.2
    Limitations : Reads Windows certificate stores and certificate files only. It does not find
                  certificates in Java key stores, application folders, hardware security modules or
                  appliances unless you export them and use -CertificatePath. It does not tell you
                  whether a certificate is in use: check bindings and services. It cannot tell whether
                  a CA is publicly trusted. The Chrome announcement concerns CAs trusted by default in
                  Chrome and does not say how privately installed roots are treated.
    Validation  : static-checked 2026-12-07. The -CertificatePath mode was run against generated test
                  certificates on PowerShell 7 on macOS. The store mode and -ComputerName were not run
                  on Windows by the maintainers.

.LINK
    https://github.com/cabforum/servercert/blob/main/docs/BR.md

.LINK
    https://blog.google/security/keeping-https-connections-safe-in-chrome/

.LINK
    https://nsm.no/aktuelt/nsm-anbefaler-en-rask-overgang-til-kvantesikker-kryptografi

.LINK
    https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security

.LINK
    https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509store
#>
[CmdletBinding(DefaultParameterSetName = 'Store')]
param(
    [Parameter(ParameterSetName = 'Store')]
    [string[]]$ComputerName,

    [Parameter(ParameterSetName = 'Store')]
    [string[]]$StoreName = @('My', 'WebHosting', 'Remote Desktop'),

    [Parameter(ParameterSetName = 'Store')]
    [switch]$IncludeTrustStores,

    [Parameter(ParameterSetName = 'File', Mandatory = $true)]
    [string[]]$CertificatePath,

    [ValidateRange(1, 3650)]
    [int]$ExpiryWarningDays = 90,

    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The collector is one script block so that the same code runs locally and through Invoke-Command.
$collector = {
    param(
        [string[]]$Stores,
        [int]$WarningDays,
        [string[]]$Files
    )

    function ConvertTo-CertificateRecord {
        param(
            [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
            [string]$Source,
            [int]$WarningDays
        )

        $now = Get-Date
        # DER-encoded named curve parameters, as hex.
        $curveByParameters = @{
            '06082A8648CE3D030107' = @{ Name = 'P-256'; Size = 256 }
            '06052B81040022'       = @{ Name = 'P-384'; Size = 384 }
            '06052B81040023'       = @{ Name = 'P-521'; Size = 521 }
        }
        $weakSignatureOids = @(
            '1.2.840.113549.1.1.5',  # sha1RSA
            '1.3.14.3.2.29',         # sha1RSA (OIW)
            '1.2.840.113549.1.1.4',  # md5RSA
            '1.2.840.113549.1.1.2',  # md2RSA
            '1.2.840.10045.4.1',     # sha1ECDSA
            '1.2.840.10040.4.3'      # sha1DSA
        )

        $keyAlgorithm = $Certificate.PublicKey.Oid.FriendlyName
        if (-not $keyAlgorithm) { $keyAlgorithm = $Certificate.PublicKey.Oid.Value }
        $keySize = $null
        $curve = ''
        $quantumVulnerable = $false

        switch ($Certificate.PublicKey.Oid.Value) {
            '1.2.840.113549.1.1.1' {
                $keyAlgorithm = 'RSA'
                $quantumVulnerable = $true
                $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Certificate)
                if ($rsa) {
                    $keySize = $rsa.KeySize
                    $rsa.Dispose()
                }
            }
            '1.2.840.10045.2.1' {
                $keyAlgorithm = 'ECC'
                $quantumVulnerable = $true
                $parameters = ([System.BitConverter]::ToString($Certificate.PublicKey.EncodedParameters.RawData)) -replace '-', ''
                if ($curveByParameters.ContainsKey($parameters)) {
                    $curve = $curveByParameters[$parameters].Name
                    $keySize = $curveByParameters[$parameters].Size
                }
                else {
                    $curve = 'Other (parameters ' + $parameters + ')'
                }
            }
            '1.2.840.10040.4.1' {
                $keyAlgorithm = 'DSA'
                $quantumVulnerable = $true
            }
            default { }
        }

        $isCa = $false
        $ekuNames = @()
        $ekuOids = @()
        $san = ''
        foreach ($extension in $Certificate.Extensions) {
            if ($extension -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]) {
                $isCa = $extension.CertificateAuthority
            }
            elseif ($extension -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
                foreach ($usage in $extension.EnhancedKeyUsages) {
                    $ekuOids += $usage.Value
                    if ($usage.FriendlyName) { $ekuNames += $usage.FriendlyName } else { $ekuNames += $usage.Value }
                }
            }
            elseif ($extension.Oid.Value -eq '2.5.29.17') {
                $san = $extension.Format($false)
            }
        }

        $selfSigned = ($Certificate.Subject -eq $Certificate.Issuer)
        # Baseline Requirements: the validity period runs from notBefore through notAfter inclusive, a
        # day is 86,400 seconds and any part of a day counts as an additional day.
        $notBeforeUtc = $Certificate.NotBefore.ToUniversalTime()
        $notAfterUtc = $Certificate.NotAfter.ToUniversalTime()
        $lifetimeDays = [int][math]::Ceiling((($notAfterUtc - $notBeforeUtc).TotalSeconds + 1) / 86400)
        # Baseline Requirements section 6.3.2: the maximum a public CA may issue for a server certificate,
        # by issue date. It does not apply to CA certificates or to other kinds of certificate.
        $publicMaximumDays = $null
        $isServerAuthLeaf = (-not $isCa -and $ekuOids -contains '1.3.6.1.5.5.7.3.1')
        if ($isServerAuthLeaf) {
            $publicMaximumDays = 398
            if ($notBeforeUtc -ge [datetime]'2029-03-15') { $publicMaximumDays = 47 }
            elseif ($notBeforeUtc -ge [datetime]'2027-03-15') { $publicMaximumDays = 100 }
            elseif ($notBeforeUtc -ge [datetime]'2026-03-15') { $publicMaximumDays = 200 }
        }
        $daysLeft = [int][math]::Floor(($Certificate.NotAfter - $now).TotalDays)

        $findings = @()
        if ($Certificate.NotAfter -lt $now) { $findings += 'EXPIRED' }
        elseif ($daysLeft -le $WarningDays) { $findings += 'EXPIRES_SOON' }
        if ($Certificate.NotBefore -gt $now) { $findings += 'NOT_YET_VALID' }
        if ($keyAlgorithm -eq 'RSA' -and $null -ne $keySize -and $keySize -lt 2048) { $findings += 'RSA_KEY_UNDER_2048' }
        if (-not $selfSigned -and $weakSignatureOids -contains $Certificate.SignatureAlgorithm.Value) { $findings += 'WEAK_SIGNATURE_HASH' }
        if ($curve -eq 'P-256') {
            if ($isCa) { $findings += 'P256_CA_KEY' } else { $findings += 'P256_LEAF_KEY' }
        }
        if ($isServerAuthLeaf -and -not $selfSigned -and $lifetimeDays -gt $publicMaximumDays) {
            $findings += 'LIFETIME_OVER_PUBLIC_MAXIMUM'
        }
        if ($selfSigned -and -not $isCa) { $findings += 'SELF_SIGNED_LEAF' }

        [pscustomobject]@{
            ComputerName           = [System.Environment]::MachineName
            Source                 = $Source
            Subject                = $Certificate.Subject
            Issuer                 = $Certificate.Issuer
            Thumbprint             = $Certificate.Thumbprint
            SerialNumber           = $Certificate.SerialNumber
            NotBefore              = $Certificate.NotBefore
            NotAfter               = $Certificate.NotAfter
            DaysLeft               = $daysLeft
            LifetimeDays           = $lifetimeDays
            PublicMaximumDays      = $publicMaximumDays
            KeyAlgorithm           = $keyAlgorithm
            KeySize                = $keySize
            Curve                  = $curve
            SignatureAlgorithm     = $Certificate.SignatureAlgorithm.FriendlyName
            SignatureAlgorithmOid  = $Certificate.SignatureAlgorithm.Value
            IsCA                   = $isCa
            SelfSigned             = $selfSigned
            HasPrivateKey          = $Certificate.HasPrivateKey
            EnhancedKeyUsage       = ($ekuNames -join '; ')
            SubjectAlternativeName = $san
            QuantumVulnerable      = $quantumVulnerable
            Findings               = ($findings -join ';')
        }
    }

    if ($Files) {
        foreach ($file in $Files) {
            try {
                $resolved = (Resolve-Path -LiteralPath $file).ProviderPath
                $text = [System.IO.File]::ReadAllText($resolved)
                $blocks = [regex]::Matches($text, '-----BEGIN CERTIFICATE-----(?<body>[A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----')
                if ($blocks.Count -gt 0) {
                    foreach ($block in $blocks) {
                        $bytes = [System.Convert]::FromBase64String(($block.Groups['body'].Value -replace '\s', ''))
                        $certificate = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $bytes)
                        ConvertTo-CertificateRecord -Certificate $certificate -Source $resolved -WarningDays $WarningDays
                    }
                }
                else {
                    $bytes = [System.IO.File]::ReadAllBytes($resolved)
                    $certificate = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $bytes)
                    ConvertTo-CertificateRecord -Certificate $certificate -Source $resolved -WarningDays $WarningDays
                }
            }
            catch {
                Write-Warning ('Could not read certificate file {0}: {1}' -f $file, $_.Exception.Message)
            }
        }
        return
    }

    foreach ($name in $Stores) {
        $store = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Store -ArgumentList $name, ([System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
        try {
            # OpenExistingOnly: a store that does not exist is skipped, never created.
            $flags = [System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor [System.Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly
            $store.Open($flags)
        }
        catch {
            Write-Verbose ('Store LocalMachine\{0} was not opened: {1}' -f $name, $_.Exception.Message)
            continue
        }
        try {
            foreach ($certificate in $store.Certificates) {
                ConvertTo-CertificateRecord -Certificate $certificate -Source ('LocalMachine\' + $name) -WarningDays $WarningDays
            }
        }
        finally {
            $store.Close()
        }
    }
}

$properties = @(
    'ComputerName', 'Source', 'Subject', 'Issuer', 'Thumbprint', 'SerialNumber', 'NotBefore', 'NotAfter',
    'DaysLeft', 'LifetimeDays', 'PublicMaximumDays', 'KeyAlgorithm', 'KeySize', 'Curve', 'SignatureAlgorithm',
    'SignatureAlgorithmOid', 'IsCA', 'SelfSigned', 'HasPrivateKey', 'EnhancedKeyUsage',
    'SubjectAlternativeName', 'QuantumVulnerable', 'Findings'
)

$results = New-Object -TypeName System.Collections.Generic.List[object]

if ($PSCmdlet.ParameterSetName -eq 'File') {
    foreach ($record in (& $collector @() $ExpiryWarningDays $CertificatePath)) { $results.Add($record) }
}
else {
    $stores = @($StoreName)
    if ($IncludeTrustStores) { $stores += @('Root', 'CA', 'AuthRoot') }
    $stores = @($stores | Select-Object -Unique)

    if ($ComputerName) {
        foreach ($computer in $ComputerName) {
            try {
                $remote = Invoke-Command -ComputerName $computer -ScriptBlock $collector -ArgumentList $stores, $ExpiryWarningDays, @()
                foreach ($record in $remote) { $results.Add(($record | Select-Object -Property $properties)) }
            }
            catch {
                Write-Warning ('Could not read certificates from {0}: {1}' -f $computer, $_.Exception.Message)
            }
        }
    }
    else {
        foreach ($record in (& $collector $stores $ExpiryWarningDays @())) { $results.Add($record) }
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
