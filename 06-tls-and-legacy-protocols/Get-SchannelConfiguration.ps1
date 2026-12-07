#Requires -Version 5.1

<#
.SYNOPSIS
    Reads the TLS configuration of Windows computers and states, per setting, what applies: Schannel
    protocol versions, minimum key sizes, cipher suites, elliptic curves, .NET Framework and WinHTTP
    defaults.

.DESCRIPTION
    For each computer the script reads the Schannel registry values and compares each protocol version
    with the default that Microsoft documents for the Windows build. It lists the cipher suites and
    elliptic curves that TLS can use, and reads the registry values that decide which TLS versions
    older .NET Framework applications and WinHTTP clients offer. Nothing is changed.

    WHY IT MATTERS
    A Windows server where nobody has set anything may still accept TLS 1.0 and 1.1. Microsoft's
    Schannel protocol table lists TLS 1.0 as enabled by default on every Windows version up to Windows
    Server 2025 and Windows 11 24H2, and TLS 1.1 from Windows 8 and Windows Server 2012. For Windows
    Server 2025 another Microsoft page says that both are disabled by default. The registry alone does
    not answer the question, because a missing value means "use the default of this build". The same goes for key sizes: unless configured, a Windows TLS client accepts
    Diffie-Hellman and RSA key exchange with 1024-bit keys. Older .NET Framework applications and
    WinHTTP add their own defaults on top. The script combines the values with the documented defaults,
    so that the cryptographic inventory in the 90-day plan covers the platform and not only the
    certificates. TLS 1.3 matters for the post-quantum migration that NSM and NIST asked organisations
    to speed up in December 2026, because post-quantum hybrid key exchange in TLS builds on TLS 1.3.
    NSM ICT Security Principles 2.3.4 and 2.7.2 ask for standard security configurations and for
    recommended algorithms and key lengths.

    HOW TO READ THE RESULT
    One row per setting and computer. Area groups the rows: OS, Protocol, KeyExchange, CipherSuite,
    Logging, DotNet and WinHttp. State is Configured (a value is set), NotConfigured (the default
    applies), Info or Error. Interpretation says what the setting means on this build. Finding is empty
    or holds one or more of these codes, separated by semicolons:
      LEGACY_PROTOCOL_ENABLED        SSL 2.0, SSL 3.0, TLS 1.0 or TLS 1.1 is enabled by a registry value.
      LEGACY_PROTOCOL_NOT_DISABLED   Not configured, and the version is enabled by default on this build,
                                     or Microsoft documents the default for this build inconsistently
                                     (TLS 1.0 and 1.1 on build 26100 and later).
      TLS12_DISABLED                 TLS 1.2 is disabled by a registry value, or not configured on a build
                                     where it is off by default (Windows 7, Windows Server 2008 R2 and
                                     Windows Server 2008 SP2).
      TLS13_DISABLED                 TLS 1.3 is disabled by a registry value on a build that supports it.
      TLS13_ON_UNSUPPORTED_OS        TLS 1.3 is enabled on a build before Windows Server 2022 and
                                     Windows 11. Microsoft states that this is not a safe configuration.
      DH_CLIENT_MINIMUM_UNDER_2048   As a TLS client the computer accepts Diffie-Hellman groups shorter
                                     than 2048 bits. Not configured means 1024 bits.
      RSA_CLIENT_MINIMUM_UNDER_2048  As a TLS client the computer accepts RSA key exchange keys shorter
                                     than 2048 bits. Not configured means 1024 bits.
      DH_SERVER_MINIMUM_UNDER_2048   As a TLS server the computer uses Diffie-Hellman groups shorter
                                     than 2048 bits.
      WEAK_CIPHER_SUITE_ENABLED      Cipher suites with RC4, DES, 3DES, NULL, EXPORT or MD5 are enabled.
      STATIC_RSA_KEY_EXCHANGE        TLS_RSA_WITH_* suites are enabled. They give no forward secrecy:
                                     whoever later obtains the server's private key can decrypt traffic
                                     that was recorded earlier.
      DOTNET_TLS_DEFAULTS_NOT_SET    SchUseStrongCrypto or SystemDefaultTlsVersions is not 1 for an
                                     installed .NET Framework version.
      WINHTTP_LEGACY_IN_DEFAULTS     DefaultSecureProtocols includes SSL 2.0, SSL 3.0, TLS 1.0 or TLS 1.1.
      WINHTTP_TLS12_NOT_IN_DEFAULTS  WinHTTP does not offer TLS 1.2 by default: DefaultSecureProtocols
                                     leaves it out, or is not set on Windows 8, Windows Server 2012 or
                                     older.

    WHAT TO DO NEXT
    1. Find out who still uses TLS 1.0 and 1.1 before you turn them off. Test-TlsProtocolSupport.ps1
       shows which endpoints accept them. OT systems, embedded devices and old applications are the
       usual reasons a change has to be rolled back, and OT environments have long put uptime ahead of
       updates. Agree the change with the system owner.
    2. Disable SSL 2.0, SSL 3.0, TLS 1.0 and TLS 1.1 explicitly, with Enabled set to 0 under both
       Client and Server, through Group Policy, Intune or your configuration tool. Roll out in rings.
    3. Do not enable TLS 1.3 on builds before Windows Server 2022 and Windows 11. Plan to replace those
       servers: without TLS 1.3 they have no route to post-quantum key exchange in TLS.
    4. Set SchUseStrongCrypto and SystemDefaultTlsVersions to 1 where older .NET Framework applications
       run, and set DefaultSecureProtocols for WinHTTP on old builds.
    5. Remove weak and TLS_RSA_WITH_* cipher suites through the cipher suite order policy, and raise the
       minimum key sizes to 2048 bits. Microsoft advises against settings it does not document.
    6. Keep the CSV as evidence for the plan task inventory-cryptography ("Begin a cryptographic
       inventory and PQC risk assessment") and run the script again after each change.

.PARAMETER ComputerName
    One or more remote computers to read, using PowerShell remoting (WinRM). When omitted, the local
    computer is read.

.PARAMETER OutputPath
    Optional path to a CSV file. The objects are also written to the pipeline.

.EXAMPLE
    .\Get-SchannelConfiguration.ps1 | Where-Object Finding | Format-Table Area, Setting, Value, Finding -AutoSize

    Reads the local computer and shows the settings with findings.

.EXAMPLE
    .\Get-SchannelConfiguration.ps1 -ComputerName srv01.example.com, srv02.example.com -OutputPath .\out\schannel.csv

    Reads two servers over PowerShell remoting and saves the result as CSV.

.EXAMPLE
    Import-Csv .\out\schannel.csv | Where-Object Finding | Group-Object Finding | Sort-Object Count -Descending | Select-Object Count, Name

    Counts the findings across all computers in a saved result.

.OUTPUTS
    PSCustomObject with ComputerName, OSBuild, Area, Setting, Path, Value, State, Interpretation,
    Finding.

.NOTES
    ID          : TLS-PS-02
    Category    : 06-tls-and-legacy-protocols
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-07)
    Requires    : Windows PowerShell 5.1 or PowerShell 7, on Windows. Run as a local administrator for
                  complete results. Remote computers need PowerShell remoting and local administrator
                  rights. Get-TlsCipherSuite and Get-TlsEccCurve come from the TLS module; where the
                  module is missing, those rows say so.
    Changes     : None. Read-only. Registry keys are opened read-only.
    Network     : Only when -ComputerName is used (WinRM to the named computers).
    Maps to     : Plan: inventory-cryptography, plan-pqc | Scorecard: Cryptographic visibility |
                  NIST CSF 2.0: PR.DS-02, PR.PS-01 | NSM: 2.3.4, 2.7.2
    Limitations : Protocol defaults come from Microsoft's table, which ends at build 26100 (Windows
                  Server 2025 and Windows 11 24H2). For newer builds the script assumes the defaults
                  of build 26100 and says so in Interpretation. For TLS 1.0 and 1.1 on build 26100
                  Microsoft's pages disagree on the default, so the script reports the default as
                  unclear and raises LEGACY_PROTOCOL_NOT_DISABLED until Enabled is set to 0, and
                  Test-TlsProtocolSupport.ps1 settles what the endpoint accepts. The script reads
                  the registry and the TLS module only. It does not see TLS settings that an
                  application makes itself, for example software that brings its own TLS library,
                  such as Java or products built on OpenSSL. A value set by Group Policy and a value
                  set by hand look the same. It does not test the network:
                  Test-TlsProtocolSupport.ps1 shows what an endpoint accepts.
    Validation  : static-checked 2026-12-07. The collection logic was tested with simulated registry,
                  CIM and TLS cmdlet data on PowerShell 7 on macOS. Not run on Windows by the
                  maintainers.

.LINK
    https://learn.microsoft.com/windows/win32/secauthn/protocols-in-tls-ssl--schannel-ssp-

.LINK
    https://learn.microsoft.com/windows-server/get-started/removed-deprecated-features-windows-server

.LINK
    https://learn.microsoft.com/windows-server/security/tls/tls-registry-settings

.LINK
    https://learn.microsoft.com/security-updates/securityadvisories/2016/3174644

.LINK
    https://learn.microsoft.com/dotnet/framework/network-programming/tls

.LINK
    https://learn.microsoft.com/windows/win32/winhttp/option-flags

.LINK
    https://learn.microsoft.com/powershell/module/tls/get-tlsciphersuite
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
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $build = [int]$os.BuildNumber
    $computer = [System.Environment]::MachineName
    $is64 = [System.Environment]::Is64BitOperatingSystem

    # Microsoft's protocol table ends at build 26100. Newer builds are given the defaults of 26100.
    $newestKnownBuild = 26100
    $defaultBuild = [math]::Min($build, $newestKnownBuild)
    $defaultsAssumed = ($build -gt $newestKnownBuild)

    $view = [Microsoft.Win32.RegistryView]::Default
    if ($is64) { $view = [Microsoft.Win32.RegistryView]::Registry64 }
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)

    function Get-RegistryValue {
        param([string]$Path, [string]$Name)

        $key = $hklm.OpenSubKey($Path, $false)
        if ($null -eq $key) { return $null }
        try { , $key.GetValue($Name, $null) }
        finally { $key.Close() }
    }

    function Test-RegistryKey {
        param([string]$Path)

        $key = $hklm.OpenSubKey($Path, $false)
        if ($null -eq $key) { return $false }
        $key.Close()
        $true
    }

    function ConvertTo-Integer {
        param($Value)

        $number = 0L
        if ($null -ne $Value -and $Value -isnot [array] -and [int64]::TryParse([string]$Value, [ref]$number)) { return $number }
        $null
    }

    function ConvertTo-DisplayValue {
        param($Value)

        if ($null -eq $Value) { return '(not set)' }
        if ($Value -is [int] -or $Value -is [long]) { return ('{0} (0x{1:X})' -f $Value, $Value) }
        if ($Value -is [array]) { return (@($Value | ForEach-Object { [string]$_ }) -join ', ') }
        [string]$Value
    }

    function Add-Row {
        param(
            [string]$Area,
            [string]$Setting,
            [string]$Path,
            [string]$Value,
            [string]$State,
            [string]$Interpretation,
            [string]$Finding = ''
        )

        $rows.Add([pscustomobject]@{
                ComputerName   = $computer
                OSBuild        = $build
                Area           = $Area
                Setting        = $Setting
                Path           = $Path
                Value          = $Value
                State          = $State
                Interpretation = $Interpretation
                Finding        = $Finding
            })
    }

    function Get-ProtocolDefault {
        param([string]$Protocol, [string]$Role, [int]$Build)

        # Microsoft Learn, Protocols in TLS/SSL (Schannel SSP), retrieved 2026-12-07. That table lists
        # TLS 1.0 and 1.1 as enabled on build 26100, but "Features removed or no longer developed in
        # Windows Server" (retrieved 2026-12-07) says they are disabled by default in Windows Server
        # 2025. Build 26100 and later is therefore reported as Conflicting for these two versions.
        switch ($Protocol) {
            'SSL 2.0' {
                if ($Build -ge 14393) { return 'NotSupported' }
                if ($Role -eq 'Client' -or $Build -ge 9200) { return 'Disabled' }
                return 'Enabled'
            }
            'SSL 3.0' {
                if ($Build -ge 14393) { return 'Disabled' }
                return 'Enabled'
            }
            'TLS 1.0' {
                if ($Build -ge 26100) { return 'Conflicting' }
                return 'Enabled'
            }
            'TLS 1.1' {
                if ($Build -ge 26100) { return 'Conflicting' }
                if ($Build -ge 9200) { return 'Enabled' }
                if ($Build -ge 6002) { return 'Disabled' }
                return 'NotSupported'
            }
            'TLS 1.2' {
                if ($Build -ge 9200) { return 'Enabled' }
                if ($Build -ge 6002) { return 'Disabled' }
                return 'NotSupported'
            }
            'TLS 1.3' {
                if ($Build -ge 20348) { return 'Enabled' }
                return 'NotSupported'
            }
        }
        'Unknown'
    }

    # Operating system.
    $productTypes = @{ 1 = 'Workstation'; 2 = 'Domain controller'; 3 = 'Server' }
    $productType = 'Unknown'
    if ($productTypes.ContainsKey([int]$os.ProductType)) { $productType = $productTypes[[int]$os.ProductType] }
    $osNote = 'Build {0}. Product type: {1}.' -f $build, $productType
    if ($defaultsAssumed) {
        $osNote += ' The build is newer than the newest build in Microsoft''s protocol table ({0}), so protocol defaults are assumed to be those of build {0}.' -f $newestKnownBuild
    }
    Add-Row -Area 'OS' -Setting 'Operating system' -Path 'Win32_OperatingSystem' -Value ('{0} {1}' -f $os.Caption, $os.Version) -State 'Info' -Interpretation $osNote

    # Protocol versions, client and server side.
    $schannel = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
    $legacyProtocols = @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1')
    foreach ($protocol in @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3')) {
        foreach ($role in @('Client', 'Server')) {
            $path = '{0}\Protocols\{1}\{2}' -f $schannel, $protocol, $role
            $enabledRaw = Get-RegistryValue -Path $path -Name 'Enabled'
            $enabled = ConvertTo-Integer -Value $enabledRaw
            $disabledByDefaultRaw = Get-RegistryValue -Path $path -Name 'DisabledByDefault'
            $disabledByDefault = ConvertTo-Integer -Value $disabledByDefaultRaw
            $defaultState = Get-ProtocolDefault -Protocol $protocol -Role $role -Build $defaultBuild
            $value = 'Enabled={0}; DisabledByDefault={1}' -f (ConvertTo-DisplayValue -Value $enabledRaw), (ConvertTo-DisplayValue -Value $disabledByDefaultRaw)
            $finding = ''

            if ($null -ne $enabledRaw -and $null -eq $enabled) {
                $state = 'Configured'
                $interpretation = 'Enabled is set but is not a number. Schannel expects a DWORD value.'
            }
            elseif ($null -ne $enabled) {
                $state = 'Configured'
                if ($enabled -eq 0) {
                    $interpretation = 'Disabled by a registry value.'
                    if ($protocol -eq 'TLS 1.2') { $finding = 'TLS12_DISABLED' }
                    elseif ($protocol -eq 'TLS 1.3' -and $defaultState -eq 'Enabled') { $finding = 'TLS13_DISABLED' }
                }
                elseif ($defaultState -eq 'NotSupported') {
                    $interpretation = 'Enabled by a registry value, but this build does not support the version.'
                    if ($protocol -eq 'TLS 1.3') {
                        $interpretation = 'Enabled by a registry value on a build without TLS 1.3 support. Microsoft states that this is not a safe system configuration.'
                        $finding = 'TLS13_ON_UNSUPPORTED_OS'
                    }
                }
                else {
                    $interpretation = 'Enabled by a registry value.'
                    if ($legacyProtocols -contains $protocol) { $finding = 'LEGACY_PROTOCOL_ENABLED' }
                }
            }
            else {
                $state = 'NotConfigured'
                switch ($defaultState) {
                    'Enabled' {
                        $interpretation = 'Enabled: not configured, and enabled by default on this build.'
                        if ($legacyProtocols -contains $protocol) { $finding = 'LEGACY_PROTOCOL_NOT_DISABLED' }
                    }
                    'Disabled' {
                        $interpretation = 'Disabled: not configured, and disabled by default on this build.'
                        if ($protocol -eq 'TLS 1.2') { $finding = 'TLS12_DISABLED' }
                    }
                    'Conflicting' {
                        $interpretation = 'Not configured, and Microsoft documents the default for this build inconsistently: the Schannel protocol table lists the version as enabled on Windows 11 24H2 and Windows Server 2025, while "Features removed or no longer developed in Windows Server" says TLS 1.0 and 1.1 are disabled by default in Windows Server 2025. Set Enabled to 0 so that the state does not depend on the default, and test the endpoint with Test-TlsProtocolSupport.ps1.'
                        $finding = 'LEGACY_PROTOCOL_NOT_DISABLED'
                    }
                    default { $interpretation = 'Not supported on this build.' }
                }
                if ($defaultsAssumed) { $interpretation += (' Default assumed from build {0}.' -f $newestKnownBuild) }
            }
            if ($null -ne $disabledByDefault -and $disabledByDefault -ne 0 -and ($null -eq $enabled -or $enabled -ne 0)) {
                $interpretation += ' DisabledByDefault is set, but the current Microsoft documentation describes only Enabled. Set Enabled to 0 to make sure the version is disabled.'
            }
            Add-Row -Area 'Protocol' -Setting ('{0} {1}' -f $protocol, $role) -Path ('HKLM\' + $path) -Value $value -State $state -Interpretation $interpretation -Finding $finding
        }
    }

    # Minimum key sizes for key exchange.
    $keyExchange = $schannel + '\KeyExchangeAlgorithms'
    $clientMinimums = @(
        @{ Key = 'Diffie-Hellman'; Finding = 'DH_CLIENT_MINIMUM_UNDER_2048'; Setting = 'Diffie-Hellman minimum key size as TLS client' },
        @{ Key = 'PKCS'; Finding = 'RSA_CLIENT_MINIMUM_UNDER_2048'; Setting = 'RSA key exchange minimum key size as TLS client' }
    )
    foreach ($item in $clientMinimums) {
        $path = '{0}\{1}' -f $keyExchange, $item.Key
        $raw = Get-RegistryValue -Path $path -Name 'ClientMinKeyBitLength'
        $number = ConvertTo-Integer -Value $raw
        $finding = ''
        $state = 'Configured'
        if ($null -eq $raw) { $state = 'NotConfigured' }
        if ($build -lt 10240) {
            $interpretation = 'Microsoft documents this setting from Windows 10 version 1507 and Windows Server 2016. This build is older.'
        }
        elseif ($null -eq $raw) {
            $interpretation = 'Not configured: the minimum is 1024 bits.'
            $finding = $item.Finding
        }
        elseif ($null -eq $number) {
            $interpretation = 'The value is not a number. Schannel expects a DWORD value.'
        }
        elseif ($number -lt 2048) {
            $interpretation = ('The minimum is {0} bits.' -f $number)
            $finding = $item.Finding
        }
        else {
            $interpretation = ('The minimum is {0} bits.' -f $number)
        }
        Add-Row -Area 'KeyExchange' -Setting $item.Setting -Path ('HKLM\{0}\ClientMinKeyBitLength' -f $path) -Value (ConvertTo-DisplayValue -Value $raw) -State $state -Interpretation $interpretation -Finding $finding
    }

    $path = $keyExchange + '\Diffie-Hellman'
    $raw = Get-RegistryValue -Path $path -Name 'ServerMinKeyBitLength'
    $number = ConvertTo-Integer -Value $raw
    $finding = ''
    if ($null -eq $raw) {
        $state = 'NotConfigured'
        if ($build -ge 10240) {
            $interpretation = 'Not configured. Microsoft security advisory 3174644 states that Windows 10 uses 2048 bits by default. Builds 10240 and later are Windows 10 or newer.'
        }
        else {
            $interpretation = 'Not configured. Microsoft security advisory 3174644 states that the default stays at 1024 bits when the value is absent.'
            $finding = 'DH_SERVER_MINIMUM_UNDER_2048'
        }
    }
    else {
        $state = 'Configured'
        if ($null -eq $number) {
            $interpretation = 'The value is not a number. Schannel expects a DWORD value.'
        }
        else {
            $interpretation = ('The server uses Diffie-Hellman groups of at least {0} bits.' -f $number)
            if ($number -lt 2048) { $finding = 'DH_SERVER_MINIMUM_UNDER_2048' }
        }
    }
    Add-Row -Area 'KeyExchange' -Setting 'Diffie-Hellman minimum key size as TLS server' -Path ('HKLM\{0}\ServerMinKeyBitLength' -f $path) -Value (ConvertTo-DisplayValue -Value $raw) -State $state -Interpretation $interpretation -Finding $finding

    if (Get-Command -Name Get-TlsEccCurve -ErrorAction SilentlyContinue) {
        try {
            $curves = @(Get-TlsEccCurve | ForEach-Object { [string]$_ })
            Add-Row -Area 'KeyExchange' -Setting 'Elliptic curves for key exchange, in order' -Path 'Get-TlsEccCurve' -Value ($curves -join '; ') -State 'Info' -Interpretation 'The curves this computer offers for elliptic curve key exchange.'
        }
        catch {
            Add-Row -Area 'KeyExchange' -Setting 'Elliptic curves for key exchange, in order' -Path 'Get-TlsEccCurve' -Value '' -State 'Error' -Interpretation $_.Exception.Message
        }
    }
    else {
        Add-Row -Area 'KeyExchange' -Setting 'Elliptic curves for key exchange, in order' -Path 'Get-TlsEccCurve' -Value '' -State 'Info' -Interpretation 'Get-TlsEccCurve is not available on this computer.'
    }

    # Cipher suites.
    $suiteSetting = 'Cipher suites TLS can use, in order'
    if (Get-Command -Name Get-TlsCipherSuite -ErrorAction SilentlyContinue) {
        try {
            $suites = @(Get-TlsCipherSuite | ForEach-Object { [string]$_.Name })
            Add-Row -Area 'CipherSuite' -Setting $suiteSetting -Path 'Get-TlsCipherSuite' -Value ($suites -join '; ') -State 'Info' -Interpretation ('{0} cipher suites.' -f $suites.Count)

            $weak = @($suites | Where-Object { $_ -match '(RC4|3DES|_DES_|NULL|EXPORT|MD5)' })
            if ($weak.Count -gt 0) {
                Add-Row -Area 'CipherSuite' -Setting 'Weak cipher suites' -Path 'Get-TlsCipherSuite' -Value ($weak -join '; ') -State 'Info' -Interpretation 'Enabled suites that use RC4, DES, 3DES, NULL encryption, EXPORT strength or MD5.' -Finding 'WEAK_CIPHER_SUITE_ENABLED'
            }
            $staticRsa = @($suites | Where-Object { $_ -match '^TLS_RSA_WITH_' })
            if ($staticRsa.Count -gt 0) {
                Add-Row -Area 'CipherSuite' -Setting 'Cipher suites with RSA key exchange' -Path 'Get-TlsCipherSuite' -Value ($staticRsa -join '; ') -State 'Info' -Interpretation 'No forward secrecy: whoever later obtains the server private key can decrypt traffic that was recorded earlier.' -Finding 'STATIC_RSA_KEY_EXCHANGE'
            }
        }
        catch {
            Add-Row -Area 'CipherSuite' -Setting $suiteSetting -Path 'Get-TlsCipherSuite' -Value '' -State 'Error' -Interpretation $_.Exception.Message
        }
    }
    else {
        Add-Row -Area 'CipherSuite' -Setting $suiteSetting -Path 'Get-TlsCipherSuite' -Value '' -State 'Info' -Interpretation 'Get-TlsCipherSuite is not available on this computer. Check the cipher suite order in Group Policy.'
    }

    $policyPath = 'SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002'
    $policyOrder = Get-RegistryValue -Path $policyPath -Name 'Functions'
    if ($null -eq $policyOrder) {
        Add-Row -Area 'CipherSuite' -Setting 'Cipher suite order set by Group Policy' -Path ('HKLM\{0}\Functions' -f $policyPath) -Value '(not set)' -State 'NotConfigured' -Interpretation 'No order is set by Group Policy. The order that Get-TlsCipherSuite shows applies.'
    }
    else {
        Add-Row -Area 'CipherSuite' -Setting 'Cipher suite order set by Group Policy' -Path ('HKLM\{0}\Functions' -f $policyPath) -Value (ConvertTo-DisplayValue -Value $policyOrder) -State 'Configured' -Interpretation 'The cipher suite order is set by Group Policy.'
    }

    # Schannel event logging.
    $eventMeaning = @{
        0 = 'no Schannel events'
        1 = 'error events'
        2 = 'warning events'
        3 = 'error and warning events'
        4 = 'informational and success events'
        5 = 'error, informational and success events'
        6 = 'warning, informational and success events'
        7 = 'all Schannel events'
    }
    $raw = Get-RegistryValue -Path $schannel -Name 'EventLogging'
    $number = ConvertTo-Integer -Value $raw
    if ($null -eq $raw) {
        $state = 'NotConfigured'
        $interpretation = 'Not configured: the operating system default applies.'
    }
    elseif ($null -ne $number -and $number -ge 0 -and $number -le 7) {
        $state = 'Configured'
        $interpretation = 'Logs ' + $eventMeaning[[int]$number] + '.'
    }
    else {
        $state = 'Configured'
        $interpretation = 'The value is outside the documented range 0 to 7.'
    }
    Add-Row -Area 'Logging' -Setting 'Schannel event logging' -Path ('HKLM\{0}\EventLogging' -f $schannel) -Value (ConvertTo-DisplayValue -Value $raw) -State $state -Interpretation $interpretation

    # .NET Framework: which TLS versions older applications use.
    $frameworkRoots = @(@{ Path = 'SOFTWARE\Microsoft\.NETFramework'; Label = 'all applications' })
    if ($is64) {
        $frameworkRoots = @(
            @{ Path = 'SOFTWARE\Microsoft\.NETFramework'; Label = '64-bit applications' },
            @{ Path = 'SOFTWARE\Wow6432Node\Microsoft\.NETFramework'; Label = '32-bit applications' }
        )
    }
    foreach ($root in $frameworkRoots) {
        foreach ($version in @('v4.0.30319', 'v2.0.50727')) {
            $path = '{0}\{1}' -f $root.Path, $version
            if (-not (Test-RegistryKey -Path $path)) { continue }
            foreach ($name in @('SchUseStrongCrypto', 'SystemDefaultTlsVersions')) {
                $raw = Get-RegistryValue -Path $path -Name $name
                $number = ConvertTo-Integer -Value $raw
                $finding = ''
                if ($null -ne $number -and $number -eq 1) {
                    $state = 'Configured'
                    $interpretation = 'Set to 1.'
                }
                else {
                    $finding = 'DOTNET_TLS_DEFAULTS_NOT_SET'
                    if ($null -eq $raw) {
                        $state = 'NotConfigured'
                        if ($name -eq 'SchUseStrongCrypto') {
                            $interpretation = 'Not set. Applications built for .NET Framework 4.5.2 or earlier then run without strong cryptography, which is what enables TLS 1.1 and 1.2 and blocks protocols that are not secure.'
                        }
                        else {
                            $interpretation = 'Not set. Applications built for .NET Framework 4.6.1 or earlier then do not use the TLS versions that the operating system chooses.'
                        }
                    }
                    else {
                        $state = 'Configured'
                        if ($name -eq 'SchUseStrongCrypto') {
                            $interpretation = 'Not 1: strong cryptography is turned off for .NET Framework applications.'
                        }
                        else {
                            $interpretation = 'Not 1: .NET Framework applications use the protocols that .NET picks, not those the operating system chooses.'
                        }
                    }
                }
                Add-Row -Area 'DotNet' -Setting ('.NET {0} {1} ({2})' -f $version, $name, $root.Label) -Path ('HKLM\{0}\{1}' -f $path, $name) -Value (ConvertTo-DisplayValue -Value $raw) -State $state -Interpretation $interpretation -Finding $finding
            }
        }
    }

    # WinHTTP: which TLS versions applications that use WinHTTP offer by default.
    $winHttpRoots = @(@{ Path = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp'; Label = 'all applications' })
    if ($is64) {
        $winHttpRoots = @(
            @{ Path = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp'; Label = '64-bit applications' },
            @{ Path = 'SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp'; Label = '32-bit applications' }
        )
    }
    $protocolBits = @(
        @{ Bit = 0x8; Name = 'SSL 2.0'; Legacy = $true },
        @{ Bit = 0x20; Name = 'SSL 3.0'; Legacy = $true },
        @{ Bit = 0x80; Name = 'TLS 1.0'; Legacy = $true },
        @{ Bit = 0x200; Name = 'TLS 1.1'; Legacy = $true },
        @{ Bit = 0x800; Name = 'TLS 1.2'; Legacy = $false },
        @{ Bit = 0x2000; Name = 'TLS 1.3'; Legacy = $false }
    )
    foreach ($root in $winHttpRoots) {
        $raw = Get-RegistryValue -Path $root.Path -Name 'DefaultSecureProtocols'
        $number = ConvertTo-Integer -Value $raw
        $findings = @()
        if ($null -eq $raw) {
            $state = 'NotConfigured'
            $interpretation = 'Not set. WinHTTP then uses its own default, which Microsoft documents as TLS 1.2 and 1.3 on Windows 11, SSL 3.0 and TLS 1.0 to 1.2 on Windows 10 and 8.1, and SSL 3.0 and TLS 1.0 on Windows 8 and 7. Schannel settings can still disable a version.'
            if ($build -lt 9600) { $findings += 'WINHTTP_TLS12_NOT_IN_DEFAULTS' }
        }
        elseif ($null -eq $number) {
            $state = 'Configured'
            $interpretation = 'The value is not a number. WinHTTP expects a DWORD bit mask.'
        }
        else {
            $state = 'Configured'
            $offered = @($protocolBits | Where-Object { ($number -band $_.Bit) -ne 0 } | ForEach-Object { $_.Name })
            $legacyOffered = @($protocolBits | Where-Object { $_.Legacy -and ($number -band $_.Bit) -ne 0 })
            $interpretation = ('WinHTTP offers by default: {0}. Schannel settings can still disable a version.' -f ($offered -join ', '))
            if ($legacyOffered.Count -gt 0) { $findings += 'WINHTTP_LEGACY_IN_DEFAULTS' }
            if (($number -band 0x800) -eq 0) { $findings += 'WINHTTP_TLS12_NOT_IN_DEFAULTS' }
        }
        Add-Row -Area 'WinHttp' -Setting ('WinHTTP DefaultSecureProtocols ({0})' -f $root.Label) -Path ('HKLM\{0}\DefaultSecureProtocols' -f $root.Path) -Value (ConvertTo-DisplayValue -Value $raw) -State $state -Interpretation $interpretation -Finding ($findings -join ';')
    }

    $hklm.Close()
    $rows
}

$properties = @('ComputerName', 'OSBuild', 'Area', 'Setting', 'Path', 'Value', 'State', 'Interpretation', 'Finding')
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
                    ComputerName   = $computer
                    OSBuild        = $null
                    Area           = 'Error'
                    Setting        = ''
                    Path           = ''
                    Value          = ''
                    State          = 'Error'
                    Interpretation = $_.Exception.Message
                    Finding        = ''
                })
        }
    }
}
else {
    if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) {
        throw 'This script reads the Windows registry. Run it on Windows, or use -ComputerName to read Windows computers over PowerShell remoting.'
    }
    foreach ($record in (& $collector)) { $results.Add($record) }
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
