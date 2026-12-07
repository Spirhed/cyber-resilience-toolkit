#Requires -Version 5.1

<#
.SYNOPSIS
    Reports the state of legacy protocols and weak authentication settings on Windows computers: SMB1,
    SMB signing and guest access, LM and NTLM, LDAP signing and channel binding, LLMNR, NetBIOS,
    Kerberos encryption types and old network services.

.DESCRIPTION
    For each computer the script reads the SMB configuration, the registry values behind the relevant
    security policies, the network adapter settings and the installed services, and states for each
    setting whether it leaves a legacy protocol or weak authentication method open. On domain
    controllers it also reads LDAP channel binding, LDAP signing enforcement and the Kerberos default
    encryption types. Nothing is changed.

    WHY IT MATTERS
    These protocols are common paths for credential theft and lateral movement: NTLM relay, LLMNR and
    NetBIOS name poisoning, SMB1, unsigned SMB and LDAP, and Kerberos tickets encrypted with RC4 that
    can be cracked offline. Several defaults changed recently. Windows 11 24H2 and Windows Server 2025
    require SMB signing for outbound connections by default. Windows Server 2025 domain controllers
    enforce LDAP signing on new deployments. Since the Windows security updates of April and July
    2026, domain controllers no longer assume RC4 for accounts without an explicit encryption type
    (KB5073381). Servers on older versions keep the old SMB and LDAP defaults until someone changes
    them, and a domain controller without these updates, or with an explicit setting that allows RC4,
    still allows RC4. The 90-day plan asks for a review of segmentation, administrative access and
    lateral movement risk. NSM ICT Security Principles 2.3.3 and 2.3.4 ask organisations to
    deactivate unnecessary functionality and to establish and maintain standard security
    configurations.

    HOW TO READ THE RESULT
    One row per setting and computer. Area groups the rows: OS, SMB1, SMB, NTLM, LDAP, NameResolution,
    Kerberos and Service. State is Effective (read from a cmdlet that reports the setting in force),
    Configured or NotConfigured (a registry value is or is not set), Info, NotChecked or Error.
    Interpretation says what the setting means. Finding is empty or holds one of these codes:
      SMB1_SERVER_ENABLED              The SMB server accepts SMB1.
      SMB1_CLIENT_ENABLED              The SMB1 client driver is installed and not disabled.
      SMB1_FEATURE_INSTALLED           The optional feature SMB 1.0/CIFS File Sharing Support is installed.
      SMB1_AUDIT_OFF                   The SMB server accepts SMB1 but does not log who uses it.
      SMB_SERVER_SIGNING_NOT_REQUIRED  The SMB server does not require signing.
      SMB_CLIENT_SIGNING_NOT_REQUIRED  The SMB client does not require signing.
      SMB_INSECURE_GUEST_ALLOWED       The SMB client accepts guest logons without authentication.
      LM_OR_NTLMV1_SENT                The LAN Manager authentication level is 0, 1 or 2: the computer
                                       sends LM or NTLMv1 responses.
      LM_COMPAT_BELOW_5                The level is 3 or 4, or not set (default 3). The Windows Server
                                       2025 security baseline expects 5.
      NTLM_MIN_SESSION_SECURITY_WEAK   The minimum NTLM session security does not require both NTLMv2
                                       session security and 128-bit encryption.
      LDAP_CLIENT_SIGNING_NONE         The LDAP client does not request signing.
      LDAP_CHANNEL_BINDING_NOT_ALWAYS  Domain controller: LDAP channel binding is not set to always.
      LDAP_SIGNING_ENFORCEMENT_DISABLED
                                       Domain controller on Windows Server 2025: LDAP signing
                                       enforcement is turned off with a registry value.
      LLMNR_ENABLED                    LLMNR name resolution is on.
      NETBIOS_NOT_DISABLED             NetBIOS over TCP/IP is not disabled on a network adapter.
      KERBEROS_RC4_OR_DES_ALLOWED      A Kerberos encryption type setting allows RC4 or DES.
      LEGACY_SERVICE_RUNNING           A legacy network service is running.
      LEGACY_SERVICE_INSTALLED         A legacy network service is installed and not disabled.

    WHAT TO DO NEXT
    1. Find who still uses a protocol before you turn it off. For SMB1, turn on SMB1 auditing and read
       event 3000 in Microsoft-Windows-SMBServer/Audit. For LDAP, read events 2886 to 2889 on the domain
       controllers. For RC4, read the encryption type fields in events 4768 and 4769. OT systems,
       printers, scanners and NAS devices are the usual dependants, and OT environments have long put
       uptime ahead of updates: agree each change with the system owner.
    2. Remove SMB1, require SMB signing on servers and clients, and turn off insecure guest logons.
    3. Raise the LAN Manager authentication level to 5 and require NTLMv2 session security with 128-bit
       encryption, after an NTLM audit.
    4. On domain controllers, require LDAP signing and set channel binding to always.
    5. Turn off LLMNR and NetBIOS over TCP/IP where nothing depends on them.
    6. Move Kerberos to AES: keep the domain controllers on current security updates, give accounts
       explicit AES encryption types, and set the KDC default to AES only (0x18) when no RC4 use
       remains.
    7. Remove or disable the legacy services.
    8. Keep the CSV as evidence for the plan tasks review-boundaries and reduce-exposure (see
       docs/plan-mapping.md), and run the script again after each change.

.PARAMETER ComputerName
    One or more remote computers to read, using PowerShell remoting (WinRM). When omitted, the local
    computer is read.

.PARAMETER AuditDays
    How many days back to count SMB1 audit events (event 3000). Default 30.

.PARAMETER OutputPath
    Optional path to a CSV file. The objects are also written to the pipeline.

.EXAMPLE
    .\Get-LegacyProtocolStatus.ps1 | Where-Object Finding | Format-Table Area, Setting, Value, Finding -AutoSize

    Reads the local computer and shows the settings with findings.

.EXAMPLE
    .\Get-LegacyProtocolStatus.ps1 -ComputerName dc01.example.com, fs01.example.com -OutputPath .\out\legacy-protocols.csv

    Reads a domain controller and a file server over PowerShell remoting and saves the result as CSV.

.EXAMPLE
    Import-Csv .\out\legacy-protocols.csv | Where-Object Finding | Group-Object Finding | Sort-Object Count -Descending | Select-Object Count, Name

    Counts the findings across all computers in a saved result.

.OUTPUTS
    PSCustomObject with ComputerName, OSBuild, Area, Setting, Path, Value, State, Interpretation,
    Finding.

.NOTES
    ID          : TLS-PS-03
    Category    : 06-tls-and-legacy-protocols
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-07)
    Requires    : Windows PowerShell 5.1 or PowerShell 7, on Windows. Run as a local administrator:
                  without elevation the SMB1 feature and audit event checks say NotChecked. Remote
                  computers need PowerShell remoting and local administrator rights.
    Changes     : None. Read-only. Registry keys are opened read-only.
    Network     : Only when -ComputerName is used (WinRM to the named computers).
    Maps to     : Plan: review-boundaries, reduce-exposure | Scorecard: Cryptographic visibility |
                  NIST CSF 2.0: PR.PS-01, PR.DS-02, PR.IR-01 | NSM: 2.3.3, 2.3.4, 2.7.4
    Limitations : The script reads configuration. Apart from the SMB1 audit count it does not show who
                  uses a protocol: read the event logs for that. A value set by Group Policy and a value
                  set by hand look the same. The LDAP server signing requirement on domain controllers
                  before Windows Server 2025 is a Group Policy setting that the script does not read; the
                  row says where to look. Kerberos settings on accounts (msDS-SupportedEncryptionTypes)
                  are not read. Run it on every domain controller; each one has its own values.
    Validation  : static-checked 2026-12-07. The collection logic was tested with simulated registry,
                  CIM and event log data on PowerShell 7 on macOS. Not run on Windows by the
                  maintainers.

.LINK
    https://learn.microsoft.com/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3

.LINK
    https://learn.microsoft.com/windows-server/storage/file-server/smb-signing

.LINK
    https://learn.microsoft.com/windows-server/identity/ad-ds/ldap-signing

.LINK
    https://learn.microsoft.com/windows-server/security/kerberos/detect-remediate-rc4-kerberos

.LINK
    https://learn.microsoft.com/windows/release-health/windows-message-center

.LINK
    https://learn.microsoft.com/azure/osconfig/server2025machineconfigdoc

.LINK
    https://learn.microsoft.com/windows/client-management/mdm/policy-csp-lanmanworkstation
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,

    [ValidateRange(1, 365)]
    [int]$AuditDays = 30,

    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The collector is one script block so that the same code runs locally and through Invoke-Command.
$collector = {
    param([int]$Days)

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $rows = New-Object -TypeName System.Collections.Generic.List[object]
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $build = [int]$os.BuildNumber
    $isDomainController = ([int]$os.ProductType -eq 2)
    $computer = [System.Environment]::MachineName

    $view = [Microsoft.Win32.RegistryView]::Default
    if ([System.Environment]::Is64BitOperatingSystem) { $view = [Microsoft.Win32.RegistryView]::Registry64 }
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

    function Get-EncryptionTypeName {
        param([int64]$Mask)

        $names = @()
        foreach ($type in @(
                @{ Bit = 0x1; Name = 'DES-CBC-CRC' },
                @{ Bit = 0x2; Name = 'DES-CBC-MD5' },
                @{ Bit = 0x4; Name = 'RC4' },
                @{ Bit = 0x8; Name = 'AES128' },
                @{ Bit = 0x10; Name = 'AES256' }
            )) {
            if (($Mask -band $type.Bit) -ne 0) { $names += $type.Name }
        }
        if ($names.Count -eq 0) { return 'none of DES, RC4 and AES' }
        $names -join ', '
    }

    # Operating system.
    $productTypes = @{ 1 = 'Workstation'; 2 = 'Domain controller'; 3 = 'Server' }
    $productType = 'Unknown'
    if ($productTypes.ContainsKey([int]$os.ProductType)) { $productType = $productTypes[[int]$os.ProductType] }
    Add-Row -Area 'OS' -Setting 'Operating system' -Path 'Win32_OperatingSystem' -Value ('{0} {1}' -f $os.Caption, $os.Version) -State 'Info' -Interpretation ('Build {0}. Product type: {1}.' -f $build, $productType)

    $serverConfig = $null
    if (Get-Command -Name Get-SmbServerConfiguration -ErrorAction SilentlyContinue) {
        try { $serverConfig = Get-SmbServerConfiguration }
        catch { Add-Row -Area 'SMB' -Setting 'SMB server configuration' -Path 'Get-SmbServerConfiguration' -Value '' -State 'Error' -Interpretation $_.Exception.Message }
    }
    $clientConfig = $null
    if (Get-Command -Name Get-SmbClientConfiguration -ErrorAction SilentlyContinue) {
        try { $clientConfig = Get-SmbClientConfiguration }
        catch { Add-Row -Area 'SMB' -Setting 'SMB client configuration' -Path 'Get-SmbClientConfiguration' -Value '' -State 'Error' -Interpretation $_.Exception.Message }
    }

    # SMB1 server.
    if ($null -ne $serverConfig) {
        $smb1Server = [bool]$serverConfig.EnableSMB1Protocol
        if ($smb1Server) {
            Add-Row -Area 'SMB1' -Setting 'SMB1 server' -Path 'Get-SmbServerConfiguration EnableSMB1Protocol' -Value 'True' -State 'Effective' -Interpretation 'The SMB server accepts SMB1 connections.' -Finding 'SMB1_SERVER_ENABLED'
        }
        else {
            Add-Row -Area 'SMB1' -Setting 'SMB1 server' -Path 'Get-SmbServerConfiguration EnableSMB1Protocol' -Value 'False' -State 'Effective' -Interpretation 'The SMB server does not accept SMB1.'
        }
    }
    else {
        # Windows 7 and Windows Server 2008 R2: no SMB cmdlets. A missing SMB1 value means enabled.
        $serverParameters = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
        $raw = Get-RegistryValue -Path $serverParameters -Name 'SMB1'
        $number = ConvertTo-Integer -Value $raw
        $smb1Server = ($null -eq $raw -or ($null -ne $number -and $number -ne 0))
        $state = 'Configured'
        if ($null -eq $raw) { $state = 'NotConfigured' }
        if ($smb1Server) {
            Add-Row -Area 'SMB1' -Setting 'SMB1 server' -Path ('HKLM\{0}\SMB1' -f $serverParameters) -Value (ConvertTo-DisplayValue -Value $raw) -State $state -Interpretation 'The SMB server accepts SMB1. When the value is missing, SMB1 is enabled.' -Finding 'SMB1_SERVER_ENABLED'
        }
        else {
            Add-Row -Area 'SMB1' -Setting 'SMB1 server' -Path ('HKLM\{0}\SMB1' -f $serverParameters) -Value (ConvertTo-DisplayValue -Value $raw) -State $state -Interpretation 'SMB1 is disabled on the SMB server.'
        }
    }

    if ($null -ne $serverConfig -and $serverConfig.PSObject.Properties['AuditSmb1Access']) {
        $audit = [bool]$serverConfig.AuditSmb1Access
        if ($audit) {
            Add-Row -Area 'SMB1' -Setting 'SMB1 access auditing' -Path 'Get-SmbServerConfiguration AuditSmb1Access' -Value 'True' -State 'Effective' -Interpretation 'SMB1 connection attempts are logged as event 3000 in Microsoft-Windows-SMBServer/Audit.'
        }
        else {
            $finding = ''
            if ($smb1Server) { $finding = 'SMB1_AUDIT_OFF' }
            Add-Row -Area 'SMB1' -Setting 'SMB1 access auditing' -Path 'Get-SmbServerConfiguration AuditSmb1Access' -Value 'False' -State 'Effective' -Interpretation 'SMB1 connection attempts are not logged.' -Finding $finding
        }
    }

    $auditLog = 'Microsoft-Windows-SMBServer/Audit'
    try {
        $auditEvents = @(Get-WinEvent -FilterHashtable @{ LogName = $auditLog; Id = 3000; StartTime = (Get-Date).AddDays(-$Days) } -MaxEvents 1000)
        Add-Row -Area 'SMB1' -Setting ('SMB1 connection attempts, last {0} days' -f $Days) -Path ('{0}, event 3000' -f $auditLog) -Value ([string]$auditEvents.Count) -State 'Info' -Interpretation 'Clients tried to use SMB1 (at most 1000 events are counted). Read the events to see which clients they come from.'
    }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
            Add-Row -Area 'SMB1' -Setting ('SMB1 connection attempts, last {0} days' -f $Days) -Path ('{0}, event 3000' -f $auditLog) -Value '0' -State 'Info' -Interpretation 'No SMB1 connection attempts were logged. This means something only when SMB1 auditing is on.'
        }
        else {
            Add-Row -Area 'SMB1' -Setting ('SMB1 connection attempts, last {0} days' -f $Days) -Path ('{0}, event 3000' -f $auditLog) -Value '' -State 'NotChecked' -Interpretation ('Not checked: {0}' -f $_.Exception.Message)
        }
    }

    # SMB1 client: the mrxsmb10 driver.
    $driverPath = 'SYSTEM\CurrentControlSet\Services\mrxsmb10'
    if (-not (Test-RegistryKey -Path $driverPath)) {
        Add-Row -Area 'SMB1' -Setting 'SMB1 client driver (mrxsmb10)' -Path ('HKLM\' + $driverPath) -Value '(not present)' -State 'Info' -Interpretation 'The SMB1 client driver is not installed.'
    }
    else {
        $startRaw = Get-RegistryValue -Path $driverPath -Name 'Start'
        $start = ConvertTo-Integer -Value $startRaw
        $depends = Get-RegistryValue -Path 'SYSTEM\CurrentControlSet\Services\LanmanWorkstation' -Name 'DependOnService'
        $value = 'Start={0}; LanmanWorkstation DependOnService={1}' -f (ConvertTo-DisplayValue -Value $startRaw), (ConvertTo-DisplayValue -Value $depends)
        if ($start -eq 4) {
            Add-Row -Area 'SMB1' -Setting 'SMB1 client driver (mrxsmb10)' -Path ('HKLM\' + $driverPath) -Value $value -State 'Configured' -Interpretation 'The SMB1 client driver is disabled (Start=4).'
        }
        else {
            Add-Row -Area 'SMB1' -Setting 'SMB1 client driver (mrxsmb10)' -Path ('HKLM\' + $driverPath) -Value $value -State 'Configured' -Interpretation 'The SMB1 client driver is installed and not disabled.' -Finding 'SMB1_CLIENT_ENABLED'
        }
    }

    # SMB1 optional feature.
    if (Get-Command -Name Get-WindowsOptionalFeature -ErrorAction SilentlyContinue) {
        try {
            $feature = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol
            if ($null -eq $feature) {
                Add-Row -Area 'SMB1' -Setting 'SMB 1.0/CIFS File Sharing Support feature' -Path 'Get-WindowsOptionalFeature SMB1Protocol' -Value '(not found)' -State 'Info' -Interpretation 'The feature does not exist on this build.'
            }
            elseif ([string]$feature.State -eq 'Enabled') {
                Add-Row -Area 'SMB1' -Setting 'SMB 1.0/CIFS File Sharing Support feature' -Path 'Get-WindowsOptionalFeature SMB1Protocol' -Value 'Enabled' -State 'Effective' -Interpretation 'The SMB1 feature is installed.' -Finding 'SMB1_FEATURE_INSTALLED'
            }
            else {
                Add-Row -Area 'SMB1' -Setting 'SMB 1.0/CIFS File Sharing Support feature' -Path 'Get-WindowsOptionalFeature SMB1Protocol' -Value ([string]$feature.State) -State 'Effective' -Interpretation 'The SMB1 feature is not installed.'
            }
        }
        catch {
            Add-Row -Area 'SMB1' -Setting 'SMB 1.0/CIFS File Sharing Support feature' -Path 'Get-WindowsOptionalFeature SMB1Protocol' -Value '' -State 'NotChecked' -Interpretation ('Not checked: {0} The check needs an elevated session.' -f $_.Exception.Message)
        }
    }

    # SMB signing.
    if ($null -ne $serverConfig) {
        if ([bool]$serverConfig.RequireSecuritySignature) {
            Add-Row -Area 'SMB' -Setting 'SMB server requires signing' -Path 'Get-SmbServerConfiguration RequireSecuritySignature' -Value 'True' -State 'Effective' -Interpretation 'The SMB server requires signing.'
        }
        else {
            Add-Row -Area 'SMB' -Setting 'SMB server requires signing' -Path 'Get-SmbServerConfiguration RequireSecuritySignature' -Value 'False' -State 'Effective' -Interpretation 'The SMB server does not require signing. Domain controllers require it by default. Microsoft documents that Windows 11 24H2 Enterprise, Pro and Education also require it, and that Windows Server 2025 requires signing for outbound connections only.' -Finding 'SMB_SERVER_SIGNING_NOT_REQUIRED'
        }
    }
    else {
        Add-Row -Area 'SMB' -Setting 'SMB server requires signing' -Path 'Group Policy' -Value '' -State 'NotChecked' -Interpretation 'Get-SmbServerConfiguration is not available. Check the policy "Microsoft network server: Digitally sign communications (always)".'
    }
    if ($null -ne $clientConfig) {
        if ([bool]$clientConfig.RequireSecuritySignature) {
            Add-Row -Area 'SMB' -Setting 'SMB client requires signing' -Path 'Get-SmbClientConfiguration RequireSecuritySignature' -Value 'True' -State 'Effective' -Interpretation 'The SMB client requires signing.'
        }
        else {
            Add-Row -Area 'SMB' -Setting 'SMB client requires signing' -Path 'Get-SmbClientConfiguration RequireSecuritySignature' -Value 'False' -State 'Effective' -Interpretation 'The SMB client does not require signing. Windows 11 24H2 (except Home) and Windows Server 2025 require it by default. Earlier versions require it by default only for the SYSVOL and NETLOGON shares on domain controllers.' -Finding 'SMB_CLIENT_SIGNING_NOT_REQUIRED'
        }
    }
    else {
        Add-Row -Area 'SMB' -Setting 'SMB client requires signing' -Path 'Group Policy' -Value '' -State 'NotChecked' -Interpretation 'Get-SmbClientConfiguration is not available. Check the policy "Microsoft network client: Digitally sign communications (always)".'
    }

    # SMB guest access and NTLM blocking in the SMB client.
    $guestPolicyPath = 'SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation'
    $guestPolicyRaw = Get-RegistryValue -Path $guestPolicyPath -Name 'AllowInsecureGuestAuth'
    $guestPolicy = ConvertTo-Integer -Value $guestPolicyRaw
    $guestEffective = $null
    if ($null -ne $clientConfig -and $clientConfig.PSObject.Properties['EnableInsecureGuestLogons']) { $guestEffective = [bool]$clientConfig.EnableInsecureGuestLogons }
    $guestEffectiveText = '(not available)'
    if ($null -ne $guestEffective) { $guestEffectiveText = [string]$guestEffective }
    $value = 'EnableInsecureGuestLogons={0}; AllowInsecureGuestAuth policy={1}' -f $guestEffectiveText, (ConvertTo-DisplayValue -Value $guestPolicyRaw)
    if ($guestEffective -eq $true -or $guestPolicy -eq 1) {
        Add-Row -Area 'SMB' -Setting 'SMB client insecure guest logons' -Path ('Get-SmbClientConfiguration; HKLM\{0}\AllowInsecureGuestAuth' -f $guestPolicyPath) -Value $value -State 'Effective' -Interpretation 'The SMB client accepts guest logons without authentication. The Windows Server 2025 security baseline expects AllowInsecureGuestAuth to be 0.' -Finding 'SMB_INSECURE_GUEST_ALLOWED'
    }
    elseif ($null -eq $guestEffective -and $null -eq $guestPolicyRaw) {
        Add-Row -Area 'SMB' -Setting 'SMB client insecure guest logons' -Path ('HKLM\{0}\AllowInsecureGuestAuth' -f $guestPolicyPath) -Value $value -State 'NotConfigured' -Interpretation 'No policy is set, and this version does not report the effective value.'
    }
    else {
        Add-Row -Area 'SMB' -Setting 'SMB client insecure guest logons' -Path ('Get-SmbClientConfiguration; HKLM\{0}\AllowInsecureGuestAuth' -f $guestPolicyPath) -Value $value -State 'Effective' -Interpretation 'Insecure guest logons are not allowed.'
    }
    if ($null -ne $clientConfig -and $clientConfig.PSObject.Properties['BlockNTLM']) {
        if ([bool]$clientConfig.BlockNTLM) {
            Add-Row -Area 'SMB' -Setting 'SMB client blocks NTLM' -Path 'Get-SmbClientConfiguration BlockNTLM' -Value 'True' -State 'Effective' -Interpretation 'The SMB client does not use NTLM for outbound connections.'
        }
        else {
            Add-Row -Area 'SMB' -Setting 'SMB client blocks NTLM' -Path 'Get-SmbClientConfiguration BlockNTLM' -Value 'False' -State 'Effective' -Interpretation 'The SMB client may use NTLM for outbound connections.'
        }
    }

    # LAN Manager authentication level.
    $lsa = 'SYSTEM\CurrentControlSet\Control\Lsa'
    $levelText = @{
        0 = 'the computer sends LM and NTLM responses'
        1 = 'the computer sends LM and NTLM responses, with NTLMv2 session security if negotiated'
        2 = 'the computer sends NTLM responses only'
        3 = 'the computer sends NTLMv2 responses only'
        4 = 'the computer sends NTLMv2 responses only, and domain controllers refuse LM'
        5 = 'the computer sends NTLMv2 responses only, and domain controllers refuse LM and NTLM'
    }
    $raw = Get-RegistryValue -Path $lsa -Name 'LmCompatibilityLevel'
    $level = ConvertTo-Integer -Value $raw
    $path = 'HKLM\{0}\LmCompatibilityLevel' -f $lsa
    if ($null -eq $raw) {
        Add-Row -Area 'NTLM' -Setting 'LAN Manager authentication level' -Path $path -Value '(not set)' -State 'NotConfigured' -Interpretation 'Not configured. The documented default is 3: the computer sends NTLMv2 responses only, and domain controllers still accept LM and NTLM.' -Finding 'LM_COMPAT_BELOW_5'
    }
    elseif ($null -eq $level -or $level -lt 0 -or $level -gt 5) {
        Add-Row -Area 'NTLM' -Setting 'LAN Manager authentication level' -Path $path -Value (ConvertTo-DisplayValue -Value $raw) -State 'Configured' -Interpretation 'The value is outside the documented range 0 to 5.'
    }
    else {
        $finding = ''
        if ($level -le 2) { $finding = 'LM_OR_NTLMV1_SENT' }
        elseif ($level -le 4) { $finding = 'LM_COMPAT_BELOW_5' }
        Add-Row -Area 'NTLM' -Setting 'LAN Manager authentication level' -Path $path -Value (ConvertTo-DisplayValue -Value $raw) -State 'Configured' -Interpretation ('Level {0}: {1}.' -f $level, $levelText[[int]$level]) -Finding $finding
    }

    # Minimum NTLM session security.
    $msv = $lsa + '\MSV1_0'
    foreach ($item in @(
            @{ Name = 'NTLMMinClientSec'; Setting = 'Minimum NTLM session security, client' },
            @{ Name = 'NTLMMinServerSec'; Setting = 'Minimum NTLM session security, server' }
        )) {
        $raw = Get-RegistryValue -Path $msv -Name $item.Name
        $number = ConvertTo-Integer -Value $raw
        $path = 'HKLM\{0}\{1}' -f $msv, $item.Name
        if ($null -ne $raw -and $null -eq $number) {
            Add-Row -Area 'NTLM' -Setting $item.Setting -Path $path -Value (ConvertTo-DisplayValue -Value $raw) -State 'Configured' -Interpretation 'The value is not a number.'
            continue
        }
        $state = 'Configured'
        $prefix = ''
        if ($null -eq $raw) {
            # Documented default: 536870912, which requires 128-bit encryption only.
            $number = 536870912
            $state = 'NotConfigured'
            $prefix = 'Not configured; the documented default is 536870912. '
        }
        $requiresV2 = (($number -band 0x80000) -ne 0)
        $requires128 = (($number -band 0x20000000) -ne 0)
        $interpretation = '{0}NTLMv2 session security required: {1}. 128-bit encryption required: {2}.' -f $prefix, $requiresV2, $requires128
        $finding = ''
        if (-not ($requiresV2 -and $requires128)) { $finding = 'NTLM_MIN_SESSION_SECURITY_WEAK' }
        Add-Row -Area 'NTLM' -Setting $item.Setting -Path $path -Value (ConvertTo-DisplayValue -Value $raw) -State $state -Interpretation $interpretation -Finding $finding
    }

    # LDAP client signing.
    $ldapClientPath = 'SYSTEM\CurrentControlSet\Services\LDAP'
    $raw = Get-RegistryValue -Path $ldapClientPath -Name 'LDAPClientIntegrity'
    $number = ConvertTo-Integer -Value $raw
    $path = 'HKLM\{0}\LDAPClientIntegrity' -f $ldapClientPath
    if ($null -eq $raw) {
        Add-Row -Area 'LDAP' -Setting 'LDAP client signing' -Path $path -Value '(not set)' -State 'NotConfigured' -Interpretation 'Not configured. The default is 1: the client negotiates signing.'
    }
    elseif ($number -eq 0) {
        Add-Row -Area 'LDAP' -Setting 'LDAP client signing' -Path $path -Value (ConvertTo-DisplayValue -Value $raw) -State 'Configured' -Interpretation 'Set to 0: the LDAP client does not request signing.' -Finding 'LDAP_CLIENT_SIGNING_NONE'
    }
    elseif ($number -eq 1) {
        Add-Row -Area 'LDAP' -Setting 'LDAP client signing' -Path $path -Value (ConvertTo-DisplayValue -Value $raw) -State 'Configured' -Interpretation 'Set to 1: the client negotiates signing.'
    }
    elseif ($number -eq 2) {
        Add-Row -Area 'LDAP' -Setting 'LDAP client signing' -Path $path -Value (ConvertTo-DisplayValue -Value $raw) -State 'Configured' -Interpretation 'Set to 2: the client requires signing.'
    }
    else {
        Add-Row -Area 'LDAP' -Setting 'LDAP client signing' -Path $path -Value (ConvertTo-DisplayValue -Value $raw) -State 'Configured' -Interpretation 'The value is outside the documented range 0 to 2.'
    }

    # Domain controllers: LDAP channel binding, LDAP signing enforcement and the Kerberos default.
    if ($isDomainController) {
        $ntds = 'SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
        $raw = Get-RegistryValue -Path $ntds -Name 'LdapEnforceChannelBinding'
        $number = ConvertTo-Integer -Value $raw
        $path = 'HKLM\{0}\LdapEnforceChannelBinding' -f $ntds
        $bindingText = @{ 0 = 'never'; 1 = 'when supported'; 2 = 'always' }
        if ($null -eq $raw) {
            Add-Row -Area 'LDAP' -Setting 'LDAP channel binding' -Path $path -Value '(not set)' -State 'NotConfigured' -Interpretation 'Not configured. The Windows Server 2025 security baseline expects 2 (always).' -Finding 'LDAP_CHANNEL_BINDING_NOT_ALWAYS'
        }
        elseif ($number -eq 2) {
            Add-Row -Area 'LDAP' -Setting 'LDAP channel binding' -Path $path -Value (ConvertTo-DisplayValue -Value $raw) -State 'Configured' -Interpretation 'Set to 2: channel binding is always required.'
        }
        else {
            $meaning = 'outside the documented range'
            if ($null -ne $number -and $number -ge 0 -and $number -le 2) { $meaning = $bindingText[[int]$number] }
            Add-Row -Area 'LDAP' -Setting 'LDAP channel binding' -Path $path -Value (ConvertTo-DisplayValue -Value $raw) -State 'Configured' -Interpretation ('Channel binding: {0}. The Windows Server 2025 security baseline expects 2 (always).' -f $meaning) -Finding 'LDAP_CHANNEL_BINDING_NOT_ALWAYS'
        }

        if ($build -ge 26100) {
            $raw = Get-RegistryValue -Path $ntds -Name 'LDAPServerEnforceIntegrity'
            $number = ConvertTo-Integer -Value $raw
            $path = 'HKLM\{0}\LDAPServerEnforceIntegrity' -f $ntds
            if ($null -eq $raw) {
                Add-Row -Area 'LDAP' -Setting 'LDAP signing enforcement' -Path $path -Value '(not set)' -State 'NotConfigured' -Interpretation 'Not configured. Microsoft documents that on new Windows Server 2025 deployments this has the same effect as enabled, and that in-place upgrades keep the earlier policy. The Windows Server 2025 security baseline expects 1.'
            }
            elseif ($number -eq 0) {
                Add-Row -Area 'LDAP' -Setting 'LDAP signing enforcement' -Path $path -Value (ConvertTo-DisplayValue -Value $raw) -State 'Configured' -Interpretation 'Set to 0: the domain controller does not enforce LDAP signing.' -Finding 'LDAP_SIGNING_ENFORCEMENT_DISABLED'
            }
            elseif ($number -eq 1) {
                Add-Row -Area 'LDAP' -Setting 'LDAP signing enforcement' -Path $path -Value (ConvertTo-DisplayValue -Value $raw) -State 'Configured' -Interpretation 'Set to 1, as the Windows Server 2025 security baseline expects.'
            }
            else {
                Add-Row -Area 'LDAP' -Setting 'LDAP signing enforcement' -Path $path -Value (ConvertTo-DisplayValue -Value $raw) -State 'Configured' -Interpretation 'Set to a value other than 0 or 1. The Windows Server 2025 security baseline expects 1.'
            }
        }
        Add-Row -Area 'LDAP' -Setting 'LDAP server signing requirement' -Path 'Group Policy' -Value '' -State 'NotChecked' -Interpretation 'Not read by this script. Check the policy "Domain controller: LDAP server signing requirements" and the Directory Service events 2886 to 2889, which report LDAP binds without signing.'

        $kdcPath = 'SYSTEM\CurrentControlSet\Services\KDC'
        $raw = Get-RegistryValue -Path $kdcPath -Name 'DefaultDomainSupportedEncTypes'
        $number = ConvertTo-Integer -Value $raw
        $path = 'HKLM\{0}\DefaultDomainSupportedEncTypes' -f $kdcPath
        if ($null -eq $raw) {
            Add-Row -Area 'Kerberos' -Setting 'KDC default encryption types' -Path $path -Value '(not set)' -State 'NotConfigured' -Interpretation 'Not set. The KDC uses its built-in default for accounts without msDS-SupportedEncryptionTypes. Microsoft documents that this default is AES only (0x18) from the April 2026 Windows security update, and that the July 2026 update removes the temporary rollback setting (KB5073381). A domain controller without these updates still assumes RC4. Check the update level, and read events 4768 and 4769 for RC4 tickets.'
        }
        elseif ($null -eq $number) {
            Add-Row -Area 'Kerberos' -Setting 'KDC default encryption types' -Path $path -Value (ConvertTo-DisplayValue -Value $raw) -State 'Configured' -Interpretation 'The value is not a number.'
        }
        else {
            $finding = ''
            if (($number -band 0x7) -ne 0) { $finding = 'KERBEROS_RC4_OR_DES_ALLOWED' }
            Add-Row -Area 'Kerberos' -Setting 'KDC default encryption types' -Path $path -Value (ConvertTo-DisplayValue -Value $raw) -State 'Configured' -Interpretation ('Accounts without msDS-SupportedEncryptionTypes are assumed to support: {0}.' -f (Get-EncryptionTypeName -Mask $number)) -Finding $finding
        }
    }

    # Kerberos encryption types allowed by policy on this computer.
    $kerberosPolicy = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters'
    $raw = Get-RegistryValue -Path $kerberosPolicy -Name 'SupportedEncryptionTypes'
    $number = ConvertTo-Integer -Value $raw
    $path = 'HKLM\{0}\SupportedEncryptionTypes' -f $kerberosPolicy
    if ($null -eq $raw) {
        Add-Row -Area 'Kerberos' -Setting 'Kerberos encryption types allowed by policy' -Path $path -Value '(not set)' -State 'NotConfigured' -Interpretation 'Not set by policy. The operating system default applies.'
    }
    elseif ($null -eq $number) {
        Add-Row -Area 'Kerberos' -Setting 'Kerberos encryption types allowed by policy' -Path $path -Value (ConvertTo-DisplayValue -Value $raw) -State 'Configured' -Interpretation 'The value is not a number.'
    }
    else {
        $finding = ''
        if (($number -band 0x7) -ne 0) { $finding = 'KERBEROS_RC4_OR_DES_ALLOWED' }
        Add-Row -Area 'Kerberos' -Setting 'Kerberos encryption types allowed by policy' -Path $path -Value (ConvertTo-DisplayValue -Value $raw) -State 'Configured' -Interpretation ('Allowed: {0}.' -f (Get-EncryptionTypeName -Mask $number)) -Finding $finding
    }

    # LLMNR.
    $dnsPolicy = 'SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
    $raw = Get-RegistryValue -Path $dnsPolicy -Name 'EnableMulticast'
    $number = ConvertTo-Integer -Value $raw
    $path = 'HKLM\{0}\EnableMulticast' -f $dnsPolicy
    if ($null -ne $number -and $number -eq 0) {
        Add-Row -Area 'NameResolution' -Setting 'LLMNR' -Path $path -Value (ConvertTo-DisplayValue -Value $raw) -State 'Configured' -Interpretation 'LLMNR is turned off by policy.'
    }
    elseif ($null -eq $raw) {
        Add-Row -Area 'NameResolution' -Setting 'LLMNR' -Path $path -Value '(not set)' -State 'NotConfigured' -Interpretation 'Not configured: LLMNR is on.' -Finding 'LLMNR_ENABLED'
    }
    else {
        Add-Row -Area 'NameResolution' -Setting 'LLMNR' -Path $path -Value (ConvertTo-DisplayValue -Value $raw) -State 'Configured' -Interpretation 'LLMNR is on.' -Finding 'LLMNR_ENABLED'
    }

    # NetBIOS over TCP/IP per network adapter.
    $netbiosText = @{
        0 = 'use the setting from the DHCP server; NetBIOS is enabled when the address is static or DHCP gives no setting'
        1 = 'enabled'
        2 = 'disabled'
    }
    foreach ($adapter in @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = TRUE')) {
        $option = $adapter.TcpipNetbiosOptions
        $setting = 'NetBIOS over TCP/IP: {0}' -f $adapter.Description
        $source = 'Win32_NetworkAdapterConfiguration TcpipNetbiosOptions'
        if ($null -eq $option) {
            Add-Row -Area 'NameResolution' -Setting $setting -Path $source -Value '(not reported)' -State 'Info' -Interpretation 'The adapter does not report a NetBIOS setting.'
        }
        elseif ([int]$option -eq 2) {
            Add-Row -Area 'NameResolution' -Setting $setting -Path $source -Value '2' -State 'Effective' -Interpretation 'NetBIOS over TCP/IP is disabled.'
        }
        else {
            $meaning = 'outside the documented range'
            if ([int64]$option -ge 0 -and [int64]$option -le 2) { $meaning = $netbiosText[[int]$option] }
            Add-Row -Area 'NameResolution' -Setting $setting -Path $source -Value ([string]$option) -State 'Effective' -Interpretation ('NetBIOS over TCP/IP: {0}.' -f $meaning) -Finding 'NETBIOS_NOT_DISABLED'
        }
    }

    # Legacy network services.
    $legacyServices = @(
        @{ Name = 'TlntSvr'; Purpose = 'Telnet server: a remote shell in clear text.' },
        @{ Name = 'MSFTPSVC'; Purpose = 'FTP Publishing Service from older IIS versions: clear text unless FTPS is used.' },
        @{ Name = 'ftpsvc'; Purpose = 'Microsoft FTP Service (IIS): clear text unless FTPS is configured.' },
        @{ Name = 'SNMP'; Purpose = 'SNMP Service: SNMP versions 1 and 2c send the community string in clear text.' },
        @{ Name = 'SNMPTRAP'; Purpose = 'SNMP Trap service: receives SNMP traps.' },
        @{ Name = 'SimpTcp'; Purpose = 'Simple TCP/IP Services: echo, discard, daytime, quote of the day and character generator.' },
        @{ Name = 'LPDSVC'; Purpose = 'LPD Print Service for line printer clients.' }
    )
    $filter = (@($legacyServices | ForEach-Object { "Name='{0}'" -f $_.Name }) -join ' OR ')
    $installed = @(Get-CimInstance -ClassName Win32_Service -Filter $filter)
    if ($installed.Count -eq 0) {
        Add-Row -Area 'Service' -Setting 'Legacy network services' -Path 'Win32_Service' -Value '(none installed)' -State 'Info' -Interpretation ('None of these services is installed: {0}.' -f (@($legacyServices | ForEach-Object { $_.Name }) -join ', '))
    }
    foreach ($service in $installed) {
        $purpose = @($legacyServices | Where-Object { $_.Name -eq $service.Name } | ForEach-Object { $_.Purpose }) -join ' '
        $value = 'State={0}; StartMode={1}' -f $service.State, $service.StartMode
        $finding = ''
        if ($service.State -eq 'Running') { $finding = 'LEGACY_SERVICE_RUNNING' }
        elseif ($service.StartMode -ne 'Disabled') { $finding = 'LEGACY_SERVICE_INSTALLED' }
        Add-Row -Area 'Service' -Setting ('{0} ({1})' -f $service.Name, $service.DisplayName) -Path 'Win32_Service' -Value $value -State 'Effective' -Interpretation $purpose -Finding $finding
    }

    $hklm.Close()
    $rows
}

$properties = @('ComputerName', 'OSBuild', 'Area', 'Setting', 'Path', 'Value', 'State', 'Interpretation', 'Finding')
$results = New-Object -TypeName System.Collections.Generic.List[object]

if ($ComputerName) {
    foreach ($computer in $ComputerName) {
        try {
            $remote = Invoke-Command -ComputerName $computer -ScriptBlock $collector -ArgumentList $AuditDays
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
        throw 'This script reads the Windows configuration. Run it on Windows, or use -ComputerName to read Windows computers over PowerShell remoting.'
    }
    foreach ($record in (& $collector -Days $AuditDays)) { $results.Add($record) }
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
