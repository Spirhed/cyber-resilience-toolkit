#Requires -Version 5.1

<#
.SYNOPSIS
    Takes a read-only snapshot of core hardening settings on Windows computers: Microsoft Defender
    Antivirus, Windows Firewall, BitLocker, Secure Boot, LSA protection, Credential Guard, WDigest,
    Remote Desktop, Windows PowerShell 2.0, Windows LAPS and the built-in Administrator account.

.DESCRIPTION
    For each computer the script reads each setting with built-in cmdlets, CIM classes or read-only
    registry access, and compares it with the expected value. Use it on computers that are not
    onboarded to Microsoft Defender for Endpoint, or to confirm on the computer itself what CFG-MDE-01
    to CFG-MDE-03 report. Protocol settings (SMB1, SMB signing, NTLM, LDAP, LLMNR, NetBIOS and TLS) are
    not read here: use Get-LegacyProtocolStatus.ps1 and Get-SchannelConfiguration.ps1 in
    ../06-tls-and-legacy-protocols/. Nothing is changed.

    WHY IT MATTERS
    These controls limit what an attacker can do after the first foothold. Defender Antivirus with
    real-time and tamper protection stops known malware, the firewall blocks unwanted inbound
    connections, BitLocker protects data on a lost or stolen disk, and Secure Boot protects the start of
    Windows. LSA protection, Credential Guard and WDigest turned off keep credentials in memory out of
    reach. Windows LAPS gives each computer its own local administrator password, so one stolen password
    does not open every computer. Remote Desktop without Network Level Authentication gives attackers an
    easier way in. A control that was on when a computer was installed can be off today. NSM ICT
    Security Principles 2.3.4 and 2.3.5 ask organisations to establish standard security configurations
    and to verify that the active configurations comply with them, 2.3.8 not to deactivate exploit
    protection functions, and 2.4.4 to activate the firewall on all clients and servers.

    HOW TO READ THE RESULT
    One row per check and computer. Area groups the rows: OS, Defender, Firewall, BitLocker, SecureBoot,
    Credentials, RemoteDesktop, PowerShell, LAPS and Accounts. Value is what the computer reports and
    Expected is what the check looks for. Status is one of:
      OK            The value meets the expectation.
      Finding       The value does not meet the expectation.
      Info          Context, or a value that needs a decision, for example Remote Desktop that is
                    allowed. The Defender checks are Info when Defender Antivirus is not in active mode,
                    because another antivirus product is then expected to protect the computer.
      NotAvailable  The value could not be read, for example Secure Boot on a computer without UEFI, or
                    a check that needs elevation. Note says why.
      Error         The computer could not be read at all.
    Note explains the row. Source says where the value was read.

    WHAT TO DO NEXT
    1. Count the findings per check across all computers. A finding on many computers points to a
       missing or broken baseline, not to single computers: fix the baseline in Intune or Group Policy.
    2. Find out why Defender, the firewall or BitLocker is off before you turn it on again. A control
       that was turned off can also be a sign of tampering.
    3. Turn on Windows LAPS with a backup directory, and disable the built-in Administrator account where
       it is not needed.
    4. Require Network Level Authentication for Remote Desktop, allow Remote Desktop only where it is
       needed, and remove Windows PowerShell 2.0 where it is still installed.
    5. Turn on LSA protection, and Credential Guard where the edition and hardware allow it. Test first:
       LSA protection stops LSA plug-ins and drivers that are not signed from loading, and Credential
       Guard blocks some older authentication methods. The LSA protection link describes an audit mode.
    6. Keep the CSV as evidence for the plan tasks reduce-exposure and validate-security (see
       docs/plan-mapping.md), and run the script again after each change to show that the gap is closed.

.PARAMETER ComputerName
    One or more remote computers to read, using PowerShell remoting (WinRM). When omitted, the local
    computer is read.

.PARAMETER MaxSignatureAgeDays
    Highest accepted age of the Defender Antivirus signatures, in days. Default 7. This is a choice of
    this toolkit, not a Microsoft value: set it to what your own standard says.

.PARAMETER OutputPath
    Optional path to a CSV file. The objects are also written to the pipeline.

.EXAMPLE
    .\Get-HardeningSnapshot.ps1 | Where-Object Status -eq 'Finding' | Format-Table Area, Check, Value, Expected -AutoSize

    Reads the local computer and shows the findings.

.EXAMPLE
    .\Get-HardeningSnapshot.ps1 -ComputerName srv01.example.com, srv02.example.com -OutputPath .\out\hardening.csv

    Reads two servers over PowerShell remoting and saves the result as CSV.

.EXAMPLE
    Import-Csv .\out\hardening.csv | Where-Object Status -eq 'Finding' | Group-Object Check | Sort-Object Count -Descending | Select-Object Count, Name

    Counts each finding across all computers in a saved result.

.OUTPUTS
    PSCustomObject with ComputerName, Area, Check, Value, Expected, Status, Note, Source.

.NOTES
    ID          : CFG-PS-01
    Category    : 07-secure-configuration
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-07)
    Requires    : Windows PowerShell 5.1 or PowerShell 7, on Windows. Run as a local administrator:
                  without elevation some checks cannot read their value and say NotAvailable. The
                  Defender checks need the Defender module (Get-MpComputerStatus). Remote computers need
                  PowerShell remoting and local administrator rights.
    Changes     : None. Read-only. Registry keys are opened read-only.
    Network     : Only when -ComputerName is used (WinRM to the named computers).
    Maps to     : Plan: reduce-exposure, validate-security | Scorecard: Mitigation latency |
                  NIST CSF 2.0: PR.PS-01, PR.DS-01 | NSM: 2.3.4, 2.3.5, 2.3.8, 2.4.4
    Limitations : A snapshot of one moment, read from the computer itself. A value set by Intune, by
                  Group Policy or by hand looks the same. The Defender rows describe Microsoft Defender
                  Antivirus only; other antivirus products are not read. Firewall rules are not read,
                  only whether each profile is on. BitLocker is checked for the operating system volume
                  only. The LAPS row shows which policy source is in use and its backup directory, not
                  whether a password was actually backed up; legacy Microsoft LAPS settings are not read.
                  The Windows PowerShell 2.0 state is shown as Windows reports it, without a verdict. On
                  domain controllers the built-in Administrator account is a domain account and is not
                  checked.
    Validation  : static-checked 2026-12-07. Not run on Windows by the maintainers.

.LINK
    https://learn.microsoft.com/powershell/module/defender/get-mpcomputerstatus

.LINK
    https://learn.microsoft.com/defender-endpoint/microsoft-defender-antivirus-windows

.LINK
    https://learn.microsoft.com/powershell/module/netsecurity/get-netfirewallprofile

.LINK
    https://learn.microsoft.com/windows/win32/secprov/win32-encryptablevolume

.LINK
    https://learn.microsoft.com/powershell/module/secureboot/confirm-securebootuefi

.LINK
    https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection

.LINK
    https://learn.microsoft.com/windows/security/identity-protection/credential-guard/

.LINK
    https://learn.microsoft.com/windows/security/identity-protection/credential-guard/configure

.LINK
    https://learn.microsoft.com/azure/governance/policy/samples/guest-configuration-baseline-windows

.LINK
    https://learn.microsoft.com/troubleshoot/windows-server/remote/remote-desktop-cannot-connect-remote-computer

.LINK
    https://learn.microsoft.com/windows/whats-new/removed-features

.LINK
    https://learn.microsoft.com/windows-server/identity/laps/laps-management-policy-settings

.LINK
    https://learn.microsoft.com/windows/win32/cimwin32prov/win32-useraccount
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,

    [ValidateRange(1, 365)]
    [int]$MaxSignatureAgeDays = 7,

    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The collector is one script block so that the same code runs locally and through Invoke-Command.
$collector = {
    param([int]$SignatureAgeLimit)

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $rows = New-Object -TypeName System.Collections.Generic.List[object]
    $computer = [System.Environment]::MachineName

    $view = [Microsoft.Win32.RegistryView]::Default
    if ([System.Environment]::Is64BitOperatingSystem) { $view = [Microsoft.Win32.RegistryView]::Registry64 }
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)

    function Add-Row {
        param(
            [string]$Area,
            [string]$Check,
            [string]$Value = '',
            [string]$Expected = '',
            [string]$Status,
            [string]$Note = '',
            [string]$Source = ''
        )

        $rows.Add([pscustomobject]@{
                ComputerName = $computer
                Area         = $Area
                Check        = $Check
                Value        = $Value
                Expected     = $Expected
                Status       = $Status
                Note         = $Note
                Source       = $Source
            })
    }

    function Get-RegistryValue {
        param([string]$Path, [string]$Name)

        $key = $hklm.OpenSubKey($Path, $false)
        if ($null -eq $key) { return $null }
        try { , $key.GetValue($Name, $null) }
        finally { $key.Close() }
    }

    function Test-RegistryKeyHasValue {
        param([string]$Path)

        $key = $hklm.OpenSubKey($Path, $false)
        if ($null -eq $key) { return $false }
        try { $key.ValueCount -gt 0 }
        finally { $key.Close() }
    }

    function Get-PropertyValue {
        param([object]$InputObject, [string]$Name)

        if ($null -eq $InputObject) { return $null }
        $property = $InputObject.PSObject.Properties[$Name]
        if ($null -eq $property) { return $null }
        $property.Value
    }

    function Get-ValueName {
        param([hashtable]$Map, [object]$Value)

        if ($null -eq $Value) { return '(not reported)' }
        $name = $Map[[int]$Value]
        if ($null -eq $name) { $name = 'unknown value' }
        '{0} ({1})' -f $Value, $name
    }

    # Operating system. ProductType 2 is a domain controller.
    $isDomainController = $false
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem
        $isDomainController = ([int]$os.ProductType -eq 2)
        Add-Row -Area 'OS' -Check 'Operating system' -Value ('{0} (build {1})' -f $os.Caption, $os.BuildNumber) -Status 'Info' -Note ('Domain controller: {0}' -f $isDomainController) -Source 'Win32_OperatingSystem'
    }
    catch {
        Add-Row -Area 'OS' -Check 'Operating system' -Status 'NotAvailable' -Note $_.Exception.Message -Source 'Win32_OperatingSystem'
    }

    # Microsoft Defender Antivirus. AMRunningMode Normal is active mode. In passive or EDR block mode
    # another antivirus product is expected to protect the computer, so the other rows become Info.
    $mpStatus = $null
    try {
        $mpStatus = Get-MpComputerStatus
    }
    catch {
        Add-Row -Area 'Defender' -Check 'Defender Antivirus status' -Status 'NotAvailable' -Note ('Could not read the Defender status: {0}' -f $_.Exception.Message) -Source 'Get-MpComputerStatus'
    }
    if ($null -ne $mpStatus) {
        $mode = [string](Get-PropertyValue -InputObject $mpStatus -Name 'AMRunningMode')
        $isActive = ($mode -eq 'Normal')
        $failStatus = 'Finding'
        if ($isActive) {
            Add-Row -Area 'Defender' -Check 'Running mode' -Value $mode -Expected 'Normal' -Status 'OK' -Note 'Defender Antivirus is the active antivirus.' -Source 'Get-MpComputerStatus AMRunningMode'
        }
        else {
            $failStatus = 'Info'
            Add-Row -Area 'Defender' -Check 'Running mode' -Value $mode -Expected 'Normal' -Status 'Info' -Note 'Defender Antivirus is not in active mode. Check that another antivirus product protects this computer. The other Defender rows are Info.' -Source 'Get-MpComputerStatus AMRunningMode'
        }

        $flagChecks = @(
            @{ Check = 'Antivirus enabled'; Name = 'AntivirusEnabled' },
            @{ Check = 'Real-time protection'; Name = 'RealTimeProtectionEnabled' },
            @{ Check = 'Tamper protection'; Name = 'IsTamperProtected' }
        )
        foreach ($flagCheck in $flagChecks) {
            $flag = Get-PropertyValue -InputObject $mpStatus -Name $flagCheck.Name
            $source = 'Get-MpComputerStatus {0}' -f $flagCheck.Name
            if ($null -eq $flag) {
                Add-Row -Area 'Defender' -Check $flagCheck.Check -Expected 'True' -Status 'NotAvailable' -Note 'This Defender version does not report the value.' -Source $source
            }
            elseif ($flag -eq $true) {
                Add-Row -Area 'Defender' -Check $flagCheck.Check -Value 'True' -Expected 'True' -Status 'OK' -Source $source
            }
            else {
                Add-Row -Area 'Defender' -Check $flagCheck.Check -Value ([string]$flag) -Expected 'True' -Status $failStatus -Note 'The protection is off.' -Source $source
            }
        }

        $signatureAge = Get-PropertyValue -InputObject $mpStatus -Name 'AntivirusSignatureAge'
        $expectedAge = '{0} days or less' -f $SignatureAgeLimit
        if ($null -eq $signatureAge) {
            Add-Row -Area 'Defender' -Check 'Signature age (days)' -Expected $expectedAge -Status 'NotAvailable' -Note 'This Defender version does not report the value.' -Source 'Get-MpComputerStatus AntivirusSignatureAge'
        }
        elseif ([int]$signatureAge -le $SignatureAgeLimit) {
            Add-Row -Area 'Defender' -Check 'Signature age (days)' -Value ([string]$signatureAge) -Expected $expectedAge -Status 'OK' -Source 'Get-MpComputerStatus AntivirusSignatureAge'
        }
        else {
            Add-Row -Area 'Defender' -Check 'Signature age (days)' -Value ([string]$signatureAge) -Expected $expectedAge -Status $failStatus -Note 'The signatures are older than the limit. Check the update source and that the computer can reach it.' -Source 'Get-MpComputerStatus AntivirusSignatureAge'
        }
    }

    # Windows Firewall, as in force now (ActiveStore), per profile.
    try {
        $firewallProfiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
        foreach ($firewallProfile in $firewallProfiles) {
            $enabled = [string]$firewallProfile.Enabled
            $check = '{0} profile enabled' -f $firewallProfile.Name
            if ($enabled -eq 'True' -or $enabled -eq '1') {
                Add-Row -Area 'Firewall' -Check $check -Value $enabled -Expected 'True' -Status 'OK' -Source 'Get-NetFirewallProfile -PolicyStore ActiveStore'
            }
            else {
                Add-Row -Area 'Firewall' -Check $check -Value $enabled -Expected 'True' -Status 'Finding' -Note 'The firewall is off for this profile.' -Source 'Get-NetFirewallProfile -PolicyStore ActiveStore'
            }
        }
    }
    catch {
        Add-Row -Area 'Firewall' -Check 'Firewall profiles' -Status 'NotAvailable' -Note $_.Exception.Message -Source 'Get-NetFirewallProfile -PolicyStore ActiveStore'
    }

    # BitLocker on the operating system volume.
    $bitLockerSource = 'Win32_EncryptableVolume (root\CIMV2\Security\MicrosoftVolumeEncryption)'
    $systemDrive = $env:SystemDrive
    try {
        $volume = @(Get-CimInstance -Namespace 'root\CIMV2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -Filter ("DriveLetter = '{0}'" -f $systemDrive)) | Select-Object -First 1
        $protection = Get-PropertyValue -InputObject $volume -Name 'ProtectionStatus'
        if ($null -eq $protection) {
            Add-Row -Area 'BitLocker' -Check ('Protection of {0}' -f $systemDrive) -Expected '1 (On)' -Status 'NotAvailable' -Note 'No BitLocker status was returned for the operating system volume.' -Source $bitLockerSource
        }
        else {
            $details = 'ProtectionStatus={0}' -f (Get-ValueName -Map @{ 0 = 'Off'; 1 = 'On'; 2 = 'Unknown' } -Value $protection)
            $conversion = Get-PropertyValue -InputObject $volume -Name 'ConversionStatus'
            if ($null -ne $conversion) {
                $details += '; ConversionStatus={0}' -f (Get-ValueName -Map @{ 0 = 'Fully decrypted'; 1 = 'Fully encrypted'; 2 = 'Encryption in progress'; 3 = 'Decryption in progress'; 4 = 'Encryption paused'; 5 = 'Decryption paused' } -Value $conversion)
            }
            $method = Get-PropertyValue -InputObject $volume -Name 'EncryptionMethod'
            if ($null -ne $method) {
                $details += '; EncryptionMethod={0}' -f (Get-ValueName -Map @{ 0 = 'Not encrypted'; 1 = 'AES 128 with diffuser'; 2 = 'AES 256 with diffuser'; 3 = 'AES 128'; 4 = 'AES 256'; 5 = 'Hardware encryption'; 6 = 'XTS-AES 128'; 7 = 'XTS-AES 256' } -Value $method)
            }
            if ([int]$protection -eq 1) {
                Add-Row -Area 'BitLocker' -Check ('Protection of {0}' -f $systemDrive) -Value $details -Expected '1 (On)' -Status 'OK' -Source $bitLockerSource
            }
            elseif ([int]$protection -eq 0) {
                Add-Row -Area 'BitLocker' -Check ('Protection of {0}' -f $systemDrive) -Value $details -Expected '1 (On)' -Status 'Finding' -Note 'BitLocker protection is off for the operating system volume.' -Source $bitLockerSource
            }
            else {
                Add-Row -Area 'BitLocker' -Check ('Protection of {0}' -f $systemDrive) -Value $details -Expected '1 (On)' -Status 'Info' -Note 'The protection status is unknown. Check the volume with the BitLocker tools.' -Source $bitLockerSource
            }
        }
    }
    catch {
        Add-Row -Area 'BitLocker' -Check ('Protection of {0}' -f $systemDrive) -Expected '1 (On)' -Status 'NotAvailable' -Note ('Could not read the BitLocker status: {0}' -f $_.Exception.Message) -Source $bitLockerSource
    }

    # Secure Boot. The cmdlet throws on computers without UEFI and when it cannot read the status.
    try {
        $secureBoot = Confirm-SecureBootUEFI
        if ($secureBoot -eq $true) {
            Add-Row -Area 'SecureBoot' -Check 'Secure Boot enabled' -Value 'True' -Expected 'True' -Status 'OK' -Source 'Confirm-SecureBootUEFI'
        }
        else {
            Add-Row -Area 'SecureBoot' -Check 'Secure Boot enabled' -Value ([string]$secureBoot) -Expected 'True' -Status 'Finding' -Note 'The computer supports Secure Boot, but it is turned off.' -Source 'Confirm-SecureBootUEFI'
        }
    }
    catch {
        Add-Row -Area 'SecureBoot' -Check 'Secure Boot enabled' -Expected 'True' -Status 'NotAvailable' -Note ('Could not read Secure Boot: {0}' -f $_.Exception.Message) -Source 'Confirm-SecureBootUEFI'
    }

    # LSA protection. RunAsPPL 1 = on with a UEFI variable, 2 = on without one.
    $lsaPath = 'SYSTEM\CurrentControlSet\Control\Lsa'
    $runAsPpl = Get-RegistryValue -Path $lsaPath -Name 'RunAsPPL'
    if ($null -eq $runAsPpl) {
        Add-Row -Area 'Credentials' -Check 'LSA protection (RunAsPPL)' -Value '(not set)' -Expected '1 or 2' -Status 'Info' -Note 'Not set in the registry. Windows 11 can turn LSA protection on by default: look for WinInit event 12 in the System log, which says that LSASS.exe started as a protected process.' -Source ('HKLM\{0}' -f $lsaPath)
    }
    elseif ([int]$runAsPpl -eq 1 -or [int]$runAsPpl -eq 2) {
        Add-Row -Area 'Credentials' -Check 'LSA protection (RunAsPPL)' -Value ([string]$runAsPpl) -Expected '1 or 2' -Status 'OK' -Note '1 is LSA protection with a UEFI variable, 2 without.' -Source ('HKLM\{0}' -f $lsaPath)
    }
    else {
        Add-Row -Area 'Credentials' -Check 'LSA protection (RunAsPPL)' -Value ([string]$runAsPpl) -Expected '1 or 2' -Status 'Finding' -Note 'LSA protection is turned off.' -Source ('HKLM\{0}' -f $lsaPath)
    }

    # Credential Guard. SecurityServicesRunning contains 1 when Credential Guard runs.
    $deviceGuardSource = 'Win32_DeviceGuard (root\Microsoft\Windows\DeviceGuard)'
    try {
        $deviceGuard = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard
        $running = @(Get-PropertyValue -InputObject $deviceGuard -Name 'SecurityServicesRunning')
        $vbsStatus = Get-PropertyValue -InputObject $deviceGuard -Name 'VirtualizationBasedSecurityStatus'
        $value = 'SecurityServicesRunning={0}; VirtualizationBasedSecurityStatus={1}' -f ($running -join ','), (Get-ValueName -Map @{ 0 = 'VBS not enabled'; 1 = 'VBS enabled, not running'; 2 = 'VBS enabled and running' } -Value $vbsStatus)
        if ($running -contains 1) {
            Add-Row -Area 'Credentials' -Check 'Credential Guard running' -Value $value -Expected 'SecurityServicesRunning contains 1' -Status 'OK' -Source $deviceGuardSource
        }
        elseif ($isDomainController) {
            Add-Row -Area 'Credentials' -Check 'Credential Guard running' -Value $value -Expected 'SecurityServicesRunning contains 1' -Status 'Info' -Note 'Domain controller: Microsoft does not recommend Credential Guard on domain controllers.' -Source $deviceGuardSource
        }
        else {
            Add-Row -Area 'Credentials' -Check 'Credential Guard running' -Value $value -Expected 'SecurityServicesRunning contains 1' -Status 'Finding' -Note 'Credential Guard is not running. It needs virtualization-based security and Secure Boot, and on Windows clients an Enterprise or Education edition. Turn it on where these are met. Microsoft does not support it on Exchange Server.' -Source $deviceGuardSource
        }
    }
    catch {
        Add-Row -Area 'Credentials' -Check 'Credential Guard running' -Expected 'SecurityServicesRunning contains 1' -Status 'NotAvailable' -Note ('Could not read Win32_DeviceGuard: {0}' -f $_.Exception.Message) -Source $deviceGuardSource
    }

    # WDigest. UseLogonCredential 1 keeps plaintext passwords in memory.
    $wdigestPath = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
    $useLogonCredential = Get-RegistryValue -Path $wdigestPath -Name 'UseLogonCredential'
    if ($null -eq $useLogonCredential) {
        Add-Row -Area 'Credentials' -Check 'WDigest (UseLogonCredential)' -Value '(not set)' -Expected '0 or not set' -Status 'OK' -Note 'Not set. Microsoft documents that WDigest authentication is then off from Windows 8.1 and Windows Server 2012 R2.' -Source ('HKLM\{0}' -f $wdigestPath)
    }
    elseif ([int]$useLogonCredential -eq 0) {
        Add-Row -Area 'Credentials' -Check 'WDigest (UseLogonCredential)' -Value '0' -Expected '0 or not set' -Status 'OK' -Source ('HKLM\{0}' -f $wdigestPath)
    }
    else {
        Add-Row -Area 'Credentials' -Check 'WDigest (UseLogonCredential)' -Value ([string]$useLogonCredential) -Expected '0 or not set' -Status 'Finding' -Note 'WDigest authentication is on: LSASS keeps a copy of the plaintext password of users who sign in.' -Source ('HKLM\{0}' -f $wdigestPath)
    }

    # Remote Desktop. A value under the policy key takes precedence over the local value.
    $tsPolicyPath = 'SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $tsLocalPath = 'SYSTEM\CurrentControlSet\Control\Terminal Server'
    $rdpTcpPath = 'SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'

    $deny = Get-RegistryValue -Path $tsPolicyPath -Name 'fDenyTSConnections'
    $denySource = 'HKLM\{0} (policy)' -f $tsPolicyPath
    if ($null -eq $deny) {
        $deny = Get-RegistryValue -Path $tsLocalPath -Name 'fDenyTSConnections'
        $denySource = 'HKLM\{0}' -f $tsLocalPath
    }
    $rdpAllowed = ($null -ne $deny -and [int]$deny -eq 0)
    if ($null -eq $deny) {
        Add-Row -Area 'RemoteDesktop' -Check 'Remote Desktop connections (fDenyTSConnections)' -Value '(not set)' -Expected '1 unless needed' -Status 'Info' -Note 'The value is not set.' -Source $denySource
    }
    elseif ($rdpAllowed) {
        Add-Row -Area 'RemoteDesktop' -Check 'Remote Desktop connections (fDenyTSConnections)' -Value '0 (allowed)' -Expected '1 unless needed' -Status 'Info' -Note 'Remote Desktop connections are allowed. Check that this computer needs them and that only administrators from management networks can connect.' -Source $denySource
    }
    else {
        Add-Row -Area 'RemoteDesktop' -Check 'Remote Desktop connections (fDenyTSConnections)' -Value ('{0} (denied)' -f $deny) -Expected '1 unless needed' -Status 'OK' -Source $denySource
    }

    $nla = Get-RegistryValue -Path $tsPolicyPath -Name 'UserAuthentication'
    $nlaSource = 'HKLM\{0} (policy)' -f $tsPolicyPath
    if ($null -eq $nla) {
        $nla = Get-RegistryValue -Path $rdpTcpPath -Name 'UserAuthentication'
        $nlaSource = 'HKLM\{0}' -f $rdpTcpPath
    }
    $nlaText = '(not set)'
    if ($null -ne $nla) { $nlaText = [string]$nla }
    if ($null -ne $nla -and [int]$nla -eq 1) {
        Add-Row -Area 'RemoteDesktop' -Check 'Network Level Authentication (UserAuthentication)' -Value $nlaText -Expected '1' -Status 'OK' -Source $nlaSource
    }
    elseif ($rdpAllowed) {
        Add-Row -Area 'RemoteDesktop' -Check 'Network Level Authentication (UserAuthentication)' -Value $nlaText -Expected '1' -Status 'Finding' -Note 'Remote Desktop is allowed without requiring Network Level Authentication, so users are not authenticated before the remote session is set up.' -Source $nlaSource
    }
    else {
        Add-Row -Area 'RemoteDesktop' -Check 'Network Level Authentication (UserAuthentication)' -Value $nlaText -Expected '1' -Status 'Info' -Note 'Network Level Authentication is not required, but Remote Desktop connections are not allowed.' -Source $nlaSource
    }

    # Windows PowerShell 2.0. The state is shown as Windows reports it.
    try {
        $feature = Get-WindowsOptionalFeature -Online -FeatureName 'MicrosoftWindowsPowerShellV2'
        if ($null -eq $feature) {
            Add-Row -Area 'PowerShell' -Check 'Windows PowerShell 2.0 feature' -Value '(not present)' -Expected 'Not installed' -Status 'OK' -Note 'The optional feature is not present on this computer.' -Source 'Get-WindowsOptionalFeature MicrosoftWindowsPowerShellV2'
        }
        else {
            Add-Row -Area 'PowerShell' -Check 'Windows PowerShell 2.0 feature' -Value ([string]$feature.State) -Expected 'Not installed' -Status 'Info' -Note 'If the state shows the feature as installed or enabled, remove it. Microsoft deprecated Windows PowerShell 2.0 in 2017 and removed it from Windows 11 24H2 and Windows Server 2025.' -Source 'Get-WindowsOptionalFeature MicrosoftWindowsPowerShellV2'
        }
    }
    catch {
        Add-Row -Area 'PowerShell' -Check 'Windows PowerShell 2.0 feature' -Expected 'Not installed' -Status 'NotAvailable' -Note ('Could not read the optional feature: {0}' -f $_.Exception.Message) -Source 'Get-WindowsOptionalFeature MicrosoftWindowsPowerShellV2'
    }

    # Windows LAPS. Windows LAPS uses the first policy root that holds at least one value, in this order.
    $lapsRoots = @(
        @{ Path = 'SOFTWARE\Microsoft\Policies\LAPS'; Name = 'Windows LAPS CSP' },
        @{ Path = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS'; Name = 'Windows LAPS Group Policy' },
        @{ Path = 'SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config'; Name = 'Windows LAPS local configuration' },
        @{ Path = 'SOFTWARE\Policies\Microsoft Services\AdmPwd'; Name = 'Legacy Microsoft LAPS' }
    )
    $lapsRoot = $null
    foreach ($candidate in $lapsRoots) {
        if (Test-RegistryKeyHasValue -Path $candidate.Path) {
            $lapsRoot = $candidate
            break
        }
    }
    if ($null -eq $lapsRoot) {
        Add-Row -Area 'LAPS' -Check 'LAPS policy and backup directory' -Value '(no policy)' -Expected 'BackupDirectory 1 or 2' -Status 'Finding' -Note 'No Windows LAPS or legacy LAPS policy was found, so LAPS does not manage the local administrator password.' -Source 'LAPS policy roots in HKLM'
    }
    elseif ($lapsRoot.Name -eq 'Legacy Microsoft LAPS') {
        Add-Row -Area 'LAPS' -Check 'LAPS policy and backup directory' -Value $lapsRoot.Name -Expected 'BackupDirectory 1 or 2' -Status 'Info' -Note 'Only a legacy Microsoft LAPS policy was found. This script does not read its settings. Plan the move to Windows LAPS.' -Source ('HKLM\{0}' -f $lapsRoot.Path)
    }
    else {
        $backup = Get-RegistryValue -Path $lapsRoot.Path -Name 'BackupDirectory'
        $lapsSource = 'HKLM\{0}' -f $lapsRoot.Path
        if ($null -eq $backup) {
            Add-Row -Area 'LAPS' -Check 'LAPS policy and backup directory' -Value ('{0}: BackupDirectory not set' -f $lapsRoot.Name) -Expected 'BackupDirectory 1 or 2' -Status 'Finding' -Note 'BackupDirectory is not set, so the default applies: 0, the password is not backed up.' -Source $lapsSource
        }
        elseif ([int]$backup -eq 1 -or [int]$backup -eq 2) {
            $directory = Get-ValueName -Map @{ 1 = 'Microsoft Entra ID'; 2 = 'Active Directory' } -Value $backup
            Add-Row -Area 'LAPS' -Check 'LAPS policy and backup directory' -Value ('{0}: BackupDirectory {1}' -f $lapsRoot.Name, $directory) -Expected 'BackupDirectory 1 or 2' -Status 'OK' -Source $lapsSource
        }
        else {
            Add-Row -Area 'LAPS' -Check 'LAPS policy and backup directory' -Value ('{0}: BackupDirectory {1}' -f $lapsRoot.Name, $backup) -Expected 'BackupDirectory 1 or 2' -Status 'Finding' -Note 'A Windows LAPS policy exists, but the password is not backed up.' -Source $lapsSource
        }
    }

    # Built-in Administrator account (relative ID 500). Domain controllers have no local accounts to read.
    if ($isDomainController) {
        Add-Row -Area 'Accounts' -Check 'Built-in Administrator account' -Status 'Info' -Note 'Domain controller: the built-in Administrator is a domain account. Review it in Active Directory.' -Source 'Win32_UserAccount'
    }
    else {
        try {
            $builtInAccounts = @(Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount = TRUE' | Where-Object { $_.SID -like 'S-1-5-21-*-500' })
            if ($builtInAccounts.Count -eq 0) {
                Add-Row -Area 'Accounts' -Check 'Built-in Administrator account' -Value '(not found)' -Expected 'Disabled, or managed by LAPS' -Status 'Info' -Note 'No local account with relative ID 500 was found.' -Source 'Win32_UserAccount'
            }
            foreach ($account in $builtInAccounts) {
                if ($account.Disabled) {
                    Add-Row -Area 'Accounts' -Check 'Built-in Administrator account' -Value ('{0} (disabled)' -f $account.Name) -Expected 'Disabled, or managed by LAPS' -Status 'OK' -Source 'Win32_UserAccount'
                }
                else {
                    Add-Row -Area 'Accounts' -Check 'Built-in Administrator account' -Value ('{0} (enabled)' -f $account.Name) -Expected 'Disabled, or managed by LAPS' -Status 'Info' -Note 'The built-in Administrator account is enabled. Check that Windows LAPS manages its password, or disable it where it is not needed.' -Source 'Win32_UserAccount'
                }
            }
        }
        catch {
            Add-Row -Area 'Accounts' -Check 'Built-in Administrator account' -Expected 'Disabled, or managed by LAPS' -Status 'NotAvailable' -Note $_.Exception.Message -Source 'Win32_UserAccount'
        }
    }

    $hklm.Close()
    $rows
}

$properties = @('ComputerName', 'Area', 'Check', 'Value', 'Expected', 'Status', 'Note', 'Source')
$results = New-Object -TypeName System.Collections.Generic.List[object]

if ($ComputerName) {
    foreach ($computer in $ComputerName) {
        try {
            $remote = Invoke-Command -ComputerName $computer -ScriptBlock $collector -ArgumentList $MaxSignatureAgeDays
            foreach ($record in $remote) { $results.Add(($record | Select-Object -Property $properties)) }
        }
        catch {
            Write-Warning ('Could not read {0}: {1}' -f $computer, $_.Exception.Message)
            $results.Add([pscustomobject]@{
                    ComputerName = $computer
                    Area         = 'Error'
                    Check        = ''
                    Value        = ''
                    Expected     = ''
                    Status       = 'Error'
                    Note         = $_.Exception.Message
                    Source       = ''
                })
        }
    }
}
else {
    if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) {
        throw 'This script reads the Windows configuration. Run it on Windows, or use -ComputerName to read Windows computers over PowerShell remoting.'
    }
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList $identity
    if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Warning 'PowerShell is not running as administrator: some checks will say NotAvailable.'
    }
    foreach ($record in (& $collector -SignatureAgeLimit $MaxSignatureAgeDays)) { $results.Add($record) }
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
