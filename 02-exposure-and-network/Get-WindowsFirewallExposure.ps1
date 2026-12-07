#Requires -Version 5.1

<#
.SYNOPSIS
    Shows the Windows Firewall profiles and the enabled inbound allow rules in effect, with findings for
    profiles that are off or allow by default, and for rules open to any address, to every port or to
    management ports.

.DESCRIPTION
    Reads the active policy store on the local computer, or on remote computers through PowerShell
    remoting. The active store holds the policy in effect: local rules merged with rules from Group
    Policy and other sources. The script returns one row per firewall profile (Domain, Private,
    Public) and one row per enabled inbound rule that allows traffic. For each rule it reads the
    protocol and local ports, the remote addresses, the program and the service from the rule's
    filters, the profiles the rule applies to, and the policy store the rule comes from.

    WHY IT MATTERS
    The host firewall is the last control between a listening service and the network. NSM ICT
    Security Principles 2.4.4 asks for the firewall to be active on all clients and servers, and 2.4.1
    for access control on as many network ports as possible. A firewall that is on can still let most
    traffic in through broad allow rules that installers and administrators have added over time. The
    plan tasks review-boundaries and reduce-exposure need to know which rules do that.

    HOW TO READ THE RESULT
    RecordType Profile: one row per profile. ActiveInterfaces lists the network interfaces whose
    network category selects this profile now. Findings:
      FIREWALL_OFF             The profile is not enabled.
      DEFAULT_INBOUND_ALLOW    Inbound traffic that matches no rule is allowed.
      BLOCKED_NOT_LOGGED       Dropped packets are not logged (LogBlocked is False).
    RecordType Rule: one row per enabled inbound allow rule. Findings:
      MANAGEMENT_PORT          A local port is on the management port list
                               (reference/management-ports.csv). ManagementPorts names it.
      ANY_REMOTE_ADDRESS       RemoteAddress is Any: every address may connect.
      INTERNET_REMOTE_ADDRESS  RemoteAddress includes the keyword Internet.
      ANY_PORT_ANY_PROGRAM     TCP, UDP or any protocol on every local port, not limited to a
                               program, a package or a service.
      RPC_DYNAMIC              The rule allows the dynamic RPC ports (LocalPort RPC).
      FILTERS_NOT_READ         The rule's filters could not be read. Read Detail.
    Profile rows come first, then rules that open a management port to any address, then rules
    open to every port. A rule takes effect only on interfaces in one of its Profiles, but a profile
    that no interface uses today becomes active when a network changes category. PolicySource names
    the Group Policy object or the store the rule comes from, which tells you where to change it.

    WHAT TO DO NEXT
    1. Turn on every profile that is off and set DefaultInboundAction to Block, through Group Policy
       or Intune, after you have checked which rules the computer needs.
    2. For each MANAGEMENT_PORT rule with ANY_REMOTE_ADDRESS or INTERNET_REMOTE_ADDRESS, limit
       RemoteAddress to the administration hosts or networks.
    3. Remove or narrow the ANY_PORT_ANY_PROGRAM rules at the source that PolicySource names.
    4. Keep the CSV as evidence for review-boundaries and reduce-exposure, and run the script again
       after the change.

.PARAMETER ComputerName
    One or more remote computers to read from, using PowerShell remoting (WinRM). When omitted, the
    local computer is read.

.PARAMETER OutputPath
    Optional path to a CSV file. The objects are also written to the pipeline.

.EXAMPLE
    .\Get-WindowsFirewallExposure.ps1 | Where-Object Findings | Format-Table RecordType, Name, Profiles, LocalPorts, RemoteAddresses, Findings -Wrap

    Shows the profiles and the rules with findings on the local computer.

.EXAMPLE
    .\Get-WindowsFirewallExposure.ps1 -ComputerName srv01.example.com, srv02.example.com -OutputPath .\out\firewall-exposure.csv

    Reads two servers over PowerShell remoting and saves the result as CSV.

.EXAMPLE
    .\Get-WindowsFirewallExposure.ps1 | Where-Object { $_.Findings -match 'MANAGEMENT_PORT' -and $_.Findings -match 'ANY_REMOTE_ADDRESS' }

    Lists the rules that open a management port to every address.

.OUTPUTS
    PSCustomObject with ComputerName, RecordType, Name, Profiles, Findings, Enabled,
    DefaultInboundAction, ActiveInterfaces, Protocol, LocalPorts, RemoteAddresses, Program, Service,
    ManagementPorts, Group, PolicySource, PolicySourceType, RuleId, Detail, CollectedAtUtc.

.NOTES
    ID          : EXP-PS-03
    Category    : 02-exposure-and-network
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-07)
    Requires    : Windows PowerShell 5.1 or PowerShell 7, on Windows 8 or Windows Server 2012 and
                  later, with the NetSecurity and NetConnection modules. Run it in an elevated
                  session. Remote computers need PowerShell remoting and local administrator rights.
    Changes     : None. Read-only. The firewall configuration is read and never changed.
    Network     : Only when -ComputerName is used (WinRM to the named computers).
    Maps to     : Plan: review-boundaries, reduce-exposure | Scorecard: Ownership and visibility |
                  NIST CSF 2.0: PR.IR-01, PR.PS-01 | NSM: 2.4.4, 2.4.1
    Limitations : Covers Windows Defender Firewall only. It does not see network firewalls, network
                  security groups or other host firewall products. Outbound rules, block rules and
                  connection security (IPsec) rules are not listed, and a block rule for the same
                  traffic wins over an allow rule, so a listed rule does not prove that traffic gets
                  through. Conditions on local addresses, interfaces, users and authentication are not
                  read, so a rule can be narrower than it looks. It shows what the rules allow, not
                  what listens: combine it with Get-ListeningPort.ps1. The filters are read rule by
                  rule, which can take a few minutes on a computer with many rules.
    Validation  : static-checked 2026-12-07. The finding logic was run with PowerShell 7 on macOS
                  against stand-in data shaped like the cmdlet output. Not run on Windows by the
                  maintainers.

.LINK
    https://learn.microsoft.com/powershell/module/netsecurity/get-netfirewallrule

.LINK
    https://learn.microsoft.com/powershell/module/netsecurity/get-netfirewallprofile

.LINK
    https://learn.microsoft.com/powershell/module/netsecurity/get-netfirewallportfilter

.LINK
    https://learn.microsoft.com/powershell/module/netsecurity/get-netfirewalladdressfilter

.LINK
    https://learn.microsoft.com/powershell/module/netsecurity/get-netfirewallapplicationfilter

.LINK
    https://learn.microsoft.com/powershell/module/netsecurity/get-netfirewallservicefilter

.LINK
    https://learn.microsoft.com/windows/win32/fwp/wmi/wfascimprov/msft-netfirewallrule

.LINK
    https://learn.microsoft.com/powershell/module/netconnection/get-netconnectionprofile

.LINK
    https://learn.microsoft.com/windows/security/operating-system-security/network-security/windows-firewall/rules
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
    # Copy of reference/management-ports.csv.
    $managementPorts = @(
        [pscustomobject]@{ Port = 21; Protocol = 'TCP'; Service = 'FTP control' }
        [pscustomobject]@{ Port = 22; Protocol = 'TCP'; Service = 'SSH' }
        [pscustomobject]@{ Port = 23; Protocol = 'TCP'; Service = 'Telnet' }
        [pscustomobject]@{ Port = 135; Protocol = 'TCP'; Service = 'RPC endpoint mapper' }
        [pscustomobject]@{ Port = 137; Protocol = 'UDP'; Service = 'NetBIOS name service' }
        [pscustomobject]@{ Port = 138; Protocol = 'UDP'; Service = 'NetBIOS datagram service' }
        [pscustomobject]@{ Port = 139; Protocol = 'TCP'; Service = 'NetBIOS session service' }
        [pscustomobject]@{ Port = 161; Protocol = 'UDP'; Service = 'SNMP' }
        [pscustomobject]@{ Port = 389; Protocol = 'TCP'; Service = 'LDAP' }
        [pscustomobject]@{ Port = 445; Protocol = 'TCP'; Service = 'SMB' }
        [pscustomobject]@{ Port = 1433; Protocol = 'TCP'; Service = 'Microsoft SQL Server' }
        [pscustomobject]@{ Port = 3389; Protocol = 'TCP'; Service = 'Remote Desktop (RDP)' }
        [pscustomobject]@{ Port = 3389; Protocol = 'UDP'; Service = 'Remote Desktop (RDP)' }
        [pscustomobject]@{ Port = 5900; Protocol = 'TCP'; Service = 'VNC (RFB)' }
        [pscustomobject]@{ Port = 5985; Protocol = 'TCP'; Service = 'WinRM over HTTP' }
        [pscustomobject]@{ Port = 5986; Protocol = 'TCP'; Service = 'WinRM over HTTPS' }
    )

    function Test-CimValue {
        param($Value, [string[]]$Accepted)

        # The cmdlets return named values (Inbound, Allow, True). The numbers are the raw values
        # documented for MSFT_NetFirewallRule, accepted in case the names are not applied.
        $Accepted -contains [string]$Value
    }

    function Get-ProfileText {
        param($Rule)

        # MSFT_NetFirewallRule.Profiles is a bit mask: 0 Any, 1 Domain, 2 Private, 4 Public.
        $raw = $null
        if ($Rule.PSObject.Properties['Profiles']) { $raw = $Rule.Profiles }
        elseif ($Rule.PSObject.Properties['Profile']) { $raw = $Rule.Profile }
        if ($null -eq $raw) { return '' }
        $mask = 0
        if (-not [int]::TryParse([string]$raw, [ref]$mask)) {
            try {
                $mask = [int]$raw
            }
            catch {
                return [string]$raw
            }
        }
        if ($mask -eq 0) { return 'Any' }
        $names = @()
        if ($mask -band 1) { $names += 'Domain' }
        if ($mask -band 2) { $names += 'Private' }
        if ($mask -band 4) { $names += 'Public' }
        $names -join ', '
    }

    function Get-ManagementPortHit {
        param(
            [string]$Transport,
            [string[]]$LocalPort,
            [object[]]$List
        )

        foreach ($entry in $LocalPort) {
            $low = $null
            $high = $null
            if ($entry -eq 'RPC-EPMap') { $low = 135; $high = 135 }
            elseif ($entry -match '^\d+$') { $low = [int]$entry; $high = $low }
            elseif ($entry -match '^(\d+)-(\d+)$') { $low = [int]$Matches[1]; $high = [int]$Matches[2] }
            if ($null -eq $low) { continue }
            foreach ($item in $List) {
                if ($Transport -ne 'ANY' -and $Transport -ne $item.Protocol) { continue }
                if ($item.Port -ge $low -and $item.Port -le $high) {
                    '{0}/{1} {2}' -f $item.Port, $item.Protocol, $item.Service
                }
            }
        }
    }

    $computer = [System.Environment]::MachineName
    $collectedAt = [datetime]::UtcNow.ToString('s') + 'Z'

    # The network category of each connected interface selects the firewall profile that applies to it.
    $categoryToProfile = @{ DomainAuthenticated = 'Domain'; Private = 'Private'; Public = 'Public' }
    $interfacesByProfile = @{ Domain = @(); Private = @(); Public = @() }
    try {
        foreach ($connectionProfile in @(Get-NetConnectionProfile -ErrorAction Stop)) {
            $profileName = $categoryToProfile[[string]$connectionProfile.NetworkCategory]
            if ($profileName) { $interfacesByProfile[$profileName] += [string]$connectionProfile.InterfaceAlias }
        }
    }
    catch {
        Write-Warning ('Network connection profiles were not read: {0}' -f $_.Exception.Message)
    }

    foreach ($fwProfile in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) {
        $name = [string]$fwProfile.Name
        $findings = @()
        if ([string]$fwProfile.Enabled -eq 'False') { $findings += 'FIREWALL_OFF' }
        if ([string]$fwProfile.DefaultInboundAction -eq 'Allow') { $findings += 'DEFAULT_INBOUND_ALLOW' }
        if ([string]$fwProfile.LogBlocked -eq 'False') { $findings += 'BLOCKED_NOT_LOGGED' }
        $active = ''
        if ($interfacesByProfile.ContainsKey($name)) { $active = @($interfacesByProfile[$name]) -join '; ' }
        [pscustomobject]@{
            ComputerName         = $computer
            RecordType           = 'Profile'
            Name                 = $name
            Profiles             = $name
            Findings             = $findings -join ';'
            Enabled              = [string]$fwProfile.Enabled
            DefaultInboundAction = [string]$fwProfile.DefaultInboundAction
            ActiveInterfaces     = $active
            Protocol             = ''
            LocalPorts           = ''
            RemoteAddresses      = ''
            Program              = ''
            Service              = ''
            ManagementPorts      = ''
            Group                = ''
            PolicySource         = ''
            PolicySourceType     = ''
            RuleId               = ''
            Detail               = ('AllowLocalFirewallRules={0}; LogAllowed={1}; LogBlocked={2}; LogFileName={3}' -f $fwProfile.AllowLocalFirewallRules, $fwProfile.LogAllowed, $fwProfile.LogBlocked, $fwProfile.LogFileName)
            CollectedAtUtc       = $collectedAt
            SortKey              = 0
        }
    }

    $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore -ErrorAction Stop)
    $inboundAllow = @($rules | Where-Object {
            (Test-CimValue -Value $_.Direction -Accepted 'Inbound', '1') -and
            (Test-CimValue -Value $_.Action -Accepted 'Allow', '2') -and
            (Test-CimValue -Value $_.Enabled -Accepted 'True', '1')
        })
    Write-Verbose ('{0} rules in the active store, {1} enabled inbound allow rules.' -f $rules.Count, $inboundAllow.Count)

    foreach ($rule in $inboundAllow) {
        $protocol = ''
        $localPorts = @()
        $remoteAddresses = @()
        $program = ''
        $package = ''
        $serviceName = ''
        $detail = ''
        $filtersRead = $true
        try {
            $portFilter = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule -PolicyStore ActiveStore -ErrorAction Stop
            $protocol = [string]$portFilter.Protocol
            $localPorts = @($portFilter.LocalPort | ForEach-Object { [string]$_ })
            $addressFilter = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $rule -PolicyStore ActiveStore -ErrorAction Stop
            $remoteAddresses = @($addressFilter.RemoteAddress | ForEach-Object { [string]$_ })
            $applicationFilter = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $rule -PolicyStore ActiveStore -ErrorAction Stop
            $program = [string]$applicationFilter.Program
            $package = [string]$applicationFilter.Package
            $serviceFilter = Get-NetFirewallServiceFilter -AssociatedNetFirewallRule $rule -PolicyStore ActiveStore -ErrorAction Stop
            $serviceName = [string]$serviceFilter.Service
        }
        catch {
            $filtersRead = $false
            $detail = 'Filters not read: ' + $_.Exception.Message
            Write-Warning ('Filters for rule "{0}" were not read: {1}' -f $rule.DisplayName, $_.Exception.Message)
        }

        $findings = @()
        $hits = @()
        $sortKey = 5
        if ($filtersRead) {
            # Protocol is a name (TCP, UDP, Any, ICMPv4, ICMPv6) or a protocol number (6 is TCP, 17 is UDP).
            $transport = $protocol.ToUpperInvariant()
            if ($transport -eq '6') { $transport = 'TCP' }
            elseif ($transport -eq '17') { $transport = 'UDP' }
            $portBased = @('TCP', 'UDP', 'ANY') -contains $transport

            if ($portBased) { $hits = @(Get-ManagementPortHit -Transport $transport -LocalPort $localPorts -List $managementPorts | Select-Object -Unique) }
            $anyRemote = $remoteAddresses -contains 'Any'
            $internetRemote = $remoteAddresses -contains 'Internet'
            $unrestricted = ((-not $program) -or $program -eq 'Any') -and ((-not $package) -or $package -eq 'Any') -and ((-not $serviceName) -or $serviceName -eq 'Any')
            $anyPort = $portBased -and ($localPorts -contains 'Any') -and $unrestricted

            if ($hits.Count -gt 0) { $findings += 'MANAGEMENT_PORT' }
            if ($anyRemote) { $findings += 'ANY_REMOTE_ADDRESS' }
            if ($internetRemote) { $findings += 'INTERNET_REMOTE_ADDRESS' }
            if ($anyPort) { $findings += 'ANY_PORT_ANY_PROGRAM' }
            if ($localPorts -contains 'RPC') { $findings += 'RPC_DYNAMIC' }
            if ($package -and $package -ne 'Any') { $detail = 'Package ' + $package }

            if ($hits.Count -gt 0 -and ($anyRemote -or $internetRemote)) { $sortKey = 1 }
            elseif ($anyPort) { $sortKey = 2 }
            elseif ($hits.Count -gt 0) { $sortKey = 3 }
            elseif ($findings.Count -gt 0) { $sortKey = 4 }
        }
        else {
            $findings += 'FILTERS_NOT_READ'
            $sortKey = 4
        }

        $profileText = Get-ProfileText -Rule $rule
        [pscustomobject]@{
            ComputerName         = $computer
            RecordType           = 'Rule'
            Name                 = [string]$rule.DisplayName
            Profiles             = $profileText
            Findings             = $findings -join ';'
            Enabled              = 'True'
            DefaultInboundAction = ''
            ActiveInterfaces     = ''
            Protocol             = $protocol
            LocalPorts           = $localPorts -join ', '
            RemoteAddresses      = $remoteAddresses -join ', '
            Program              = $program
            Service              = $serviceName
            ManagementPorts      = $hits -join '; '
            Group                = [string]$rule.DisplayGroup
            PolicySource         = [string]$rule.PolicyStoreSource
            PolicySourceType     = [string]$rule.PolicyStoreSourceType
            RuleId               = [string]$rule.InstanceID
            Detail               = $detail
            CollectedAtUtc       = $collectedAt
            SortKey              = $sortKey
        }
    }
}

$properties = @(
    'ComputerName', 'RecordType', 'Name', 'Profiles', 'Findings', 'Enabled', 'DefaultInboundAction',
    'ActiveInterfaces', 'Protocol', 'LocalPorts', 'RemoteAddresses', 'Program', 'Service', 'ManagementPorts',
    'Group', 'PolicySource', 'PolicySourceType', 'RuleId', 'Detail', 'CollectedAtUtc'
)

$results = New-Object -TypeName System.Collections.Generic.List[object]

if ($ComputerName) {
    foreach ($computer in $ComputerName) {
        try {
            $remote = Invoke-Command -ComputerName $computer -ScriptBlock $collector
            foreach ($record in $remote) { $results.Add($record) }
        }
        catch {
            Write-Warning ('Could not read the firewall configuration from {0}: {1}' -f $computer, $_.Exception.Message)
        }
    }
}
else {
    if (-not (Get-Command -Name Get-NetFirewallRule -ErrorAction SilentlyContinue)) {
        throw 'Get-NetFirewallRule is not available. Run the script on Windows, or use -ComputerName.'
    }
    foreach ($record in (& $collector)) { $results.Add($record) }
}

# Profiles first, then the rules that matter most.
$sorted = @($results | Sort-Object -Property @(
        @{ Expression = { $_.ComputerName }; Descending = $false },
        @{ Expression = { $_.SortKey }; Descending = $false },
        @{ Expression = { $_.Name }; Descending = $false }
    ) | Select-Object -Property $properties)

if ($OutputPath) {
    $folder = Split-Path -Path $OutputPath -Parent
    if ($folder -and -not (Test-Path -LiteralPath $folder)) {
        $null = New-Item -ItemType Directory -Path $folder
    }
    $sorted | Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8
    Write-Verbose ('Wrote {0} rows to {1}' -f $sorted.Count, $OutputPath)
}

$sorted
