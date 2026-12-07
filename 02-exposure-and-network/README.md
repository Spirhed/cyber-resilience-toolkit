# 02 Exposure and network

Item prefix: `EXP`. All items are read-only. EXP-PS-01 makes TCP connection attempts to the targets you list and stops unless you add `-AcknowledgeAuthorisation`. EXP-PS-02 and EXP-PS-03 connect to other computers only when you name them with `-ComputerName` (PowerShell remoting).

## 1. What this category answers

What do we expose to the internet, and what can reach what between our network zones? Which management ports, such as RDP, SSH, SMB and WinRM, can be reached, and from where? What listens on our servers, and does the network behave as designed?

The items look from two places: from inside the systems (Defender for Endpoint, VM insights and PowerShell on the servers) and from the Azure control plane (Azure Resource Graph). None of them looks at your network from the internet. Section 6 explains what an authorised external scan adds. Public endpoints of platform services such as storage accounts, SQL databases, Key Vault and AI services are covered in [09-cloud-platform-services](../09-cloud-platform-services/).

## 2. Why it matters now

**The plan starts here.** The 90-day action plan in the whitepaper *Cyber Resilience at Machine Speed* (December 2026 edition) opens with two tasks for days 0 to 7 that need this category: map all internet-exposed infrastructure (`map-exposure`) and remove unnecessary exposure (`reduce-exposure`). In days 8 to 30 it asks for a review of segmentation, administrative access and lateral movement risk (`review-boundaries`). See [docs/plan-mapping.md](../docs/plan-mapping.md).

**The authorities ask for it.** The [NSM ICT Security Principles](https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles) ask for a network segmented in line with the risk profile (measure 2.2.3), access control on as many network ports as possible (2.4.1), an active firewall on all clients and servers (2.4.4) and deactivation of unnecessary functionality (2.3.3). The [NIST Cybersecurity Framework 2.0](https://doi.org/10.6028/NIST.CSWP.29) asks that networks and environments are protected from unauthorised logical access and usage (PR.IR-01), and that networks and network services are monitored to find potentially adverse events (DE.CM-01).

**Remote access tools are a way in.** CISA advisory [AA23-025A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a) describes how attackers use legitimate remote monitoring and management software. The joint advisory on Scattered Spider, [AA23-320A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a) (last revised July 2025), lists the remote access and tunnelling tools that group uses. Both recommend an audit of the remote access tools in use. EXP-MDE-04 is that audit.

**Old defaults are still in place.** Microsoft retired Basic SKU public IP addresses on 30 September 2025, and documents that a Basic SKU address is open to inbound traffic by default, while a Standard SKU address stays closed until a network security group allows traffic ([public IP SKUs](https://learn.microsoft.com/azure/virtual-network/ip-services/public-ip-addresses#sku), [upgrade guidance](https://learn.microsoft.com/azure/virtual-network/ip-services/public-ip-upgrade)). EXP-ARG-01 and EXP-ARG-03 find the addresses and virtual machines this applies to.

## 3. Items

| ID | File | Data source | Question |
| --- | --- | --- | --- |
| EXP-ARG-01 | [arg-public-ip-inventory.kql](arg-public-ip-inventory.kql) | Azure Resource Graph | Which public IP addresses do we have in Azure, and which resource sits behind each one? |
| EXP-ARG-02 | [arg-nsg-inbound-from-internet.kql](arg-nsg-inbound-from-internet.kql) | Azure Resource Graph | Which network security group rules let the internet in, to which ports, and are management ports among them? |
| EXP-ARG-03 | [arg-vm-with-public-ip.kql](arg-vm-with-public-ip.kql) | Azure Resource Graph | Which virtual machines can be reached directly from the internet, and does a network security group sit in front of each of them? |
| EXP-MDE-01 | [mde-internet-facing-devices.kql](mde-internet-facing-devices.kql) | Microsoft Defender XDR advanced hunting | Which of our onboarded devices can be reached from the internet, on which port, and does any of them expose a management port? |
| EXP-MDE-02 | [mde-inbound-connections-from-public-ip.kql](mde-inbound-connections-from-public-ip.kql) | Microsoft Defender XDR advanced hunting | Which devices receive connection attempts or external scans from the internet, on which ports, and from how many addresses? |
| EXP-MDE-03 | [mde-listening-ports.kql](mde-listening-ports.kql) | Microsoft Defender XDR advanced hunting | Which processes listen on which TCP ports on our Linux servers, and are management ports among them? |
| EXP-MDE-04 | [mde-remote-access-tools.kql](mde-remote-access-tools.kql) | Microsoft Defender XDR advanced hunting | Which remote access, remote management and tunnelling tools are installed on our devices, and on how many devices each? |
| EXP-MDE-05 | [mde-smb-rdp-to-workstations.kql](mde-smb-rdp-to-workstations.kql) | Microsoft Defender XDR advanced hunting | Do our workstations accept SMB (445) or RDP (3389) connections from other workstations and servers, and from which devices? |
| EXP-LAW-01 | [law-vmboundport-listening-ports.kql](law-vmboundport-listening-ports.kql) | Azure Monitor Log Analytics | Which TCP ports are open on our monitored servers, which process owns each one, and is it bound to every network interface? |
| EXP-LAW-02 | [law-vmconnection-management-ports.kql](law-vmconnection-management-ports.kql) | Azure Monitor Log Analytics | Who actually connects to RDP, SSH, SMB, WinRM and other management ports on our servers, and do any of those connections come from outside the private address ranges? |
| EXP-PS-01 | [Test-TcpPortReachability.ps1](Test-TcpPortReachability.ps1) | PowerShell (TCP connection attempts from the computer it runs on) | Does each listed port answer from this network zone, and is that what the design expects? |
| EXP-PS-02 | [Get-ListeningPort.ps1](Get-ListeningPort.ps1) | PowerShell (NetTCPIP and CIM on Windows) | Which ports listen on a Windows computer, which process and service own them, and which management ports are reachable on every interface? |
| EXP-PS-03 | [Get-WindowsFirewallExposure.ps1](Get-WindowsFirewallExposure.ps1) | PowerShell (NetSecurity on Windows) | Is the Windows Firewall on in every profile, and which inbound allow rules open management ports, every port or every address? |

Validation status: the queries are schema-checked and the scripts static-checked, both on 2026-12-07. In addition, EXP-PS-01 was run against the loopback address with PowerShell 7 on macOS, and the logic of EXP-PS-02 and EXP-PS-03 was run there with stand-in data for the Windows cmdlets. None of the items has been run against a live environment by the maintainers yet. The header of each item gives the details.

**The management port list.** [reference/management-ports.csv](../reference/management-ports.csv) holds the ports the items flag as management ports: 16 rows, with port numbers and service names checked against the IANA registry on 2026-12-06. Each query and script carries its own copy of the list, so that every file works alone. If you change the CSV, change the copies too: the `managementPorts` table in the queries, the port test in EXP-ARG-02 and the list at the top of each script.

## 4. Where to start

Pick the row that matches the data sources you have.

| If you have | Run first | What you get |
| --- | --- | --- |
| Azure subscriptions | EXP-ARG-01, EXP-ARG-02, then EXP-ARG-03 | The public addresses in Azure and what sits behind them, the network security group rules open to the internet, and the virtual machines that rely on those rules alone |
| Defender for Endpoint | EXP-MDE-01, EXP-MDE-02, then EXP-MDE-04 | The devices Defender sees as reachable from the internet or that receive internet traffic, and the remote access tools installed on your devices |
| Windows servers without Defender for Endpoint or VM insights | EXP-PS-02 and EXP-PS-03 | What listens on each server, and which firewall rules let traffic in |
| A segmentation design to test | EXP-PS-01 from each zone, then EXP-MDE-05 or EXP-LAW-02 | Whether each zone blocks what the design says it blocks, and which devices actually connect to management ports and to workstations |

A run from the repository root can look like this. Sign in first as described in the help of each runner in `tools/`: `Connect-AzAccount` for the Azure runners, `Connect-MgGraph -Scopes ThreatHunting.Read.All` for advanced hunting. Start the name of each script output file with the item ID and an underscore, as below, so that `tools/New-EvidenceManifest.ps1` can link the file to its item.

```powershell
$out = './out/2026-12-07'

# Azure Resource Graph: current configuration across the tenant
./tools/Invoke-ArgQuery.ps1 -Path ./02-exposure-and-network/arg-public-ip-inventory.kql -UseTenantScope -OutputFolder $out
./tools/Invoke-ArgQuery.ps1 -Path ./02-exposure-and-network/arg-nsg-inbound-from-internet.kql -UseTenantScope -OutputFolder $out

# Defender XDR advanced hunting
./tools/Invoke-MdeHuntingQuery.ps1 -Path ./02-exposure-and-network/mde-internet-facing-devices.kql -OutputFolder $out

# Windows servers over PowerShell remoting
./02-exposure-and-network/Get-ListeningPort.ps1 -ComputerName srv01.example.com, srv02.example.com -OutputPath "$out/EXP-PS-02_listening-ports.csv"
./02-exposure-and-network/Get-WindowsFirewallExposure.ps1 -ComputerName srv01.example.com, srv02.example.com -OutputPath "$out/EXP-PS-03_firewall-exposure.csv"

# Segmentation test, run on a computer in the client network
./02-exposure-and-network/Test-TcpPortReachability.ps1 -TargetPath ./expected-flows.csv -SourceZone 'Client network' -AcknowledgeAuthorisation -OutputPath "$out/EXP-PS-01_reachability-client-network.csv"
```

For EXP-PS-01, write the expected flows first, one row per target and port, with the columns Target, Port, ExpectedState (Open or Blocked) and Description. Ask the network owner to confirm the file before you run it, and tell the security operations team when and from where you run it, so that the connection attempts are not mistaken for an attack.

## 5. From findings to plan

Every finding needs an owner and a decision: close or restrict the exposure by a date, accept it with a reason, a compensating control and a review date, or correct the design document if the design was wrong. The decisions are the evidence, not the raw lists.

| Plan task | Items | What the output feeds | Evidence that closes the task |
| --- | --- | --- | --- |
| `map-exposure` (days 0-7) | EXP-ARG-01, EXP-ARG-03, EXP-MDE-01, EXP-MDE-02, EXP-MDE-04 | The internet-facing addresses, machines and services, and the remote access tools that bypass the perimeter | A register of internet-facing systems with an owner for each, reconciled with the result of an authorised external scan |
| `reduce-exposure` (days 0-7) | EXP-ARG-02, EXP-ARG-03, EXP-MDE-01, EXP-MDE-03, EXP-MDE-04, EXP-LAW-01, EXP-PS-02, EXP-PS-03 | Management ports open to the internet, Basic SKU addresses, listeners the server does not need, broad firewall rules and unapproved remote access tools | A run after the changes that shows the management ports closed or restricted, and a dated decision for each exposure that remains |
| `review-boundaries` (days 8-30) | EXP-PS-01, EXP-MDE-05, EXP-LAW-02, EXP-PS-03 | Which zones reach which management ports, SMB and RDP between workstations, and host firewall rules open to any address | The expected-flows file for EXP-PS-01 confirmed by the network owner, and results from each zone that match it |
| `validate-security` (days 31-90) | All items, on a fixed schedule | The same items run again with the same scope | Dated output folders with a manifest from `tools/New-EvidenceManifest.ps1`, showing whether the exposure shrinks and the expected flows still hold |

**Scorecard.** This category feeds the indicator *Ownership and visibility* with two numbers that you can count in every run: the internet-facing systems that have a named owner, as a share of all internet-facing systems found, and the management ports reachable from the internet. The first should rise to all of them, and the second should fall.

## 6. What these items cannot tell you

- **The view from the internet.** The items show what is configured and what the sensors saw, not what an attacker on the internet can reach today. An authorised external scan of all public address ranges you own adds three things: the real reachability through NAT, load balancers, firewalls and content delivery networks; the services on addresses outside Azure and on devices without a sensor, such as VPN gateways, firewalls, routers and appliances; and the services the network publishes on behalf of a server. Run the scan only with written authorisation from the owner of each range, and follow the rules of your hosting and cloud providers. The scan is not part of this toolkit: EXP-PS-01 tests only the targets you list, from where you run it.
- **Platform services.** Public endpoints of storage accounts, SQL databases, Key Vault, AI services and other platform services are not in EXP-ARG-01. See [09-cloud-platform-services](../09-cloud-platform-services/).
- **Rule order and other controls.** EXP-ARG-02 reads the rules you wrote, not their order, and it does not see Azure Firewall, network virtual appliances or Azure Virtual Network Manager admin rules. EXP-PS-03 lists allow rules, not the block rules that win over them. Neither proves that traffic gets through; EXP-PS-01 and the external scan test it.
- **Devices without a sensor.** The Defender queries see only onboarded devices, and the Log Analytics queries only machines with the Dependency agent. Network devices, appliances and OT equipment are missing. Category [10-ot-and-disconnected](../10-ot-and-disconnected/) covers OT.
- **Data sources with limits and deadlines.** EXP-MDE-03 uses telemetry that Microsoft documents for Defender for Endpoint on Linux only, rolled out gradually from October 2026. EXP-LAW-01 and EXP-LAW-02 use the VM insights Map feature and the Dependency agent, which Microsoft has deprecated and will not support after 30 June 2028.
- **No Configuration Manager item.** CMPivot has a Connection entity, described as an active TCP connection in or out of the device, but Microsoft Learn does not document its properties. The site database holds only what hardware inventory collects, and Microsoft documents that the inventory views differ from site to site; we found no documented view for listening ports or firewall rules. Under the rule that no schema is invented ([CONTRIBUTING.md](../CONTRIBUTING.md)), this category has no CMPivot or SQL item. Where Configuration Manager is your main tool, run EXP-PS-02 and EXP-PS-03 on the servers instead.
- **A point in time.** The scripts show the moment they run. The Defender and Log Analytics queries look back over a fixed window, set in each query. Resource Graph shows the current configuration and keeps no history.
- **Intent.** EXP-MDE-02, EXP-MDE-05 and EXP-LAW-02 show traffic, not whether it was legitimate. Someone who knows the systems has to judge each row.

## 7. Sources

Frameworks and plan:

- Norwegian National Security Authority (NSM), *NSM ICT Security Principles*, version 2.1: https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles (read 2026-12-06, as recorded in [docs/plan-mapping.md](../docs/plan-mapping.md))
- NIST, *The NIST Cybersecurity Framework (CSF) 2.0*, NIST CSWP 29: https://doi.org/10.6028/NIST.CSWP.29 (read 2026-12-06, as recorded in [docs/plan-mapping.md](../docs/plan-mapping.md))
- Plan task IDs and scorecard indicators: [docs/plan-mapping.md](../docs/plan-mapping.md)

Advisories and registries:

- https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-025a (retrieved 2026-12-07) - malicious use of legitimate remote monitoring and management software, and the recommendation to audit remote access tools
- https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a (retrieved 2026-12-07) - Scattered Spider, remote access and tunnelling tools in use, last revised July 2025
- https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml (retrieved 2026-12-06) - port numbers and service names in reference/management-ports.csv

Microsoft Learn pages behind the statements in this README. Each item lists the pages that confirm its schema in its own SOURCES header or `.LINK` entries.

- https://learn.microsoft.com/azure/virtual-network/ip-services/public-ip-addresses#sku (retrieved 2026-12-07) - a Standard SKU address is closed to inbound traffic until a network security group allows it; a Basic SKU address is open by default
- https://learn.microsoft.com/azure/virtual-network/ip-services/public-ip-upgrade (retrieved 2026-12-07) - Basic SKU public IP addresses retired on 30 September 2025
- https://learn.microsoft.com/en-us/defender-endpoint/internet-facing-devices (retrieved 2026-12-06) - how Defender for Endpoint tags internet-facing devices
- https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-endpoint-releases (retrieved 2026-12-06) - TCP socket bind telemetry for Defender for Endpoint on Linux, gradual rollout from October 2026
- https://learn.microsoft.com/azure/azure-monitor/vm/vminsights-maps-retirement (retrieved 2026-12-06) - VM insights Map feature and Dependency agent not supported after 30 June 2028
- https://learn.microsoft.com/intune/configmgr/core/servers/manage/cmpivot-overview#entities (retrieved 2026-12-07) - CMPivot Connection entity, described without documented properties
- https://learn.microsoft.com/intune/configmgr/develop/core/understand/sqlviews/hardware-inventory-views-configuration-manager (retrieved 2026-12-07) - hardware inventory can be extended, so the views differ from site to site
- https://learn.microsoft.com/powershell/module/netsecurity/get-netfirewallrule (retrieved 2026-12-07) - firewall rules in the active policy store, and the rule-to-profile association
- https://learn.microsoft.com/windows/security/operating-system-security/network-security/windows-firewall/rules (retrieved 2026-12-07) - explicit block rules take precedence over conflicting allow rules
