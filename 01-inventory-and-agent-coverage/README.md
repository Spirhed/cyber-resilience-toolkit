# 01 Inventory and agent coverage

Item prefix: `INV`. All items are read-only.

## 1. What this category answers

Which machines do we have, which management and security planes see each of them, and which machines are seen by none?

The items read the machine lists that Active Directory, Azure Arc, Azure virtual machines, Defender for Endpoint, Configuration Manager and Log Analytics keep, and check that the agent behind each plane is installed and still reporting. The agents in scope are the Azure Connected Machine agent (Arc), the Azure Monitor Agent, the Defender for Endpoint sensor and the Configuration Manager client. INV-PS-02 then compares the lists by machine name and returns the machines that no plane sees.

## 2. Why it matters now

**The plan depends on it.** Two of the first tasks in the 90-day action plan of the whitepaper *Cyber Resilience at Machine Speed* (December 2026 edition), both in days 0 to 7, need this category: reassess the organisation's cyber risk (`reassess-risk`) and agree SOC authority and automated response measures (`agree-authority`). Both rest on the same list: the machines the SOC can see and act on, and the machines it cannot. A machine that no plane sees is missing from the risk picture, and the SOC has no sensor on it to investigate or respond with. See [docs/plan-mapping.md](../docs/plan-mapping.md).

**The authorities ask for it.** The [NSM ICT Security Principles](https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles) ask the organisation to identify the devices in use (measure 1.2.3), to decide which parts of the ICT system to monitor (3.2.3) and to verify that the monitoring works as intended (3.2.5). The [NIST Cybersecurity Framework 2.0](https://doi.org/10.6028/NIST.CSWP.29) asks for maintained hardware inventories (ID.AM-01) and for monitoring of computing hardware and software (DE.CM-09). A machine without a working agent raises no alert, so the gap stays invisible until someone compares the lists.

**The agents have deadlines.** Microsoft retired the legacy Log Analytics agent on 31 August 2024 and states that after 2 March 2026 its data upload can stop at any time without further notice ([Azure Monitor documentation](https://learn.microsoft.com/azure/azure-monitor/agents/azure-monitor-agent-migration)). That date has passed. Machines that still report through the old agent can go silent without warning; INV-LAW-02 lists them. Microsoft also states that only Azure Connected Machine agent versions released within the last year are officially supported ([Azure Arc agent overview](https://learn.microsoft.com/azure/azure-arc/servers/agent-overview)); INV-ARG-03 shows the versions in use.

## 3. Items

| ID | File | Data source | Question |
| --- | --- | --- | --- |
| INV-ARG-01 | [arg-arc-machines-inventory.kql](arg-arc-machines-inventory.kql) | Azure Resource Graph | Which servers outside Azure are connected through Azure Arc, and what state is the agent in? |
| INV-ARG-02 | [arg-arc-machines-disconnected.kql](arg-arc-machines-disconnected.kql) | Azure Resource Graph | Which Arc-enabled servers has Azure lost contact with, and for how long? |
| INV-ARG-03 | [arg-arc-agent-version-spread.kql](arg-arc-agent-version-spread.kql) | Azure Resource Graph | Which versions of the Arc agent are installed, and on how many servers each? |
| INV-ARG-04 | [arg-arc-extension-coverage.kql](arg-arc-extension-coverage.kql) | Azure Resource Graph | Which Arc-enabled servers lack the monitoring agent or the Defender for Endpoint extension? |
| INV-ARG-05 | [arg-azure-vm-extension-coverage.kql](arg-azure-vm-extension-coverage.kql) | Azure Resource Graph | Which Azure virtual machines lack the monitoring agent or the Defender for Endpoint extension? |
| INV-LAW-01 | [law-heartbeat-silent-machines.kql](law-heartbeat-silent-machines.kql) | Azure Monitor Log Analytics | Which machines used to report to this Log Analytics workspace and have now gone silent? |
| INV-LAW-02 | [law-heartbeat-agent-inventory.kql](law-heartbeat-agent-inventory.kql) | Azure Monitor Log Analytics | Which machines send data to this workspace, through which agent, and which still use the retired Log Analytics agent? |
| INV-MDE-01 | [mde-onboarding-status.kql](mde-onboarding-status.kql) | Microsoft Defender XDR advanced hunting | Which devices does Defender for Endpoint cover, and is the sensor on each one healthy? |
| INV-MDE-02 | [mde-discovered-unmanaged-devices.kql](mde-discovered-unmanaged-devices.kql) | Microsoft Defender XDR advanced hunting | Which devices on our networks has Defender seen from the outside, but does not protect? |
| INV-MDE-03 | [mde-inactive-sensors.kql](mde-inactive-sensors.kql) | Microsoft Defender XDR advanced hunting | Which devices look protected because they are onboarded, but have a sensor that does not report? |
| INV-CM-01 | [cm-client-health.sql](cm-client-health.sql) | Configuration Manager SQL | Which machines have a Configuration Manager client, and is each client still reporting? |
| INV-CM-02 | [cm-discovered-without-client.sql](cm-discovered-without-client.sql) | Configuration Manager SQL | Which machines does Configuration Manager know about but does not manage? |
| INV-CM-03 | [cm-inactive-clients.sql](cm-inactive-clients.sql) | Configuration Manager SQL | Which Configuration Manager clients have stopped reporting, and what is the first sign of it? |
| INV-CMP-01 | [cmpivot-arc-agent-service.kql](cmpivot-arc-agent-service.kql) | Configuration Manager CMPivot | Which Windows machines that Configuration Manager manages have no Azure Arc agent installed? |
| INV-PS-01 | [Get-ActiveDirectoryComputerInventory.ps1](Get-ActiveDirectoryComputerInventory.ps1) | PowerShell (Active Directory over LDAP) | Which computer accounts does Active Directory hold, and which of them look stale? |
| INV-PS-02 | [Compare-InventorySources.ps1](Compare-InventorySources.ps1) | PowerShell (CSV exports from the items above) | Which machines does each source know, and which machines does no management or security plane see? |

Validation status: the queries are schema-checked and the scripts static-checked, both on 2026-12-07. None of the items has been run against a live environment by the maintainers yet. The header of each item gives the details.

## 4. Where to start

Pick the row that matches the data sources you have.

| If you have | Run first | What you get |
| --- | --- | --- |
| Defender for Endpoint and Active Directory | INV-MDE-01, INV-PS-01, then INV-PS-02 | The domain machines that Defender for Endpoint does not see, and the stale computer accounts that make the gap look bigger than it is |
| Azure Arc or Azure virtual machines | INV-ARG-01, INV-ARG-04 or INV-ARG-05, then INV-ARG-02 | The servers Azure knows, which of them lack the monitoring or Defender extension, and which ones Azure has lost contact with |
| Configuration Manager | INV-CM-01, INV-CM-02, then INV-CM-03 | Which clients still report, which discovered machines have no client, and a work list of failing clients |
| Log Analytics or Microsoft Sentinel | INV-LAW-02, then INV-LAW-01 | The machines that send data to the workspace, the ones on the retired legacy agent, and the ones that have gone silent |

When you have two sources or more, export each list and run INV-PS-02. That comparison answers the question of the category. A run from the repository root can look like this. Sign in first as described in the help of each runner in `tools/`. Each runner writes `<ID>_<UTC time>Z.csv` to the output folder. Start the name of each script output file with the item ID and an underscore, as below, so that `tools/New-EvidenceManifest.ps1` can link the file to its item.

```powershell
$out = './out/2026-12-07'

# Exports
./tools/Invoke-MdeHuntingQuery.ps1 -Path ./01-inventory-and-agent-coverage/mde-onboarding-status.kql -OutputFolder $out
./tools/Invoke-ArgQuery.ps1 -Path ./01-inventory-and-agent-coverage/arg-arc-machines-inventory.kql -UseTenantScope -OutputFolder $out
./tools/Invoke-CmSqlQuery.ps1 -Path ./01-inventory-and-agent-coverage/cm-client-health.sql -ServerInstance cm-sql01.example.com -Database CM_P01 -OutputFolder $out
./01-inventory-and-agent-coverage/Get-ActiveDirectoryComputerInventory.ps1 -Server dc01.example.com -OutputPath "$out/INV-PS-01_ad-computers.csv"

# Comparison
$mde = Get-ChildItem -Path $out -Filter 'INV-MDE-01_*.csv' | Sort-Object -Property Name | Select-Object -Last 1
$arc = Get-ChildItem -Path $out -Filter 'INV-ARG-01_*.csv' | Sort-Object -Property Name | Select-Object -Last 1
$cm = Get-ChildItem -Path $out -Filter 'INV-CM-01_*.csv' | Sort-Object -Property Name | Select-Object -Last 1
./01-inventory-and-agent-coverage/Compare-InventorySources.ps1 -ActiveDirectoryPath "$out/INV-PS-01_ad-computers.csv" `
    -DefenderPath $mde.FullName -ArcPath $arc.FullName -ConfigMgrPath $cm.FullName `
    -OutputPath "$out/INV-PS-02_coverage-machines.csv" -SummaryPath "$out/INV-PS-02_coverage-summary.csv"
```

INV-CMP-01 runs in the Configuration Manager console. Start it on a small pilot collection before you use it on larger server collections.

## 5. From findings to plan

Every finding needs an owner and a decision: bring the machine under management by a date, confirm that it is retired and clean up its records under the normal change process, or record why it stays outside, with a reason and a date for review. The decisions are the evidence, not the raw lists.

| Plan task | Items | What the output feeds | Evidence that closes the task |
| --- | --- | --- | --- |
| `reassess-risk` (days 0-7) | INV-PS-02, INV-PS-01, INV-MDE-01, INV-MDE-02, INV-ARG-01, INV-CM-01, INV-CM-02, INV-LAW-02, INV-CMP-01 | How many machines exist, which planes see them and which no plane sees | The machine list from INV-PS-02 with an owner and a decision for every machine marked "Seen by no plane" |
| `agree-authority` (days 0-7) | INV-MDE-01, INV-MDE-02, INV-MDE-03, INV-ARG-02, INV-ARG-04, INV-ARG-05, INV-PS-02 | Which machines the SOC can see and act on, and which it cannot | A list of the machines outside the reach of response, each with a reason, a compensating measure and a date, agreed together with the SOC authority |
| `exercise-response` (days 8-30) | INV-LAW-01 | Known blind spots before the exercise | The exercise plan names the silent or uncovered machines, and the exercise report says how the team handled them |
| `validate-security` (days 31-90) | INV-ARG-01 to INV-ARG-05, INV-LAW-01, INV-MDE-03, INV-CM-01 to INV-CM-03, INV-PS-01 | The same items re-run with the same scope on a fixed schedule | Dated output folders with a manifest from `tools/New-EvidenceManifest.ps1`, showing whether the gaps close |
| `modernise-operations` (days 31-90) | INV-ARG-03, INV-LAW-02, INV-CM-03, INV-CMP-01 | Agent lifecycle: old Arc agent versions, machines on the retired agent, failing clients, servers without the Arc agent | Agent upgrades and rollout handled as a managed practice, shown by a narrower version spread and no machines on the legacy agent in the next run |
| `measure-response` (days 31-90) | INV-PS-02 with `-Summary` or `-SummaryPath` | Coverage as a metric | The summary CSV from each run, kept over time |

**Scorecard.** The indicator *Ownership and visibility* moves with two numbers from INV-PS-02: the share of machines that each plane sees (SharePercent in the summary) and the number of machines marked "Seen by no plane" (machines that only Active Directory knows). *Response performance* is not measured by this toolkit; the coverage gaps found here explain where response cannot act.

## 6. What these items cannot tell you

- **Machines that no source knows.** The comparison finds machines that at least one source knows. A machine outside the domain and outside Azure, without a Configuration Manager record and not seen by Defender device discovery, appears nowhere. Network records (DHCP, IP address management, switch and firewall data) and purchase and hosting registers are needed to close that gap.
- **Whether the agent collects the right data.** A heartbeat shows that the agent reaches the workspace, not which logs it sends; that depends on the data collection rules. An active Defender sensor says nothing about exclusions or protection settings; category 07 covers configuration. An extension in state Succeeded shows that it was installed, not that it works today.
- **Ownership and criticality.** The items show which plane sees a machine, not who owns it or how important it is. That has to come from the owners or a configuration register.
- **Devices that cannot run these agents.** Network equipment, appliances, printers and OT devices do not run them. Defender device discovery (INV-MDE-02) sees some of them from the network. Category 10 covers OT and disconnected systems.
- **Names as the only key.** INV-PS-02 matches on short host names. Two machines with the same name in different domains count as one, and a renamed machine counts as two. Use `-MatchOnNetBiosLength` when one source holds names cut to 15 characters.
- **The scope of each export.** Each answer is only as wide as the account and scope that produced it: the subscriptions the account can read, the workspace queried, the Configuration Manager site, the Active Directory domain. A machine that reports to another workspace looks silent in this one.
- **A point in time.** CMPivot sees only the clients that are online when it runs. The Defender and Log Analytics queries look back over a fixed window, set in each query, so a machine that has been offline for longer than the window is not in those lists.

## 7. Sources

Frameworks and plan:

- Norwegian National Security Authority (NSM), *NSM ICT Security Principles*, version 2.1: https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles (read 2026-12-06, as recorded in [docs/plan-mapping.md](../docs/plan-mapping.md))
- NIST, *The NIST Cybersecurity Framework (CSF) 2.0*, NIST CSWP 29: https://doi.org/10.6028/NIST.CSWP.29 (read 2026-12-06, as recorded in [docs/plan-mapping.md](../docs/plan-mapping.md))
- Plan task IDs and scorecard indicators: [docs/plan-mapping.md](../docs/plan-mapping.md)

Microsoft Learn pages behind the statements in this README. Each item lists the pages that confirm its schema in its own SOURCES header or `.LINK` entries.

- https://learn.microsoft.com/azure/azure-monitor/agents/azure-monitor-agent-migration (retrieved 2026-12-07) - Log Analytics agent retired on 31 August 2024; data upload can stop at any time after 2 March 2026
- https://learn.microsoft.com/azure/azure-arc/servers/agent-overview (retrieved 2026-12-06) - only agent versions released within the last year are officially supported; the himds service
- https://learn.microsoft.com/en-us/azure/azure-arc/servers/overview#agent-status (retrieved 2026-12-06) - heartbeat, Disconnected and Expired status of Arc-enabled servers
- https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/heartbeat (retrieved 2026-12-06) - Heartbeat table
- https://learn.microsoft.com/defender-endpoint/device-discovery (retrieved 2026-12-06) - onboarded devices discover unmanaged devices on their networks
- https://learn.microsoft.com/defender-endpoint/check-sensor-status (retrieved 2026-12-06) - sensor health states
- https://learn.microsoft.com/en-us/intune/configmgr/core/servers/manage/cmpivot (retrieved 2026-12-06) - CMPivot queries the clients that are online
- https://learn.microsoft.com/intune/configmgr/core/clients/manage/monitor-clients (retrieved 2026-12-06) - client activity and client status
- https://learn.microsoft.com/windows/win32/sysinfo/computer-names (retrieved 2026-12-07) - NetBIOS names are at most 15 bytes, and a longer DNS host name gives a truncated NetBIOS name
