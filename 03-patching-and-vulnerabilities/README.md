# 03 Patching and vulnerabilities

## 1. What this category answers

- Which machines miss security updates, and which known vulnerabilities are open on which machines.
- How old the gaps are: days since the vendor released the fix, or since the vulnerability became public.
- How fresh the assessment behind each answer is.
- How many days pass from vendor release to installation, per group and per month (patch latency).
- Which machines no patch process reaches or reports on.

Every item is read-only. Nothing in this folder installs, approves or schedules an update.

## 2. Why it matters now

Known vulnerabilities are used in real attacks. The time between a published fix and its installation is time in which a machine can be attacked with a known method.

- CISA maintains the Known Exploited Vulnerabilities (KEV) catalog, which it describes as the authoritative source of vulnerabilities that have been exploited in the wild, and says organisations should use it as an input to their vulnerability management prioritisation. [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- NSM ICT Security Principles 2.3.1 asks for centrally managed practices for security updates, and 3.1.1 for regular vulnerability assessments with automated tools. [NSM ICT Security Principles](https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles)
- NIST CSF 2.0 asks that vulnerabilities in assets are identified, validated and recorded (ID.RA-01), that they are used to prioritise the response (ID.RA-05), and that software is maintained commensurate with risk (PR.PS-02). [NIST CSWP 29](https://doi.org/10.6028/NIST.CSWP.29)
- The 90-day plan in the whitepaper *Cyber Resilience at Machine Speed* puts "prioritise critical vulnerabilities" in the first week (task `reduce-exposure`) and remediation metrics before day 90 (task `measure-response`). Its scorecard tracks Mitigation latency: days from release to installation of security updates, and the age of open findings. [docs/plan-mapping.md](../docs/plan-mapping.md)

The vendors already record what is needed to act on this. Defender Vulnerability Management marks whether public exploit code exists for each vulnerability, and Azure Update Manager and Windows Update for Business reports record when each update was released and when it was installed.

## 3. Items

| ID | File | Data source | Question |
| --- | --- | --- | --- |
| PAT-ARG-01 | [arg-update-manager-pending-updates.kql](arg-update-manager-pending-updates.kql) | Azure Resource Graph | Which Azure VMs and Arc-enabled servers have critical or security updates pending, and how fresh is the assessment that says so? |
| PAT-ARG-02 | [arg-update-manager-assessment-age.kql](arg-update-manager-assessment-age.kql) | Azure Resource Graph | Which of our Azure VMs and Arc-enabled servers have no recent update assessment, so that we do not know what they are missing? |
| PAT-ARG-03 | [arg-update-manager-patch-settings.kql](arg-update-manager-patch-settings.kql) | Azure Resource Graph | Which mechanism installs updates on each Azure VM and Arc-enabled server, and which machines have no periodic assessment? |
| PAT-ARG-04 | [arg-update-manager-installation-history.kql](arg-update-manager-installation-history.kql) | Azure Resource Graph | Which update installation runs failed, left updates pending, ran out of maintenance window or still wait for a restart? |
| PAT-ARG-05 | [arg-update-manager-update-latency.kql](arg-update-manager-update-latency.kql) | Azure Resource Graph | How many days passed between the vendor's release of an update and its installation on each machine in the last 30 days? |
| PAT-ARG-06 | [arg-defender-for-cloud-software-update-findings.kql](arg-defender-for-cloud-software-update-findings.kql) | Azure Resource Graph | Which vulnerable software does Defender for Cloud find on our machines, which version fixes it, and how long has each finding been open? |
| PAT-ARG-07 | [arg-update-manager-pending-update-age.kql](arg-update-manager-pending-update-age.kql) | Azure Resource Graph | Which security and critical updates are still pending on each machine, and how many days ago did the vendor release them? |
| PAT-LAW-01 | [law-wufb-quality-update-latency.kql](law-wufb-quality-update-latency.kql) | Azure Monitor Log Analytics | For each Windows 10 and 11 device, how many days did it take to install the monthly security updates released in the last 90 days, and which devices still do not have them? |
| PAT-MDE-01 | [mde-missing-security-updates.kql](mde-missing-security-updates.kql) | Microsoft Defender XDR advanced hunting | Which security updates are missing on which onboarded devices, and how many known and exploitable vulnerabilities would each update close? |
| PAT-MDE-02 | [mde-vulnerabilities-with-known-exploit.kql](mde-vulnerabilities-with-known-exploit.kql) | Microsoft Defender XDR advanced hunting | Which onboarded devices have vulnerabilities for which public exploit code exists, and which update or software change removes them? |
| PAT-MDE-03 | [mde-internet-facing-device-vulnerabilities.kql](mde-internet-facing-device-vulnerabilities.kql) | Microsoft Defender XDR advanced hunting | Which devices that Defender marks as internet-facing have vulnerable software with a high CVSS score or public exploit code? |
| PAT-MDE-04 | [mde-vulnerable-software-summary.kql](mde-vulnerable-software-summary.kql) | Microsoft Defender XDR advanced hunting | Which software versions carry the most vulnerabilities across our devices, on how many devices, and which of them have no security update? |
| PAT-MDE-05 | [mde-vulnerability-age.kql](mde-vulnerability-age.kql) | Microsoft Defender XDR advanced hunting | How long have the vulnerabilities that are still open on our devices been publicly known, per device group? |
| PAT-CM-01 | [cm-required-updates-by-device.sql](cm-required-updates-by-device.sql) | Configuration Manager SQL | How many updates does each device in a collection still need, how many are security or critical updates, and when did the device last scan? |
| PAT-CM-02 | [cm-update-scan-age.sql](cm-update-scan-age.sql) | Configuration Manager SQL | Which devices in a collection have not completed a software update scan recently, or never reported one, so that their compliance data cannot be trusted? |
| PAT-CM-03 | [cm-required-security-updates-summary.sql](cm-required-security-updates-summary.sql) | Configuration Manager SQL | Which security and critical updates are required by the most devices in a collection, and is each of them deployed at all? |
| PAT-CMP-01 | [cmpivot-missing-updates.kql](cmpivot-missing-updates.kql) | Configuration Manager CMPivot | Right now, how many applicable software updates are not installed on each online device in the collection? |
| PAT-CMP-02 | [cmpivot-devices-without-hotfix.kql](cmpivot-devices-without-hotfix.kql) | Configuration Manager CMPivot | Which online devices in the collection do not list a specific update, for example the fix for a vulnerability that is being exploited? |
| PAT-PS-01 | [Get-InstalledUpdateHistory.ps1](Get-InstalledUpdateHistory.ps1) | PowerShell (Windows Update Agent history, Get-HotFix) | When did each computer last install an update, did recent installations fail, and what is the newest entry in the hotfix list? |
| PAT-PS-02 | [Get-PendingRebootStatus.ps1](Get-PendingRebootStatus.ps1) | PowerShell (registry, Windows Update Agent, WMI) | Which computers wait for a restart to complete updates, and how long have they been running? |
| PAT-PS-03 | [Measure-PatchLatency.ps1](Measure-PatchLatency.ps1) | PowerShell (CSV exports) | What are the median and 90th percentile days from release to installation per group and per month, and how many updates are open past the target? |

## 4. Where to start

Run the freshness item for a source before you trust its counts. A machine whose last assessment or scan is old can look clean.

| If you have | Run first | Then |
| --- | --- | --- |
| Azure Update Manager (Azure VMs, Arc-enabled servers) | PAT-ARG-02, to find machines without a recent assessment | PAT-ARG-01 for the work list, then PAT-ARG-05 and PAT-ARG-07 into Measure-PatchLatency.ps1 for the latency baseline |
| Defender for Endpoint with Defender Vulnerability Management | PAT-MDE-02, vulnerabilities with public exploit code | PAT-MDE-03 for internet-facing devices, PAT-MDE-01 for the updates that close the most |
| Configuration Manager | PAT-CM-02, scan age per device | PAT-CM-01 per device and PAT-CM-03 per update |
| Windows Update for Business reports | PAT-LAW-01 | Measure-PatchLatency.ps1 on its export |
| No central tool, or a zone that cloud tools do not reach | Get-InstalledUpdateHistory.ps1 | Get-PendingRebootStatus.ps1 |

A first baseline for Azure, from the repository root. 14 days is only an example; use the target in your own policy.

```powershell
# Run the Resource Graph items and save one CSV per item
.\tools\Invoke-ArgQuery.ps1 -Path .\03-patching-and-vulnerabilities\arg-*.kql -UseTenantScope -OutputFolder .\out\2026-12-07

# Latency from installed (PAT-ARG-05) and still open (PAT-ARG-07) updates
.\03-patching-and-vulnerabilities\Measure-PatchLatency.ps1 -Path (Get-ChildItem .\out\2026-12-07\PAT-ARG-05_*.csv, .\out\2026-12-07\PAT-ARG-07_*.csv).FullName -TargetDays 14 -OutputPath .\out\2026-12-07\PAT-PS-03_latency.csv

# Row counts and hashes for the evidence folder
.\tools\New-EvidenceManifest.ps1 -Path .\out\2026-12-07 -Note 'Patching baseline'
```

The Defender, Log Analytics and Configuration Manager items run the same way with `tools/Invoke-MdeHuntingQuery.ps1`, `tools/Invoke-LawQuery.ps1` and `tools/Invoke-CmSqlQuery.ps1`. Each item's header gives the exact command.

## 5. From findings to plan

Every finding ends as one of two things: a fix with an owner and a date, or an exception with an owner, an interim control and a review date.

### Plan tasks

| Plan task | Items | Evidence that closes the task |
| --- | --- | --- |
| `reduce-exposure` (days 0-7) | PAT-ARG-01, PAT-ARG-02, PAT-ARG-03, PAT-ARG-04, PAT-ARG-06, PAT-ARG-07, PAT-MDE-01 to PAT-MDE-04, PAT-CM-01 to PAT-CM-03, PAT-CMP-01, PAT-CMP-02, PAT-PS-01, PAT-PS-02 | A dated work list of machines with missing security updates, starting with vulnerabilities that have public exploit code and machines that face the internet. Every row is fixed, shown by a re-run of the same item, or has a recorded exception. |
| `measure-response` (days 31-90) | PAT-ARG-04, PAT-ARG-05, PAT-ARG-07, PAT-LAW-01, PAT-MDE-05, PAT-PS-03 | The Mitigation latency indicator below: a target per group, the first measurement kept with its input files, and the date of the next one. |
| `validate-security` (days 31-90) | PAT-ARG-02, PAT-CM-02, PAT-PS-01 | The same items re-run on a schedule with the output kept. Machines with a stale assessment are fixed or reported as not measured. |
| `modernise-operations` (days 31-90) | PAT-ARG-03 | A decision per group on how updates are orchestrated and restarted, so that installation does not depend on manual steps. |

### Scorecard indicator: Mitigation latency

This is how the toolkit defines the indicator. Use the same definition every month, or the trend means nothing.

| Part | Definition |
| --- | --- |
| Start | The date the vendor released the security update. For a vulnerability with no update yet, the date it became public; it stays open until it is removed or covered by an exception. |
| Stop | Installed and verified: the update is installed, any restart it needs has taken place, and a later assessment or scan no longer reports it as missing. An installation date alone is not the stop. |
| Denominator | All machines in scope, including machines that no tool reaches. Take the machine list from [01 Inventory and agent coverage](../01-inventory-and-agent-coverage/). Machines without a current assessment are counted and reported as not measured. They are never left out. |
| Exceptions | Each has an owner, an interim control (for example tighter network access or a workaround from the vendor) and a review date. An exception past its date counts as open. |
| Report | Per group and per month: median and 90th percentile days to install, open updates over the target and the age of the oldest, the share within target, and the number of machines not measured. |

How the items fill the definition:

- **Start.** ReleaseDate in PAT-ARG-05 and PAT-ARG-07 (Update Manager) and in PAT-LAW-01 (Windows Update for Business reports). PAT-MDE-05 gives the age of open vulnerabilities since they became public.
- **Stop.** InstallDate in PAT-ARG-05 and PAT-LAW-01 is when the installation was recorded, so verify the rest separately: the restart with PAT-ARG-04 or Get-PendingRebootStatus.ps1, and a fresh assessment with PAT-ARG-02 or PAT-CM-02. Where you cannot verify, report the installation date as such.
- **Calculation.** Measure-PatchLatency.ps1 gives the median, the 90th percentile, the open updates over target and the share within target per group and per release month.
- **Denominator.** The script only sees machines that are in its input. Add the not-measured count from PAT-ARG-02, PAT-CM-02 and the coverage items next to its result.

### Systems that cannot follow the normal cycle

- Software that is out of vendor support cannot be fixed by patching. Handle it in [04 OS versions and end of support](../04-os-versions-and-end-of-support/) with an owner, a replacement date and an interim control, and keep it in the denominator.
- OT systems and systems in disconnected zones need their own update process and interim controls. See [10 OT and disconnected systems](../10-ot-and-disconnected/). Get-InstalledUpdateHistory.ps1 and Get-PendingRebootStatus.ps1 run inside such a zone without cloud access.
- Machines that no tool reaches belong in the coverage work in [01 Inventory and agent coverage](../01-inventory-and-agent-coverage/) before any latency figure is reported for them.

## 6. What these items cannot tell you

- **Machines that no tool knows.** Each item sees only the machines that report to its source. A short result can mean a small gap or a large blind spot. Start from [01 Inventory and agent coverage](../01-inventory-and-agent-coverage/).
- **Whether a vulnerability can be exploited in your environment.** CVSS scores and the public exploit flag are general signals. They do not know your network paths or your compensating controls.
- **Software and devices outside the sources.** Update Manager, Configuration Manager and Windows Update for Business reports cover the updates that the machine's update source offers. Defender covers the software it inventories on onboarded devices. Firmware, network devices, appliances and other software are covered only where one of these tools assesses them.
- **Latency for Linux updates in Update Manager.** Learn states that the release date is currently not available for Linux updates, so PAT-ARG-05 and PAT-ARG-07 leave them out. PAT-ARG-01 still counts them as pending.
- **Live state.** Most items read stored results, which are only as fresh as the last assessment or scan. CMPivot and the scripts read live state, but only from machines that are online and reachable.
- **Weaknesses that need a configuration change rather than an update.** See [07 Secure configuration](../07-secure-configuration/).
- An empty result is not proof that nothing is wrong. Check the freshness items and the coverage first.

## 7. Sources

Authorities and plan

- CISA, Known Exploited Vulnerabilities Catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog (retrieved 2026-12-07)
- NSM, NSM ICT Security Principles, version 2.1: https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles (retrieved 2026-12-06, as listed in docs/plan-mapping.md)
- NIST, The NIST Cybersecurity Framework (CSF) 2.0, NIST CSWP 29: https://doi.org/10.6028/NIST.CSWP.29 (retrieved 2026-12-06, as listed in docs/plan-mapping.md)
- Plan tasks and scorecard indicators of the whitepaper *Cyber Resilience at Machine Speed* (December 2026 edition), as listed in [docs/plan-mapping.md](../docs/plan-mapping.md)

Microsoft Learn: Azure Update Manager and Azure Resource Graph

- https://learn.microsoft.com/azure/update-manager/query-logs (retrieved 2026-12-06)
- https://learn.microsoft.com/azure/update-manager/sample-query-logs (retrieved 2026-12-06)
- https://learn.microsoft.com/azure/virtual-machines/automatic-vm-guest-patching (retrieved 2026-12-06)
- https://learn.microsoft.com/azure/governance/resource-graph/concepts/query-language (retrieved 2026-12-06)
- https://learn.microsoft.com/azure/virtual-machines/resource-graph-samples (retrieved 2026-12-06)
- https://learn.microsoft.com/azure/azure-arc/servers/resource-graph-samples (retrieved 2026-12-07)
- https://learn.microsoft.com/azure/templates/microsoft.compute/virtualmachines (retrieved 2026-12-06)
- https://learn.microsoft.com/azure/templates/microsoft.hybridcompute/machines (retrieved 2026-12-06)

Microsoft Learn: Defender for Cloud

- https://learn.microsoft.com/azure/defender-for-cloud/transition-grouped-individual-recommendations (retrieved 2026-12-06)
- https://learn.microsoft.com/azure/defender-for-cloud/remediate-vulnerability-findings-vm (retrieved 2026-12-06)
- https://learn.microsoft.com/azure/defender-for-cloud/review-security-recommendations (retrieved 2026-12-06)
- https://learn.microsoft.com/azure/defender-for-cloud/security-recommendations (retrieved 2026-12-06)
- https://learn.microsoft.com/azure/defender-for-cloud/review-exemptions (retrieved 2026-12-07)
- https://learn.microsoft.com/python/api/azure-mgmt-security/azure.mgmt.security.models.assessmentstatus (retrieved 2026-12-06)

Microsoft Learn: Defender XDR and Defender Vulnerability Management

- https://learn.microsoft.com/defender-xdr/advanced-hunting-devicetvmsoftwarevulnerabilities-table (retrieved 2026-12-06)
- https://learn.microsoft.com/defender-xdr/advanced-hunting-devicetvmsoftwarevulnerabilitieskb-table (retrieved 2026-12-06)
- https://learn.microsoft.com/defender-xdr/advanced-hunting-deviceinfo-table (retrieved 2026-12-06)
- https://learn.microsoft.com/defender-vulnerability-management/tvm-hunt-exposed-devices (retrieved 2026-12-06)

Microsoft Learn: Windows Update for Business reports

- https://learn.microsoft.com/windows/deployment/update/wufb-reports-schema-ucclientupdatestatus (retrieved 2026-12-06)
- https://learn.microsoft.com/windows/deployment/update/wufb-reports-schema-enumerated-types (retrieved 2026-12-06)
- https://learn.microsoft.com/windows/deployment/update/wufb-reports-overview (retrieved 2026-12-06)
- https://learn.microsoft.com/windows/deployment/update/wufb-reports-faq (retrieved 2026-12-06)

Microsoft Learn: Configuration Manager

- https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/software-updates-views-configuration-manager (retrieved 2026-12-06)
- https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/status-alert-views-configuration-manager (retrieved 2026-12-06)
- https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/compliance-settings-views-configuration-manager (retrieved 2026-12-06)
- https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/sample-queries-software-updates-configuration-manager (retrieved 2026-12-06)
- https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/sample-queries-discovery-configuration-manager (retrieved 2026-12-06)
- https://learn.microsoft.com/intune/configmgr/develop/core/understand/sqlviews/sample-queries-compliance-settings-configuration-manager (retrieved 2026-12-06)
- https://learn.microsoft.com/intune/configmgr/core/plan-design/hierarchy/state-messages (retrieved 2026-12-06)
- https://learn.microsoft.com/troubleshoot/mem/configmgr/setup-migrate-backup-recovery/state-messaging-description (retrieved 2026-12-06)
- https://learn.microsoft.com/intune/configmgr/sum/get-started/configure-classifications-and-products (retrieved 2026-12-06)
- https://learn.microsoft.com/intune/configmgr/sum/deploy-use/monitor-software-updates (retrieved 2026-12-06)
- https://learn.microsoft.com/intune/configmgr/core/clients/manage/inventory/resource-explorer-classes (retrieved 2026-12-06)
- https://learn.microsoft.com/intune/configmgr/core/servers/manage/cmpivot (retrieved 2026-12-07)
- https://learn.microsoft.com/intune/configmgr/core/servers/manage/cmpivot-overview (retrieved 2026-12-07)
- https://learn.microsoft.com/intune/configmgr/core/servers/manage/cmpivot-changes (retrieved 2026-12-07)
- https://learn.microsoft.com/intune/configmgr/core/servers/deploy/install/list-of-prerequisite-checks#pending-system-restart (retrieved 2026-12-06)
- https://learn.microsoft.com/intune/configmgr/core/clients/manage/manage-clients#restart-clients (retrieved 2026-12-06)

Microsoft Learn: Windows Update Agent, WMI and PowerShell

- https://learn.microsoft.com/windows/win32/api/wuapi/nn-wuapi-iupdatesearcher (retrieved 2026-12-06)
- https://learn.microsoft.com/windows/win32/api/wuapi/nf-wuapi-iupdatesearcher-gettotalhistorycount (retrieved 2026-12-06)
- https://learn.microsoft.com/windows/win32/api/wuapi/nf-wuapi-iupdatesearcher-queryhistory (retrieved 2026-12-06)
- https://learn.microsoft.com/windows/win32/api/wuapi/nn-wuapi-iupdatehistoryentry (retrieved 2026-12-06)
- https://learn.microsoft.com/windows/win32/api/wuapi/ne-wuapi-updateoperation (retrieved 2026-12-06)
- https://learn.microsoft.com/windows/win32/api/wuapi/ne-wuapi-operationresultcode (retrieved 2026-12-06)
- https://learn.microsoft.com/windows/win32/api/wuapi/nn-wuapi-isysteminformation (retrieved 2026-12-06)
- https://learn.microsoft.com/windows/win32/wua_sdk/using-wua-from-a-remote-computer (retrieved 2026-12-06)
- https://learn.microsoft.com/windows/deployment/update/windows-update-error-reference (retrieved 2026-12-06)
- https://learn.microsoft.com/windows/win32/cimwin32prov/win32-quickfixengineering (retrieved 2026-12-07)
- https://learn.microsoft.com/windows/win32/cimwin32prov/win32-operatingsystem (retrieved 2026-12-06)
- https://learn.microsoft.com/windows/win32/wmisdk/wmi-tasks--desktop-management (retrieved 2026-12-06)
- https://learn.microsoft.com/powershell/module/microsoft.powershell.management/get-hotfix (retrieved 2026-12-06)
