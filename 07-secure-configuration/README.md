# 07 Secure configuration

Item prefix: `CFG`. All items are read-only.

## 1. What this category answers

Do our devices, servers and Azure resources run with the security settings we decided on, and where do they differ from them?

Most items read the verdicts that a platform already computes: the secure configuration assessment in Microsoft Defender Vulnerability Management, Azure machine configuration, Azure Policy, Microsoft Defender for Cloud and Configuration Manager configuration baselines. Where no platform checks a computer, one script reads core hardening settings from the computer itself. The result is a list of failing checks per device or resource, and the checks that fail on the most devices.

Protocol settings (SMB1, SMB signing, NTLM and LAN Manager, LDAP signing, LLMNR, NetBIOS, Schannel and TLS) belong to [06-tls-and-legacy-protocols](../06-tls-and-legacy-protocols/) and are not repeated here.

## 2. Why it matters now

**Many of the controls that limit an attack are settings.** After a first foothold, an attacker meets antivirus with real-time and tamper protection, the host firewall, disk encryption, credential protection in memory, and a unique password for each local administrator account. A setting that was right when a computer was installed can be changed later by hand, by an installer or by an old policy, and nobody notices until someone checks.

**Defaults move, older systems stay where they were.** Starting with Windows 11 version 22H2 and Windows Server 2025, Microsoft enables Credential Guard by default on domain-joined systems that are not domain controllers and that meet the license and hardware requirements. A device where Credential Guard was explicitly disabled before the upgrade keeps it disabled ([Credential Guard, default enablement](https://learn.microsoft.com/windows/security/identity-protection/credential-guard/#default-enablement)). Microsoft removed Windows PowerShell 2.0 from Windows 11 version 24H2 in August 2025 and from Windows Server 2025 in September 2025 ([Removed features](https://learn.microsoft.com/windows/whats-new/removed-features)). Older systems keep the old settings until someone changes them, so the same estate can hold very different levels of protection.

**The plan and the frameworks ask for it.** The 90-day action plan of the whitepaper *Cyber Resilience at Machine Speed* (December 2026 edition) uses this category to remove unnecessary exposure (`reduce-exposure`, days 0 to 7) and to establish continuous security validation (`validate-security`, days 31 to 90), which means running the same items on a schedule and keeping the output. The [NIST Cybersecurity Framework 2.0](https://doi.org/10.6028/NIST.CSWP.29) asks that configuration management practices are established and applied (PR.PS-01). The [NSM ICT Security Principles](https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles) ask the organisation to deactivate unnecessary functionality (measure 2.3.3), to establish and maintain standard security configurations (2.3.4) and to verify that active configurations comply with the approved ones (2.3.5). See [docs/plan-mapping.md](../docs/plan-mapping.md).

## 3. Items

| ID | File | Data source | Question |
| --- | --- | --- | --- |
| CFG-MDE-01 | [mde-secure-configuration-noncompliant.kql](mde-secure-configuration-noncompliant.kql) | Microsoft Defender XDR advanced hunting | Which applicable secure configuration checks fail on our onboarded devices, and on which devices? |
| CFG-MDE-02 | [mde-secure-configuration-top-gaps.kql](mde-secure-configuration-top-gaps.kql) | Microsoft Defender XDR advanced hunting | Which secure configuration checks fail on the most devices, and which of them weigh most? |
| CFG-MDE-03 | [mde-security-controls-failing.kql](mde-security-controls-failing.kql) | Microsoft Defender XDR advanced hunting | On which onboarded devices are security controls, such as antivirus protection, switched off or not configured as Microsoft recommends? |
| CFG-ARG-01 | [arg-machine-configuration-noncompliant.kql](arg-machine-configuration-noncompliant.kql) | Azure Resource Graph | Which Azure and Azure Arc-enabled machines fail a machine configuration assignment, which settings fail, and why? |
| CFG-ARG-02 | [arg-defender-for-cloud-unhealthy.kql](arg-defender-for-cloud-unhealthy.kql) | Azure Resource Graph | Which Azure resources fail Microsoft Defender for Cloud recommendations, how severe are the failures, and how long have they been open? |
| CFG-ARG-03 | [arg-policy-noncompliance-by-assignment.kql](arg-policy-noncompliance-by-assignment.kql) | Azure Resource Graph | Which Azure Policy assignments have non-compliant resources, how many, and which of those assignments are set not to enforce their effect? |
| CFG-CM-01 | [cm-configuration-baseline-compliance.sql](cm-configuration-baseline-compliance.sql) | Configuration Manager SQL | Which compliance state does each device report for each deployed configuration baseline? |
| CFG-CMP-01 | [cmpivot-defender-antivirus-status.kql](cmpivot-defender-antivirus-status.kql) | Configuration Manager CMPivot | On which online clients is Microsoft Defender Antivirus protection off, out of date or not scanning? |
| CFG-PS-01 | [Get-HardeningSnapshot.ps1](Get-HardeningSnapshot.ps1) | PowerShell (CIM, registry and built-in cmdlets, local or over WinRM) | Are Defender Antivirus, the firewall, BitLocker, Secure Boot, LSA protection, Credential Guard, WDigest, Remote Desktop, Windows PowerShell 2.0, Windows LAPS and the built-in Administrator account set as expected on this computer, or on each named computer? |

Validation status: the queries are schema-checked and the script is static-checked, on the dates in each item's header. None of the items has been run against a live environment by the maintainers yet.

## 4. Where to start

Pick the row that matches the data sources you have.

| If you have | Run first | What you get |
| --- | --- | --- |
| Defender for Endpoint with Defender Vulnerability Management | CFG-MDE-02, then CFG-MDE-03 and CFG-MDE-01 | The checks that fail on the most devices, the devices where antivirus or other controls are off, and the devices behind each failing check |
| Azure or Azure Arc | CFG-ARG-03, then CFG-ARG-01 and CFG-ARG-02 | Policy assignments with non-compliant resources and those set not to enforce, machine configuration failures per setting, and open Defender for Cloud recommendations |
| Configuration Manager | CFG-CM-01, then CFG-CMP-01 | The compliance state per configuration baseline and device, then the live antivirus state of the online clients |
| None of these, or a short list of computers to confirm | CFG-PS-01 | The hardening settings as each computer reports them |

A run from the repository root can look like this. Sign in first as described in the help of each runner in `tools/`. Each runner writes `<ID>_<UTC time>Z.csv` to the output folder. Start the name of each script output file with the item ID and an underscore, as below, so that `tools/New-EvidenceManifest.ps1` can link the file to its item.

```powershell
$out = './out/2026-12-07'

./tools/Invoke-MdeHuntingQuery.ps1 -Path ./07-secure-configuration/mde-*.kql -OutputFolder $out
./tools/Invoke-ArgQuery.ps1 -Path ./07-secure-configuration/arg-*.kql -UseTenantScope -OutputFolder $out
./tools/Invoke-CmSqlQuery.ps1 -Path ./07-secure-configuration/cm-*.sql -ServerInstance cm-sql01.example.com -Database CM_P01 -OutputFolder $out
./07-secure-configuration/Get-HardeningSnapshot.ps1 -ComputerName srv01.example.com, srv02.example.com -OutputPath "$out/CFG-PS-01_hardening.csv"
```

CFG-CMP-01 runs in the Configuration Manager console. Start it on a small pilot collection before you use it on larger collections. CFG-PS-01 reads the local computer without network traffic; with `-ComputerName` it connects over WinRM. Run it as a local administrator, or some checks say NotAvailable.

The sources do not always agree. Each platform uses its own checks and its own schedule, and a device can pass a Configuration Manager baseline and still fail a Defender check for the same setting. Confirm a short list with CFG-PS-01 or CFG-CMP-01 before you act on it.

## 5. From findings to plan

Sort the findings by check, not by device. A check that fails on many devices points to a baseline that is missing, not assigned or overridden: fix it once in Intune, Group Policy, Azure Policy or machine configuration, and let the devices pick it up. A check that fails on a few devices points to exceptions: record each one with an owner, a reason and an end date. Where the platform supports it, record an exception in the platform, for example as an Azure Policy exemption, instead of removing the check.

| Plan task | Items | What the output feeds | Evidence that closes the task |
| --- | --- | --- | --- |
| `reduce-exposure` (days 0-7) | CFG-MDE-02, CFG-MDE-03, CFG-ARG-02, CFG-CMP-01, CFG-PS-01 | Devices where antivirus, the firewall, disk encryption or credential protection is off, and the checks that fail on the most devices | For each device on the list, the protection turned back on or an exception with an owner and an end date; a ranked list of baseline gaps with an owner for each gap |
| `validate-security` (days 31-90) | CFG-MDE-01, CFG-ARG-01, CFG-ARG-03, CFG-CM-01, CFG-PS-01 | The same checks, run again on a schedule and compared with the previous run | Dated output of each run, kept next to the earlier runs, that shows the failing checks going down and new drift found within one cycle |

**Scorecard.** The indicator *Mitigation latency* includes the age of open findings (categories 03 and 07). For this category, count the days each failing check has been open. CFG-ARG-02 shows how long each Defender for Cloud recommendation has been unhealthy. For the other items, compare dated runs: a check that fails in two runs a month apart has been open for at least a month.

## 6. What these items cannot tell you

- **Devices that no source sees.** Each item covers only the machines its source knows: onboarded devices, Azure and Azure Arc machines, or Configuration Manager clients. Category 01 finds machines that no plane sees. CFG-PS-01 can read a short list of the rest.
- **Whether the standard is right.** The items compare each device with the checks a platform or your own baselines define. They do not tell you whether those checks fit your risk, and they do not know about exceptions you have accepted.
- **Protocol settings.** SMB, NTLM, LDAP, LLMNR, NetBIOS, Schannel and TLS are covered by category 06.
- **Identity configuration.** Microsoft Entra ID settings, Conditional Access and Active Directory configuration are not read here. Category 08 covers privileged accounts and credentials, and names what it leaves out.
- **Applications and network equipment.** Settings inside applications (for example database servers and web servers), network devices, firewalls and OT controllers are not covered. Category 10 covers OT and disconnected systems.
- **Other operating systems in the script.** CFG-PS-01 reads Windows only.
- **A point in time.** CMPivot sees only the clients that are online when it runs, CFG-PS-01 is a snapshot, and each platform refreshes its assessments on its own schedule. Keep dated output to see change over time.

## 7. Sources

Frameworks and plan:

- Norwegian National Security Authority (NSM), *NSM ICT Security Principles*, version 2.1: https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles (read 2026-12-06, as recorded in [docs/plan-mapping.md](../docs/plan-mapping.md))
- NIST, *The NIST Cybersecurity Framework (CSF) 2.0*, NIST CSWP 29: https://doi.org/10.6028/NIST.CSWP.29 (read 2026-12-06, as recorded in [docs/plan-mapping.md](../docs/plan-mapping.md))
- Plan task IDs and scorecard indicators: [docs/plan-mapping.md](../docs/plan-mapping.md)

Microsoft Learn pages behind the statements in this README. Each item lists the pages that confirm its schema in its own SOURCES header or `.LINK` entries.

- https://learn.microsoft.com/windows/security/identity-protection/credential-guard/ (retrieved 2026-12-07) - default enablement from Windows 11 version 22H2 and Windows Server 2025, and that an explicit disable is kept
- https://learn.microsoft.com/windows/whats-new/removed-features (retrieved 2026-12-06) - removal of Windows PowerShell 2.0 from Windows 11 version 24H2 and Windows Server 2025
- https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicetvmsecureconfigurationassessment-table (retrieved 2026-12-06) - the secure configuration assessment that CFG-MDE-01 to CFG-MDE-03 read
- https://learn.microsoft.com/en-us/azure/governance/policy/samples/resource-graph-samples-guest-configuration (retrieved 2026-12-07) - machine configuration compliance in Azure Resource Graph
- https://learn.microsoft.com/en-us/azure/governance/policy/concepts/assignment-structure (retrieved 2026-12-06) - policy assignments that do not enforce their effect (enforcementMode)
- https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/compliance-settings-views-configuration-manager (retrieved 2026-12-07) - configuration baseline compliance in the site database
- https://learn.microsoft.com/en-us/intune/configmgr/core/servers/manage/cmpivot (retrieved 2026-12-06) - CMPivot queries the clients that are online
