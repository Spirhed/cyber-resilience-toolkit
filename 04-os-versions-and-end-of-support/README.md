# 04 OS versions and end of support

Item prefix: `OSV`. All items are read-only.

## 1. What this category answers

Which operating system versions, and which SQL Server versions, do we run? Which of them are out of vendor support or will be within 12 to 24 months, and where are they?

The items read the versions that Defender for Endpoint, Configuration Manager, Azure Resource Graph (Azure Arc and Azure virtual machines) and Log Analytics record, and the version that a Windows computer reports about itself. They match each version to the last day of security updates that Microsoft publishes for it, kept in two reference files in [reference/](../reference/). The result is a list of systems with a status (Unsupported, EndsWithin12Months, EndsWithin24Months or Supported), the end date and the place where each system was found.

## 2. Why it matters now

**Security updates end on a fixed date.** Under Microsoft's [Fixed Lifecycle Policy](https://learn.microsoft.com/en-us/lifecycle/policies/fixed), security updates are provided in the Mainstream and Extended Support phases. After that they are only available through the paid Extended Security Update (ESU) program. Windows 10 and 11 follow the [Modern Lifecycle Policy](https://learn.microsoft.com/en-us/lifecycle/policies/modern): a product stays in support only while the customer stays current, so each Windows 10 and 11 version has its own end of servicing. Dates from the Microsoft lifecycle pages, as recorded in the reference files:

| Product | Security updates without ESU ended or end | Last ESU date listed |
| --- | --- | --- |
| Windows Server 2012 and 2012 R2 | 2023-10-10 | 2026-10-13 (passed) |
| SQL Server 2014 | 2024-07-09 | 2027-07-12 |
| Windows 10 version 22H2 (Home, Pro, Enterprise, Education) | 2025-10-14 | 2028-10-10 (ESU for commercial use, year 3) |
| SQL Server 2016 | 2026-07-14 | 2029-07-17 |
| Windows 11 Enterprise and Education version 23H2 | 2026-11-10 | none |
| Windows Server 2016 | 2027-01-12 | 2030-01-08 |
| Windows 10 Enterprise LTSC 2021 | 2027-01-12 | 2030-01-08 |
| Windows 11 Enterprise and Education version 24H2 | 2027-10-12 | none |
| SQL Server 2017 | 2027-10-12 | none |

**ESU is a bridge, not a plan.** Microsoft describes the ESU program as a last resort paid option that is not intended as a long-term solution, but as a temporary bridge while one migrates to a supported platform ([Lifecycle FAQ - Extended Security Updates](https://learn.microsoft.com/en-us/lifecycle/faq/extended-security-updates)). A system on ESU still needs an end date and a replacement plan.

**OT keeps systems for longer.** [NIST SP 800-82 Rev. 3](https://doi.org/10.6028/NIST.SP.800-82r3) notes that OT components often live 10 to 15 years or longer, against 3 to 5 years in IT, and that OT systems may run operating systems that are no longer supported. An unsupported system receives no security updates, so a faster patch tempo does not help it. It needs isolation, compensating controls and a replacement date with a budget owner.

**The plan and the frameworks ask for it.** The 90-day action plan of the whitepaper *Cyber Resilience at Machine Speed* (December 2026 edition) starts the risk reassessment (`reassess-risk`, days 0 to 7) with categories 01 and 04, and uses this category again to review supply chains, firmware and critical infrastructure (`review-dependencies`, days 31 to 90). The [NIST Cybersecurity Framework 2.0](https://doi.org/10.6028/NIST.CSWP.29) asks that systems are managed throughout their life cycles (ID.AM-08) and that software is maintained, replaced and removed commensurate with risk (PR.PS-02). The [NSM ICT Security Principles](https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles) ask the organisation to identify the software in use (measure 1.2.4) and to have centrally managed practices for security updates (2.3.1). See [docs/plan-mapping.md](../docs/plan-mapping.md).

## 3. Items

| ID | File | Data source | Question |
| --- | --- | --- | --- |
| OSV-ARG-01 | [arg-arc-windows-server-end-of-support.kql](arg-arc-windows-server-end-of-support.kql) | Azure Resource Graph | Which Azure Arc-enabled Windows servers run a Windows Server version that is out of support or will be within 12 or 24 months, and what ESU state does Azure Arc report for them? |
| OSV-ARG-02 | [arg-arc-sql-server-end-of-support.kql](arg-arc-sql-server-end-of-support.kql) | Azure Resource Graph | Which SQL Server instances enabled by Azure Arc run a version that is out of support or will be within 12 or 24 months, and on which machines? |
| OSV-ARG-03 | [arg-azure-vm-os-images.kql](arg-azure-vm-os-images.kql) | Azure Resource Graph | Which images were our Azure virtual machines built from, and which of them name a Windows Server version that is out of support or will be within 12 or 24 months? |
| OSV-LAW-01 | [law-heartbeat-os-versions.kql](law-heartbeat-os-versions.kql) | Azure Monitor Log Analytics | Which operating systems do the machines that report to Log Analytics run, and which of them run a Windows kernel that is past its last security update? |
| OSV-MDE-01 | [mde-os-versions-summary.kql](mde-os-versions-summary.kql) | Microsoft Defender XDR advanced hunting | Which operating system platforms, versions and builds do the devices known to Defender run, and how many of each? |
| OSV-MDE-02 | [mde-software-end-of-support.kql](mde-software-end-of-support.kql) | Microsoft Defender XDR advanced hunting | Which installed software and operating system versions has Defender Vulnerability Management tagged as past or near end of support, and on which devices? |
| OSV-MDE-03 | [mde-os-end-of-support.kql](mde-os-end-of-support.kql) | Microsoft Defender XDR advanced hunting | Which Windows devices run a version that is out of support or will be within 12 or 24 months, and when do security updates end? |
| OSV-CM-01 | [cm-os-versions.sql](cm-os-versions.sql) | Configuration Manager SQL | Which operating system versions and builds do our Configuration Manager clients run, and how many of each? |
| OSV-CM-02 | [cm-os-end-of-support.sql](cm-os-end-of-support.sql) | Configuration Manager SQL | Which Configuration Manager clients run a Windows version that is out of support or will be within 12 or 24 months, and when do security updates end? |
| OSV-CM-03 | [cm-sql-server-end-of-support.sql](cm-sql-server-end-of-support.sql) | Configuration Manager SQL | Which Configuration Manager clients have a SQL Server version installed that is out of support or will be within 12 or 24 months? |
| OSV-CMP-01 | [cmpivot-os-caption.kql](cmpivot-os-caption.kql) | Configuration Manager CMPivot | Which operating system do the online clients in a collection run right now, and when do security updates end for it? |
| OSV-PS-01 | [Get-OsSupportStatus.ps1](Get-OsSupportStatus.ps1) | PowerShell (CIM, local or over WinRM) | Which Windows version does this computer, or each named computer, run, and when do security updates end for it? |

Validation status: the queries are schema-checked and the script static-checked, both on 2026-12-07. The matching logic of OSV-PS-01 was also run against mocked data on PowerShell 7.6 on macOS. None of the items has been run against a live environment by the maintainers yet. The header of each item gives the details.

### Reference files

| File | Rows | Content |
| --- | --- | --- |
| [reference/windows-lifecycle.csv](../reference/windows-lifecycle.csv) | 36 | Windows Server 2008 R2 to 2025; Windows 11 and Windows 10 per edition group and version; the LTSC and LTSB releases; Windows 8.1, 8 and 7 |
| [reference/sql-server-lifecycle.csv](../reference/sql-server-lifecycle.csv) | 7 | SQL Server 2012 to 2025 |

Both files have the columns `Product, Edition, Version, MainstreamEndDate, ExtendedEndDate, EsuAvailable, Notes, SourceUrl, VerifiedOn`.

- `ExtendedEndDate` is the last day of security updates without ESU. For products under the Modern Lifecycle Policy it is the end of servicing for the version, and `MainstreamEndDate` is empty. For LTSC releases without an Extended Support phase it repeats the mainstream end date, and `Notes` says so.
- `Version` is the Windows 10 or 11 version (for example 24H2), empty for other Windows products, and the major version (11.x to 17.x) for SQL Server.
- `EsuAvailable` is Yes when Microsoft lists an ESU period that has not ended, Ended when the last ESU year has passed, and No when none is listed. `Notes` gives the ESU years and any limits.
- Each row names the Microsoft lifecycle page it was copied from (`SourceUrl`) and the day it was checked (`VerifiedOn`). The lifecycle pages store each date as a UTC time and show it in US Pacific time: 06:59:59 UTC on one day is shown as the day before, and 08:00:00 UTC is shown as the same day. The files hold the date the page shows.
- One conflict is recorded: for Windows 11 Home and Pro version 26H2 the lifecycle page shows 2028-10-09 and the release health page 2028-10-10. The file uses the lifecycle page.

The queries carry a copy of the dates they need, because they run inside Defender, Resource Graph, Log Analytics, CMPivot or the site database, where the files are not available. OSV-PS-01 reads `windows-lifecycle.csv` at run time. When Microsoft changes a date, update the file, then the copies in the items, and set `VerifiedOn`.

## 4. Where to start

Pick the row that matches the data sources you have.

| If you have | Run first | What you get |
| --- | --- | --- |
| Defender for Endpoint | OSV-MDE-03, then OSV-MDE-02 | Every onboarded Windows device by end-of-support status, then the operating system and software versions that Defender itself tags as past or near end of support |
| Configuration Manager | OSV-CM-02 and OSV-CM-03, then OSV-CM-01 | Every client by Windows product, edition and end date, the SQL Server installations, and the full version spread |
| Azure Arc or Azure virtual machines | OSV-ARG-01 and OSV-ARG-02, then OSV-ARG-03 | Arc-enabled servers and SQL Server instances by status, with the ESU state Arc reports, and the images that new Azure virtual machines were built from |
| Log Analytics or Microsoft Sentinel only | OSV-LAW-01 | The machines on Windows kernel 6.1, 6.2 or 6.3 (Windows 7 to 8.1 and Windows Server 2008 R2 to 2012 R2) among those that report to the workspace |
| A short list of computers to confirm, or none of the above | OSV-PS-01 | The product, edition, version and end date as each computer reports them |

A run from the repository root can look like this. Sign in first as described in the help of each runner in `tools/`. Each runner writes `<ID>_<UTC time>Z.csv` to the output folder. Start the name of each script output file with the item ID and an underscore, as below, so that `tools/New-EvidenceManifest.ps1` can link the file to its item.

```powershell
$out = './out/2026-12-07'

./tools/Invoke-MdeHuntingQuery.ps1 -Path ./04-os-versions-and-end-of-support/mde-*.kql -OutputFolder $out
./tools/Invoke-CmSqlQuery.ps1 -Path ./04-os-versions-and-end-of-support/cm-*.sql -ServerInstance cm-sql01.example.com -Database CM_P01 -OutputFolder $out
./tools/Invoke-ArgQuery.ps1 -Path ./04-os-versions-and-end-of-support/arg-*.kql -UseTenantScope -OutputFolder $out
./04-os-versions-and-end-of-support/Get-OsSupportStatus.ps1 -ComputerName srv01.example.com, srv02.example.com -OutputPath "$out/OSV-PS-01_os-support.csv"
```

OSV-CMP-01 runs in the Configuration Manager console. Start it on a small pilot collection before you use it on larger collections. OSV-PS-01 reads the local computer without network traffic; with `-ComputerName` it connects over WinRM with your own rights.

Two sources often disagree. Inventory can be weeks old, and machines that were upgraded keep their old record until the next scan. Confirm a short list with OSV-CMP-01 or OSV-PS-01 before you act on it.

## 5. From findings to plan

Every Unsupported system needs a decision with an owner and a date, and so does every EndsWithin12Months system that has no funded upgrade or replacement. Systems that will run past their support end go into the register of unsupported systems. Category 10 creates it with `New-UnsupportedSystemRegister.ps1` (see [10-ot-and-disconnected](../10-ot-and-disconnected/), where it is called the register of systems that cannot be updated). Rows from this category are added by hand. Fill the register columns from the output like this:

| Register column | From this category |
| --- | --- |
| System | The machine or device name in the output |
| OSOrFirmware | LifecycleProduct and ServicingVersion, or the caption or OSPlatform and build when there is no match |
| VendorSupportEnds | SecurityUpdatesEnd |
| LocationOrZone | MachineGroup (Defender) or the resource ID (Resource Graph) as a start; add the site and the network zone |
| Source | The item ID and the date of the run, for example OSV-MDE-03 2026-12-07 |
| Notes | ESU coverage: EsuAvailable or LastEsuDate, and the ESU state that Azure Arc reports |
| Owner, Function, WhyNotUpdated, IsolationInPlace, CompensatingControls, Decision, ResidualRiskAcceptedBy, AcceptedOn, ReplacementDate, BudgetOwner, NextReviewDate | Not in any data source. The system owners fill them in. |

The Decision column takes Replace, Retire, or Keep isolated until a date. ESU, where it is bought, is a dated bridge recorded in Notes; it does not replace the decision. The decisions are the evidence, not the raw lists.

| Plan task | Items | What the output feeds | Evidence that closes the task |
| --- | --- | --- | --- |
| `reassess-risk` (days 0-7) | OSV-MDE-03, OSV-CM-02, OSV-ARG-01, OSV-PS-01, OSV-MDE-01, OSV-CM-01, OSV-LAW-01 | How many systems are out of support or close to it, which products they run and where they are | A register entry with an owner for every Unsupported system, and a dated list of EndsWithin12Months systems with a decision for each |
| `review-dependencies` (days 31-90) | OSV-CM-03, OSV-ARG-02, OSV-MDE-02, OSV-ARG-03, OSV-CMP-01, OSV-PS-01 | SQL Server and other software past end of support, the applications and suppliers that depend on old platforms, and images that keep producing them | For each register entry: the dependent applications and suppliers, the decision, the replacement date and the budget owner |

**Scorecard.** The indicator *Ownership and visibility* counts the systems out of vendor support with no replacement date (categories 04 and 10). It moves when the register gets owners and dates, and when the next run of the same items shows fewer Unsupported systems.

## 6. What these items cannot tell you

- **Systems that no source sees.** Each item covers only the machines its source knows: onboarded devices, Configuration Manager clients, Arc-enabled servers, Azure virtual machines or machines that report to the workspace. Category 01 finds machines that no plane sees. Disconnected and air-gapped hosts need a local snapshot, for example with `Get-OfflineHostSnapshot.ps1` in category 10.
- **Whether ESU is active and applied.** Only OSV-ARG-01 (license state) and OSV-ARG-02 (extension setting) show ESU information, as Azure Arc reports it. ESU bought and activated in other ways is not visible. Which updates are installed is category 03.
- **The exact edition from every source.** Defender's DeviceInfo has no edition, so OSV-MDE-03 shows a date range and CheckEdition where the edition decides. Log Analytics Heartbeat has no build number (OSV-LAW-01 shows CheckBuild), and OSV-CMP-01 leaves Windows 10 and 11 as CheckBuild. Use OSV-CM-02 or OSV-PS-01 for those.
- **Products outside the reference files.** Windows Server Annual Channel releases, Windows 10 versions other than 21H2 and 22H2 outside LTSC, IoT editions outside LTSC, other server products, Linux distributions and SQL Server 2008 R2 and older show as NotInReference or are listed without a date. Check them on the Microsoft or vendor lifecycle page. OSV-MDE-03 recognises Windows Server by build number only, so another server operating system with the same build number is reported as that Windows Server version; OSPlatform and OSVersionInfo show what the device reports.
- **Captions in other languages.** The matching on the operating system caption uses the English product names and edition words. A localised caption can give NotInReference.
- **Firmware, hardware and other vendors.** The items cover Microsoft operating systems and SQL Server. Firmware, BIOS, network equipment, OT controllers and third-party software are not covered, apart from what OSV-MDE-02 shows. Category 10 covers OT and disconnected systems.
- **Images are not machines.** OSV-ARG-03 shows the image a virtual machine was created from, not what it runs after an in-place upgrade.
- **A point in time, and dates that can change.** CMPivot sees only the clients that are online when it runs, and the Defender and Log Analytics queries look back over a fixed window. Microsoft can change lifecycle dates; check the date on the lifecycle page before you act on it.

## 7. Sources

Frameworks and plan:

- Norwegian National Security Authority (NSM), *NSM ICT Security Principles*, version 2.1: https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles (read 2026-12-06, as recorded in [docs/plan-mapping.md](../docs/plan-mapping.md))
- NIST, *The NIST Cybersecurity Framework (CSF) 2.0*, NIST CSWP 29: https://doi.org/10.6028/NIST.CSWP.29 (read 2026-12-06, as recorded in [docs/plan-mapping.md](../docs/plan-mapping.md))
- NIST, *Guide to Operational Technology (OT) Security*, NIST SP 800-82 Rev. 3: https://doi.org/10.6028/NIST.SP.800-82r3 (retrieved 2026-12-06) - OT component lifetimes and unsupported operating systems in OT
- Plan task IDs and scorecard indicators: [docs/plan-mapping.md](../docs/plan-mapping.md)

Microsoft Learn pages behind the statements in this README. Each item lists the pages that confirm its schema in its own SOURCES header or `.LINK` entries, and each row of the reference files names its lifecycle page in `SourceUrl`.

- https://learn.microsoft.com/en-us/lifecycle/policies/fixed (retrieved 2026-12-07) - Fixed Lifecycle Policy: security updates in Mainstream and Extended Support, ESU beyond end of support
- https://learn.microsoft.com/en-us/lifecycle/policies/modern (retrieved 2026-12-07) - Modern Lifecycle Policy: in support while the customer stays current
- https://learn.microsoft.com/en-us/lifecycle/faq/extended-security-updates (retrieved 2026-12-06) - ESU as a last resort and a temporary bridge; Windows 10 ESU dates
- https://learn.microsoft.com/en-us/lifecycle/products/ (retrieved 2026-12-06, Windows 7, 8 and 8.1 on 2026-12-07) - product lifecycle pages, one per row in the reference files
- https://learn.microsoft.com/en-us/windows/release-health/supported-versions-windows-client (retrieved 2026-12-06) - Windows 10 and 11 builds per version and LTSC edition; the 26H2 end date of the release health page
- https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information (retrieved 2026-12-07) - Windows 11 version 21H2 is OS build 22000
- https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info (retrieved 2026-12-06) - Windows Server builds per version
- https://learn.microsoft.com/en-us/windows/win32/sysinfo/operating-system-version (retrieved 2026-12-06) - version numbers 6.1, 6.2, 6.3 and 10.0
- https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-operatingsystem (retrieved 2026-12-07) - Caption, Version, BuildNumber and ProductType; the caption can be localised
- https://learn.microsoft.com/en-us/sql/database-engine/install-windows/supported-version-and-edition-upgrades-2022 (retrieved 2026-12-06) - SQL Server major versions 11.x to 16.x
- https://learn.microsoft.com/en-us/sql/sql-server/sql-server-2025-release-notes (retrieved 2026-12-06) - SQL Server 2025 is version 17.x
- https://learn.microsoft.com/en-us/defender-vulnerability-management/tvm-end-of-support-software (retrieved 2026-12-07) - end-of-support tags in Defender Vulnerability Management
- https://learn.microsoft.com/en-us/intune/configmgr/core/servers/manage/cmpivot (retrieved 2026-12-07) - CMPivot queries the clients that are online
