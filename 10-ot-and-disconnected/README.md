# 10 OT and disconnected systems

Item prefix: `OTL`. All items are read-only.

**Safe near industrial equipment.** Nothing in this category scans controllers, sends industrial protocol messages to PLCs or field devices, or writes to any system. The queries read data that Defender for Endpoint, Azure Monitor and Configuration Manager already hold. The offline collector (OTL-PS-01) runs locally on one Windows host and starts no network traffic. The merge and register scripts (OTL-PS-02, OTL-PS-03) work on files only. The one item that sends packets is the boundary test (OTL-PS-04): it connects only to the targets the operator lists in a file, sends no application data, refuses industrial protocol ports, address ranges and wildcards, and stops unless it is started with `-AcknowledgeAuthorisation`. Do not point it at controllers or field devices.

## 1. What this category answers

Which systems in OT and disconnected networks run software that can no longer be updated, how are they isolated, and who has decided what happens to them?

The items find candidates in data that central tools already hold: Defender for Endpoint device discovery and network events, VM insights connection data and Configuration Manager inventory. For Windows hosts that no central tool sees, an offline collector gathers the facts on the host itself. A boundary test checks from inside a zone that the firewall blocks and allows what the design says. The results end in one document: the register of systems that cannot be updated, with an owner, a decision and a date for each system.

## 2. Why it matters now

**In OT, the gap is whole versions, not single patches.** Safety and availability come first in OT. NIST SP 800-82 Rev. 3 notes that IT components typically have a lifetime of 3 to 5 years and OT components 10 to 15 years, sometimes longer, that OT systems may run operating systems the vendor no longer supports, and that patching in OT needs testing and planned outages ([NIST SP 800-82 Rev. 3](https://doi.org/10.6028/NIST.SP.800-82r3)). When uptime has had priority over updating for years, the gap is whole operating system versions and equipment without vendor support. A faster patch cycle does not help a system that receives no updates. What helps is isolation, compensating controls and a dated decision to replace the system.

**The authorities ask for exactly that.** The UK NCSC principles for secure connectivity in OT (January 2026) ask that obsolete products without security updates are treated as untrusted, protected by compensating controls and covered by a plan to replace them ([principle 1](https://www.ncsc.gov.uk/collection/operational-technology/secure-connectivity/principle-1)). The [NSM ICT Security Principles](https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles) ask the organisation to physically isolate the most critical subnets (measure 2.2.4), to reduce the risk posed by IoT devices (2.3.10) and to control data flows (2.5).

**The plan depends on it.** Two tasks in the 90-day action plan of the whitepaper *Cyber Resilience at Machine Speed* (December 2026 edition) need this category: review segmentation, administrative access and lateral movement risk (`review-boundaries`, days 8 to 30) and review supply chains, firmware and critical infrastructure (`review-dependencies`, days 31 to 90). See [docs/plan-mapping.md](../docs/plan-mapping.md).

## 3. Items

| ID | File | Data source | Question |
| --- | --- | --- | --- |
| OTL-MDE-01 | [mde-iot-and-network-device-inventory.kql](mde-iot-and-network-device-inventory.kql) | Microsoft Defender XDR advanced hunting | Which IoT, network and unclassified devices has device discovery found, grouped by type, vendor, model and onboarding status? |
| OTL-MDE-02 | [mde-unsupported-onboarding-status.kql](mde-unsupported-onboarding-status.kql) | Microsoft Defender XDR advanced hunting | Which devices on our networks are seen by device discovery but cannot run the Defender for Endpoint sensor, or cannot yet be classified? |
| OTL-MDE-03 | [mde-industrial-protocol-connections.kql](mde-industrial-protocol-connections.kql) | Microsoft Defender XDR advanced hunting | Which onboarded devices connect to industrial protocol ports such as Modbus, DNP3, EtherNet/IP, BACnet and OPC UA, and which of them are not known OT clients? |
| OTL-MDE-04 | [mde-dual-homed-devices.kql](mde-dual-homed-devices.kql) | Microsoft Defender XDR advanced hunting | Which onboarded devices have active adapters in more than one IP network, and so could bridge two zones? |
| OTL-MDE-05 | [mde-remote-access-into-zone.kql](mde-remote-access-into-zone.kql) | Microsoft Defender XDR advanced hunting | Who connects with RDP, VNC, SSH, Telnet, WinRM or vendor remote access ports to our zone jump hosts, and which zone devices are reached directly without going through a jump host? |
| OTL-LAW-01 | [law-industrial-protocol-connections.kql](law-industrial-protocol-connections.kql) | Azure Monitor Log Analytics | Which monitored servers make or accept TCP connections on industrial protocol ports, with whom, and how often do the connections fail? |
| OTL-CM-01 | [cm-legacy-os-register.sql](cm-legacy-os-register.sql) | Configuration Manager SQL | Which computers that Configuration Manager knows about run Windows versions older than Windows 10 and Windows Server 2016, and how fresh is what we know about them? |
| OTL-PS-01 | [Get-OfflineHostSnapshot.ps1](Get-OfflineHostSnapshot.ps1) | PowerShell (local, on the disconnected Windows host) | What does a host that no central tool sees run, who can log on to it, what does it listen on, and when was it last updated? |
| OTL-PS-02 | [Merge-OfflineHostSnapshot.ps1](Merge-OfflineHostSnapshot.ps1) | PowerShell (snapshot folders from OTL-PS-01) | Which of the collected hosts are out of vendor support, and are the snapshot files unchanged since they were written on the host? |
| OTL-PS-03 | [New-UnsupportedSystemRegister.ps1](New-UnsupportedSystemRegister.ps1) | PowerShell (CSV from OTL-PS-02, or nothing) | Which systems cannot be updated, and what has been decided for each: owner, isolation, compensating controls, accepted risk, replacement date and review date? |
| OTL-PS-04 | [Test-ZoneBoundary.ps1](Test-ZoneBoundary.ps1) | PowerShell (TCP connections to a list the operator writes) | Seen from a host inside the zone, does the boundary block and allow the connections that the design says it should? |

The industrial protocol ports used by OTL-MDE-03, OTL-LAW-01, OTL-PS-01 and OTL-PS-04 are listed in [reference/ot-protocol-ports.csv](../reference/ot-protocol-ports.csv), with the IANA registry entry for each row. The queries and scripts carry the same list inline.

Validation status: the queries are schema-checked and the scripts static-checked, both on 2026-12-07. OTL-PS-02 and OTL-PS-03 were also run on PowerShell 7.6 on macOS with synthetic snapshot folders that use example.com names, OTL-PS-04 against 127.0.0.1 only, and OTL-PS-01 on macOS to test its file, error and manifest handling only. None of the items has been run against a live environment or on Windows by the maintainers yet. The header of each item gives the details.

## 4. Where to start

Pick the row that matches what you have.

| If you have | Run first | What you get |
| --- | --- | --- |
| Configuration Manager | OTL-CM-01 | The Windows computers below version 10.0, with the age of their inventory data |
| Defender for Endpoint on the IT side or in the OT DMZ | OTL-MDE-02, OTL-MDE-03, then OTL-MDE-05 | Devices that discovery sees but nothing protects, the hosts that talk industrial protocols, and the remote access paths into the zone |
| Windows hosts that no central tool sees | OTL-PS-01 on each host, then OTL-PS-02 and OTL-PS-03 | Facts per host, the support status from the Windows lifecycle reference, and the first draft of the register |
| A zone design and an agreed test window | OTL-PS-04 | The connections where the boundary differs from the design |

Set the parameters at the top of OTL-MDE-03 and OTL-MDE-05 before you run them: the known OT clients, the jump hosts and the zone address ranges. OTL-MDE-05 returns nothing until the jump hosts or the zone ranges are set. OTL-LAW-01 is only useful where VM insights Map data already reaches the workspace; do not install the Dependency Agent for it, because Microsoft retires it on 30 June 2028.

A run can look like this. Collect on the hosts first, then work on the analyst workstation from the repository root. Start the name of each script output file with the item ID and an underscore, as below, so that `tools/New-EvidenceManifest.ps1` can link the file to its item.

```powershell
# On each disconnected Windows host, from approved and scanned removable media (E: here)
.\Get-OfflineHostSnapshot.ps1 -OutputPath E:\snapshots -Zone 'Area 1 control network'

# On the analyst workstation
$out = './out/2026-12-07'
./10-ot-and-disconnected/Merge-OfflineHostSnapshot.ps1 -Path E:\snapshots -OutputPath "$out/OTL-PS-02_ot-hosts.csv"
./10-ot-and-disconnected/New-UnsupportedSystemRegister.ps1 -OutputPath "$out/OTL-PS-03_unsupported-system-register.csv" `
    -SnapshotRegisterPath "$out/OTL-PS-02_ot-hosts.csv" -IncludeUnconfirmed

# Queries, where the data sources exist
./tools/Invoke-CmSqlQuery.ps1 -Path ./10-ot-and-disconnected/cm-legacy-os-register.sql -ServerInstance cm-sql01.example.com -Database CM_P01 -OutputFolder $out
./tools/Invoke-MdeHuntingQuery.ps1 -Path ./10-ot-and-disconnected/mde-*.kql -OutputFolder $out
```

**Defender device discovery near OT.** The Defender queries read what device discovery has already found. They do not start any discovery. Discovery itself runs in Standard mode by default, and in that mode onboarded devices actively scan the unmanaged devices they observe. Basic mode only listens, and Microsoft recommends it for sensitive or legacy networks. Where onboarded devices sit on or next to OT networks, agree the mode with the owner of the OT network: use Basic mode, limit Standard mode to tagged devices outside OT, or exclude the OT subnets from active scans. Exclusions stop active scans but not multicast discovery, which excluded devices may still answer. See [device discovery](https://learn.microsoft.com/defender-endpoint/device-discovery) and [configure device discovery](https://learn.microsoft.com/defender-endpoint/configure-device-discovery).

## 5. From findings to plan

**The register of systems that cannot be updated.** Every item in this category ends in one document: the register that OTL-PS-03 creates. It has one row per system that cannot be updated, with the system and its function, the owner, the location or zone, the operating system or firmware, the date vendor support ends, why it cannot be updated, the isolation in place, the compensating controls, the decision (replace, retire, or keep isolated until a date), the leader who accepts the residual risk and the date of that decision, the replacement date, the budget owner and the next review date.

The register is a leadership document, not a technical list. Not updating is a decision with an owner and a date, not a default. A row without an owner, an accepted risk or a replacement date means that nobody has decided yet, and that is the finding to take to the leadership group that owns operational risk. The rows come from OTL-CM-01, OTL-MDE-01, OTL-MDE-02 and OTL-PS-02, and from what the OT owners know about controllers, HMIs and appliances that no tool sees. For support dates and Windows versions on the IT side, see [04 OS versions and end of support](../04-os-versions-and-end-of-support/); OTL-PS-02 uses the same [Windows lifecycle reference](../reference/windows-lifecycle.csv).

| Plan task | Items | What the output feeds | Evidence that closes the task |
| --- | --- | --- | --- |
| `review-boundaries` (days 8-30) | OTL-MDE-02, OTL-MDE-03, OTL-MDE-04, OTL-MDE-05, OTL-LAW-01, OTL-PS-04 | Where devices that nothing can protect sit, the flows that really cross the zone boundary, hosts with a foot in two networks, remote access paths around the jump hosts, and where the boundary differs from the design | Zone and conduit documentation that lists every allowed flow with an owner; every unexplained flow, dual-homed host and direct remote access path either closed or approved with an owner and a date; a boundary test run after the changes with no rows that differ from the design, or a dated fix for each |
| `review-dependencies` (days 31-90) | OTL-CM-01, OTL-MDE-01, OTL-MDE-02, OTL-MDE-03, OTL-LAW-01, OTL-PS-01, OTL-PS-02, OTL-PS-03 | Systems out of vendor support, devices nothing can protect, the systems that depend on OT data, and the facts about hosts no central tool sees | The register with every row complete, accepted by the leadership group, and a review date in the calendar for each row |
| `reassess-risk` (days 0-7) | OTL-CM-01, OTL-MDE-01, and OTL-PS-01 to OTL-PS-03 where snapshots already exist | A first count of systems without vendor support and of unmanaged devices in or near OT | The count, with the source and date of each number, in the risk reassessment |
| `validate-security` (days 31-90) | OTL-PS-04, OTL-PS-01, OTL-MDE-05 | The same tests and snapshots repeated after changes and on a fixed schedule | Dated output folders with a manifest from `tools/New-EvidenceManifest.ps1`, showing that the boundary still holds and that the register still matches the hosts |

**Scorecard.** The indicator *Ownership and visibility* moves with the number of systems out of vendor support that have no replacement date in the register, and with the number of devices in OT networks that no tool or owner can account for.

## 6. What these items cannot tell you

- **Controllers and field devices.** PLCs, RTUs, safety systems, drives and sensors are not read. Their firmware versions and vulnerabilities need the OT asset inventory, the vendors' documentation or a passive OT network sensor.
- **Networks that are not IP, or that no onboarded device sees.** Serial links and fieldbuses are invisible to every item here. An isolated network without an onboarded device appears in no Defender query, so an empty result does not mean that there is nothing there.
- **The protocol behind a port.** OTL-MDE-03, OTL-LAW-01 and OTL-PS-01 match on port numbers only. Another service on the same port gives a false match, and an industrial protocol on a different port is missed.
- **Every path through the boundary.** The connection data shows the flows of onboarded and monitored hosts during the look-back period. The boundary test shows TCP paths from one host at one moment; it does not test UDP, and it refuses industrial protocol ports by design.
- **Support dates for everything.** OTL-PS-02 looks up Windows only, by product name. It cannot tell Windows 10 and 11 versions apart from the snapshot, and it does not take Extended Security Updates or embedded product variants into account. Support dates for controllers, HMI software and appliances come from their vendors.
- **The quality of a decision.** The register shows whether a decision exists, with an owner and a date. Whether the isolation and the compensating controls are good enough is for the owners and the leadership group to judge, with the evidence from the other items.

## 7. Sources

Frameworks and plan:

- NIST, *Guide to Operational Technology (OT) Security*, SP 800-82 Rev. 3: https://doi.org/10.6028/NIST.SP.800-82r3 (retrieved 2026-12-06)
- UK NCSC, *Secure connectivity principles for OT*, introduction: https://www.ncsc.gov.uk/collection/operational-technology/secure-connectivity/introduction (retrieved 2026-12-06)
- UK NCSC, *Secure connectivity principles for OT*, principle 1: https://www.ncsc.gov.uk/collection/operational-technology/secure-connectivity/principle-1 (retrieved 2026-12-06)
- Norwegian National Security Authority (NSM), *NSM ICT Security Principles*, version 2.1: https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles (retrieved 2026-12-06)
- Plan task IDs, scorecard indicators and NIST CSF 2.0 subcategories: [docs/plan-mapping.md](../docs/plan-mapping.md)

Other sources behind the statements in this README. Each item lists the pages that confirm its schema in its own SOURCES header or `.LINK` entries.

- https://www.iana.org/assignments/service-names-port-numbers (retrieved 2026-12-06) - service names and port numbers in reference/ot-protocol-ports.csv, one search per port
- https://learn.microsoft.com/defender-endpoint/device-discovery (retrieved 2026-12-07) - Standard discovery is the default and scans actively; Basic discovery is passive and recommended for sensitive or legacy networks
- https://learn.microsoft.com/defender-endpoint/configure-device-discovery (retrieved 2026-12-07) - standard discovery limited to tagged devices; exclusions stop active scans but not passive or multicast discovery
- https://learn.microsoft.com/azure/azure-monitor/vm/vminsights-maps-retirement (retrieved 2026-12-07) - the VM insights Map feature and the Dependency Agent retire on 30 June 2028
