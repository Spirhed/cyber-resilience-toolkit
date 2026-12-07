# Changelog

All notable changes to the toolkit are recorded here, newest first.

Versions follow [Semantic Versioning](https://semver.org/): a new item or category raises the minor version, a correction raises the patch version, and a change that breaks how existing items are run or read raises the major version. Each item also carries its own version in its header.

Item IDs are never reused. A retired item keeps its line in this file, with the version and the reason.

## [Unreleased]

### Changed

- 2026-12-07: Add README process maps for a bounded first run, findings-to-plan decisions and item validation. Clarify the current testing evidence, remaining validation gaps, workload and network effects, and result handling. Item counts and validation statuses are unchanged.
- 2026-12-07: Clarify the private vulnerability reporting fallback when GitHub private reporting is unavailable.

## [1.0.0] - 2026-12-07

First published version. Companion to the whitepaper *Cyber Resilience at Machine Speed* (version 0.5, 6 December 2026).

### Added

- **01 Inventory and agent coverage**, 16 items: INV-ARG-01 to INV-ARG-05, INV-LAW-01, INV-LAW-02, INV-MDE-01 to INV-MDE-03, INV-CM-01 to INV-CM-03, INV-CMP-01, INV-PS-01, INV-PS-02.
- **02 Exposure and network**, 13 items: EXP-ARG-01 to EXP-ARG-03, EXP-LAW-01, EXP-LAW-02, EXP-MDE-01 to EXP-MDE-05, EXP-PS-01 to EXP-PS-03.
- **03 Patching and vulnerabilities**, 21 items: PAT-ARG-01 to PAT-ARG-07, PAT-LAW-01, PAT-MDE-01 to PAT-MDE-05, PAT-CM-01 to PAT-CM-03, PAT-CMP-01, PAT-CMP-02, PAT-PS-01 to PAT-PS-03.
- **04 OS versions and end of support**, 12 items: OSV-ARG-01 to OSV-ARG-03, OSV-LAW-01, OSV-MDE-01 to OSV-MDE-03, OSV-CM-01 to OSV-CM-03, OSV-CMP-01, OSV-PS-01.
- **05 Certificates**, 9 items: CRT-ARG-01, CRT-ARG-02, CRT-MDE-01 to CRT-MDE-05, CRT-PS-01, CRT-PS-02.
- **06 TLS and legacy protocols**, 15 items: TLS-ARG-01, TLS-LAW-01 to TLS-LAW-03, TLS-MDE-01 to TLS-MDE-05, TLS-CMP-01 to TLS-CMP-03, TLS-PS-01 to TLS-PS-03.
- **07 Secure configuration**, 9 items: CFG-ARG-01 to CFG-ARG-03, CFG-MDE-01 to CFG-MDE-03, CFG-CM-01, CFG-CMP-01, CFG-PS-01.
- **08 Identities and secrets**, 10 items: IDN-ARG-01, IDN-ARG-02, IDN-LAW-01, IDN-MDE-01 to IDN-MDE-03, IDN-CMP-01, IDN-PS-01 to IDN-PS-03.
- **09 Cloud platform services**, 13 items: CLD-ARG-01 to CLD-ARG-11, CLD-PS-01, CLD-PS-02.
- **10 OT and disconnected systems**, 11 items: OTL-LAW-01, OTL-MDE-01 to OTL-MDE-05, OTL-CM-01, OTL-PS-01 to OTL-PS-04.
- **Tools:** runners for Azure Resource Graph, Log Analytics, Defender XDR advanced hunting and the Configuration Manager site database; `Get-QueryText.ps1`, `New-EvidenceManifest.ps1`, `New-Catalogue.ps1` and `Test-ToolkitContent.ps1`.
- **Reference data:** Windows and SQL Server lifecycle dates, management ports and industrial protocol ports, each row with its source and check date.
- **Documentation:** README, a README per category, CONTRIBUTING, SECURITY, AGENTS, and in `docs/`: getting started, data sources, plan mapping, from findings to plan, validation, references and the catalogue.

### Validation

- All 105 queries `schema-checked` on 2026-12-06 or 2026-12-07. A second, independent check of 26 query files against Microsoft Learn on 2026-12-07 (14 in categories 01-06 and 10, 12 in categories 07-09); its confirmed findings were corrected before release.
- 22 scripts `static-checked` on 2026-12-06 or 2026-12-07. Most were also run with simulated data.
- TLS-PS-01 and CRT-PS-02 `run-verified` on 2026-12-07 in a lab, against local OpenSSL test servers.
- Tools: `Test-ToolkitContent.ps1`, `New-Catalogue.ps1`, `Get-QueryText.ps1` and `New-EvidenceManifest.ps1` `run-verified` on 2026-12-06 against the toolkit's own files or generated test files. The four runners `static-checked` on 2026-12-06.

### Known limits

- The maintainers have not run any item against a production environment, and no script on Windows against a real system. See [docs/validation.md](docs/validation.md).
- Some items depend on details that Microsoft Learn does not document, or on Microsoft pages that disagree with each other. Both are listed in [docs/validation.md](docs/validation.md), section 5, and in each item's `LIMITATIONS`.

### Retired

- None.
