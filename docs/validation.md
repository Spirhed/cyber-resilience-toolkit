# Validation

Every item states in its header how far it has been validated, and with which date. This page defines the statuses, describes what the maintainers did before version 1.0.0, and explains how you can verify an item yourself and record the result.

## 1. The statuses

| Status | Meaning |
| --- | --- |
| `schema-checked` | Every table, column, view, entity, cmdlet and parameter was checked against the vendor documentation on the stated date. The item has not been run against live data by the maintainers. |
| `static-checked` | PowerShell only. The script parses without errors and passes PSScriptAnalyzer with no errors or warnings. It has not been run against a production system by the maintainers. |
| `run-verified` | A maintainer ran the item against a real environment on the stated date and checked that the output is correct. The environment type is stated, never its name. |

The authoritative definitions are in [CONTRIBUTING.md](../CONTRIBUTING.md#7-validation-status).

**Environment types.**

- **Lab:** an environment built for testing, with no production data and no production users. Examples: local test servers, a test tenant, a test Configuration Manager site.
- **Production:** an environment with real users, real data or real business processes.

A `run-verified` line names the type, the platform and what the item was run against, for example: `run-verified 2026-12-07, PowerShell 7 on macOS, against local OpenSSL test servers with generated certificates`. It never names a customer, a tenant, a host or a site.

## 2. What the maintainers did for version 1.0.0

**Queries (105 items, `schema-checked` on 6 and 7 December 2026).**

- Every table, column, view and CMPivot entity was confirmed on the Microsoft Learn page listed under `SOURCES` in the header, with the retrieval date.
- Where Learn does not document a detail the query needs, the query avoids it or the header says so under `LIMITATIONS`.
- On 7 December 2026 a second, independent check compared 26 query files with Microsoft Learn: 14 in categories 01 to 06 and 10, and 12 in categories 07 to 09. Its confirmed findings were corrected before release. Points that only live data can settle are recorded under `LIMITATIONS` in the item.
- None of the queries has been run against live data by the maintainers.

**Scripts (24 items).**

- All scripts parse and pass PSScriptAnalyzer with no errors or warnings (`tools/Test-ToolkitContent.ps1`).
- For most scripts, the collection and finding logic was also run with simulated data (mocked cmdlets, registry values and CSV files) in PowerShell 7 on macOS. The `Validation` line in each script's help says exactly what was run.
- TLS-PS-01 and CRT-PS-02 are `run-verified` in a lab: PowerShell 7 on macOS against local OpenSSL test servers with generated certificates. The tests covered servers that accept only TLS 1.0 and 1.1, only TLS 1.2, only TLS 1.3, and 1.2 with 1.3; a P-256 CA in the chain; a wrong host name; a self-signed RSA-1024 certificate with a SHA-1 signature that expires soon; a closed port and an invalid target. On macOS, CRT-PS-02 cannot read the chain from a server that accepts only TLS 1.3; the script's help describes this limit.
- No script has been run on Windows against a real system by the maintainers yet. That is the most important gap to close.

**Tools.** `Test-ToolkitContent.ps1`, `New-Catalogue.ps1` and `Get-QueryText.ps1` are `run-verified` against the toolkit's own files, and `New-EvidenceManifest.ps1` against generated test files. The four runners are `static-checked`: they have not been run against a tenant, a workspace or a site database by the maintainers.

**Reference data.** Each row in `reference/` names its source and the date it was checked (`SourceUrl`, `VerifiedOn`).

## 3. How to verify an item

### A query

1. **Check the sources.** Open the pages under `SOURCES`. If a table or column has changed since the retrieval date, the query may fail or return wrong data.
2. **Run it on a small, known scope.** A lab, or a scope where you know the answer: one subscription, one collection, a few devices.
3. **Compare with a second view of the same data.** The device page in the Defender portal, the resource in the Azure portal, the client in the Configuration Manager console, or the output of a script from the same category.
4. **Test the edges.** Devices with empty fields, machines in two states at once, names in different case, devices that were renamed.
5. **Record the result** as described in section 4.

### A script

1. **Run the static checks:** `pwsh ./tools/Test-ToolkitContent.ps1`.
2. **Run it in a lab on a machine you know**, first locally, then with `-ComputerName` if the script supports it.
3. **Compare with the built-in tools.** For example: the certificate console (`certlm.msc`) for CRT-PS-01, Computer Management for IDN-PS-02, `Get-TlsCipherSuite` for TLS-PS-02, Windows Update history for PAT-PS-01.
4. **Run it once without elevation.** Checks that need administrator rights should say `NotChecked` or `NotAvailable`, not return a wrong value.
5. **Record the result** as described in section 4.

## 4. Recording a result

When you have run and checked an item:

1. Change the validation line in the item: `// VALIDATION  :` or `-- VALIDATION  :` in a query, `Validation  :` in the help of a script. State the status, the date, the environment type and what you compared with.
2. Add a line to `CHANGELOG.md` under the next version.
3. Run `pwsh ./tools/New-Catalogue.ps1` so that `docs/catalogue.md` shows the new status.
4. If the item was wrong, fix it in the same change, or open an issue that describes the difference with example values only.

Never record a customer name, a tenant ID, a host name, an IP address or a finding from a real environment, in the item, the changelog, an issue or a commit message.

## 5. Where vendor documentation disagrees or is silent

The maintainers found these conflicts in Microsoft documentation while building version 1.0.0 (checked 6 and 7 December 2026). The items handle them as described, and do not guess.

| Topic | What the pages say | How the toolkit handles it |
| --- | --- | --- |
| TLS 1.0 and 1.1 in Windows Server 2025 | The Schannel protocol table lists TLS 1.0 as enabled by default up to Windows 11 24H2 and Windows Server 2025. The removed and deprecated features page says both are disabled by default in Windows Server 2025. | TLS-PS-02 reports the conflict instead of choosing a default. TLS-PS-01 shows what the endpoint really accepts. |
| Minimum TLS version on Azure Storage | The migration page gives 3 February 2026 as the date when Azure Blob Storage stops supporting TLS 1.0 and 1.1, still written in the future tense, and says that Azure Files, Queue and Table Storage in the same account follow the same requirements. The page on the minimum TLS setting says both that Azure Storage supports TLS 1.2 and 1.3 and that an unset value permits TLS 1.0 or later. That page does not cover Azure Files, but says that accounts with file shares use the same setting. It also says that a test at the protocol level can show older versions as accepted, because the minimum is enforced at the application layer, after the connection is made. | TLS-ARG-01 and CLD-ARG-02 name the date and both statements, and still report a minimum below TLS 1.2 or not set, because it does not state the minimum the owner intends and is what Azure Policy checks. TLS-PS-01 names the protocol-level limit. |
| Compliance status in machine configuration reports | The Resource Graph sample compares the `complianceStatus` of each setting in a report with `true`. The Az.GuestConfiguration reference describes the status as text: Compliant, NonCompliant or Pending. | CFG-ARG-01 treats both `true` and `Compliant` as compliant and lists every other value. |
| Default permission model for new key vaults | The template reference says that a vault created without `enableRbacAuthorization` gets false, which means access policies. The Key Vault page on the default access model says that vaults created with API version 2026-02-01 or later default to Azure RBAC. | CLD-ARG-05 reads the value stored on each vault. It reports an empty value as the access policy model, which the default access model page describes for vaults created with older API versions. |
| End of servicing for Windows 11 Home and Pro, version 26H2 | The lifecycle page shows 2028-10-09; the release health page shows 2028-10-10. | `reference/windows-lifecycle.csv` uses the lifecycle page and notes the difference. |

Learn is silent on some details that items would need. In those cases the item avoids the detail or says so under `LIMITATIONS`. Examples:

- The names of the columns that CMPivot returns for registry values (TLS-CMP-01, TLS-CMP-02, TLS-CMP-03) and for the Administrators and EPStatus entities (IDN-CMP-01, CFG-CMP-01).
- The fields of the SMB1 access audit event (TLS-LAW-03).
- The action names for inbound connections in `DeviceNetworkEvents` (OTL-MDE-05).
- The plan name of the Defender for Cloud plan for AI services in the pricings reference (CLD-ARG-10).
- Whether Resource Graph returns `properties.administrators`, which holds the Microsoft Entra-only setting, for Azure SQL logical servers (CLD-ARG-11).
- Whether the runner's `-UseTenantScope` returns Azure role assignments made at management group scope (IDN-ARG-01). Assignments at the root scope need the AtScopeAboveAndBelow filter of the REST API, which the runner does not set.
- How a resource with a risk accepted (waiver) exemption shows in the Defender for Cloud assessment records. The exemption page says only that such a resource might still appear in recommendations (CFG-ARG-02).
- The name of the key that holds the subnet prefix in `DeviceNetworkInfo.IPAddresses`, and the value of `TunnelType` for adapters that are not tunnels (OTL-MDE-04).

If you run one of these items and can confirm the detail, please report it, so the item can be tightened.
