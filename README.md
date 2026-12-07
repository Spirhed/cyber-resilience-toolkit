# Cyber Resilience Toolkit

Read-only queries and scripts that examine a Microsoft-based environment from ten angles: inventory and agent coverage, exposure, patching, operating system support, certificates, TLS and legacy protocols, secure configuration, identities and secrets, cloud platform services, and OT and disconnected systems.

The toolkit is the practical companion to the Spirhed whitepaper [*Cyber Resilience at Machine Speed*](https://www.spirhed.com/insights/whitepapers/cyber-resilience-at-machine-speed/) (December 2026). The whitepaper sets out a 90-day action plan. The toolkit shows where you stand today, using data sources you most likely already have, and links each result to a task in that plan and to the NSM and NIST frameworks.

| | |
| --- | --- |
| Author | Spirhed |
| Version | 1.0.0, 7 December 2026. See [CHANGELOG.md](CHANGELOG.md). |
| Content | 129 items in 10 categories: 105 queries and 24 PowerShell scripts, plus runners and checks in [tools/](tools/) |
| Data sources | Azure Resource Graph, Azure Monitor Log Analytics, Microsoft Defender XDR advanced hunting, Configuration Manager (site database and CMPivot), PowerShell |
| Effect on your systems | None. Every item only reads. |

## Contents

1. [Why this matters now](#1-why-this-matters-now)
2. [What the toolkit answers](#2-what-the-toolkit-answers)
3. [Which data sources it uses](#3-which-data-sources-it-uses)
4. [Getting started](#4-getting-started)
5. [From findings to the plan](#5-from-findings-to-the-plan)
6. [Validation status](#6-validation-status)
7. [Safety and handling of results](#7-safety-and-handling-of-results)
8. [What the toolkit does not do](#8-what-the-toolkit-does-not-do)
9. [Repository layout](#9-repository-layout)
10. [Contributing, security and licence](#10-contributing-security-and-licence)

## 1. Why this matters now

**The gaps between teams are where incidents spread.** The whitepaper starts from a plain observation: an organisation can have a sound security policy and still be unable to act before an incident spreads. The gap is often an exposed system without an owner, a service account with too many rights, a server that no tool sees, or an agent that stopped reporting months ago. AI makes these gaps more consequential. The whitepaper reviews recent evidence from controlled evaluations, decoy infrastructure and government advice, and concludes that organisations should review how much time and effort it now takes to find weaknesses, exploit legitimate access and respond. In Norway, NSM raised the national cyber risk level to high on 27 October 2026.

**The authorities gave concrete advice in the first week of December 2026.** On 3 December NSM recommended that all organisations start the move to quantum-safe cryptography at once, beginning with a risk assessment and a map of their own systems and their own use of cryptography. The same day NIST asked organisations to speed up their planned move to post-quantum cryptography, starting with high-risk systems, and the Chrome Security Team announced that Chrome intends to stop trusting certification authority keys that use ECDSA P-256 from 15 March 2027. None of these says that cryptography in general has been broken. What they ask for is the same: know where you use cryptography, and plan the change now. Categories 05, 06 and 09 give you that inventory.

**Several deadlines were already running.**

- Publicly trusted TLS certificates issued from 15 March 2026 may live at most 200 days. The limit falls to 100 days on 15 March 2027 and 47 days on 15 March 2029 (CA/Browser Forum Baseline Requirements, section 6.3.2). Renewal by hand does not keep up.
- TLS 1.0 and 1.1 were deprecated by the IETF in 2021 (RFC 8996). Microsoft set 3 February 2026 as the date when Azure Blob Storage stops supporting them, and Azure SQL has retired them.
- Windows 11 24H2 and Windows Server 2025 removed NTLMv1 and require SMB signing in more cases than before. Windows Server 2025 domain controllers require LDAP signing on new deployments, and since the April and July 2026 security updates, domain controllers no longer assume RC4 for Kerberos accounts without an explicit encryption type. Servers on older versions keep the old defaults until someone changes them.
- Microsoft retired the legacy Log Analytics agent in August 2024. After 2 March 2026 its data upload can stop at any time without notice, so a machine that still depends on it can go silent without anyone noticing.

**The first week of the plan is about exposure and known vulnerabilities.** The whitepaper's plan asks for a map of internet-exposed infrastructure, removal of unnecessary exposure and prioritisation of critical vulnerabilities within seven days, and it measures mitigation latency on its scorecard. CISA keeps a catalogue of vulnerabilities known to be exploited in the wild and advises organisations to use it when they prioritise. Categories 01, 02, 03 and 07 answer these questions.

**OT runs on older versions, and that is often by design.** In operational technology, safety and availability have long come before updates. NIST SP 800-82 Rev. 3 notes that OT components typically stay in service for 10 to 15 years or longer, and may run operating systems that the vendor no longer supports. There, the gap is whole versions and equipment without support, not single missing patches. A faster patch cycle does not help a system that receives no updates. Isolation, compensating controls and a dated decision to replace do. Category 10 is built for that situation.

The sources are listed in [docs/references.md](docs/references.md), with dates.

## 2. What the toolkit answers

| Category | Question | Items | Plan tasks it serves first |
| --- | --- | --- | --- |
| [01 Inventory and agent coverage](01-inventory-and-agent-coverage/) | Which machines do we have, which management and security planes see each of them, and which machines are seen by none? | 16 | `reassess-risk`, `agree-authority` |
| [02 Exposure and network](02-exposure-and-network/) | What do we expose to the internet, which management ports can be reached and from where, and what listens on our servers? | 13 | `map-exposure`, `reduce-exposure` |
| [03 Patching and vulnerabilities](03-patching-and-vulnerabilities/) | Which machines miss security updates, which known vulnerabilities are open, and how long do fixes take? | 21 | `reduce-exposure`, `measure-response` |
| [04 OS versions and end of support](04-os-versions-and-end-of-support/) | Which operating system and SQL Server versions are out of vendor support, or will be within 12 to 24 months? | 12 | `reassess-risk`, `review-dependencies` |
| [05 Certificates](05-certificates/) | Which certificates do we have, when do they expire, and which use keys or algorithms that we have to replace? | 9 | `map-exposure`, `inventory-cryptography`, `plan-pqc` |
| [06 TLS and legacy protocols](06-tls-and-legacy-protocols/) | Which TLS versions do our servers accept, and where do SMB1, unsigned SMB and LDAP, NTLM and Kerberos with RC4 still work or get used? | 15 | `map-exposure`, `inventory-cryptography`, `review-boundaries` |
| [07 Secure configuration](07-secure-configuration/) | Do devices, servers and Azure resources run with the security settings we decided on, and where do they differ? | 9 | `reduce-exposure`, `validate-security` |
| [08 Identities and secrets](08-identities-and-secrets/) | Who holds administrator rights, where are those rights used, which service accounts and application credentials exist, and when do they expire? | 10 | `map-identities` |
| [09 Cloud platform services](09-cloud-platform-services/) | Which Azure platform services accept public traffic, old TLS or local keys, and which AI services and API gateways do we run? | 13 | `map-exposure`, `map-ai`, `inventory-cryptography` |
| [10 OT and disconnected systems](10-ot-and-disconnected/) | Which OT and disconnected systems run software that can no longer be updated, how are they isolated, and who has decided what happens to them? | 11 | `review-boundaries`, `review-dependencies` |

Each category folder has its own README with the reasons, the item table, where to start, how the findings feed the plan, and what the items cannot see. The full list of items is in [docs/catalogue.md](docs/catalogue.md).

## 3. Which data sources it uses

Start with the sources you have. No category needs all of them.

| Category | Azure Resource Graph | Log Analytics | Defender XDR | Configuration Manager SQL | CMPivot | PowerShell |
| --- | --- | --- | --- | --- | --- | --- |
| 01 Inventory and agent coverage | 5 | 2 | 3 | 3 | 1 | 2 |
| 02 Exposure and network | 3 | 2 | 5 | - | - | 3 |
| 03 Patching and vulnerabilities | 7 | 1 | 5 | 3 | 2 | 3 |
| 04 OS versions and end of support | 3 | 1 | 3 | 3 | 1 | 1 |
| 05 Certificates | 2 | - | 5 | - | - | 2 |
| 06 TLS and legacy protocols | 1 | 3 | 5 | - | 3 | 3 |
| 07 Secure configuration | 3 | - | 3 | 1 | 1 | 1 |
| 08 Identities and secrets | 2 | 1 | 3 | - | 1 | 3 |
| 09 Cloud platform services | 11 | - | - | - | - | 2 |
| 10 OT and disconnected systems | - | 1 | 5 | 1 | - | 4 |
| **Total** | **37** | **11** | **37** | **11** | **9** | **24** |

| Source | Item prefix in file name | Runs through | What you need |
| --- | --- | --- | --- |
| Azure Resource Graph | `arg-` | Azure portal (Resource Graph Explorer) or [tools/Invoke-ArgQuery.ps1](tools/Invoke-ArgQuery.ps1) | Reader on the subscriptions or management groups in scope |
| Azure Monitor Log Analytics | `law-` | Azure portal (Logs) or [tools/Invoke-LawQuery.ps1](tools/Invoke-LawQuery.ps1) | Read access to the workspace, and the tables the item names |
| Microsoft Defender XDR advanced hunting | `mde-` | Defender portal (Advanced hunting) or [tools/Invoke-MdeHuntingQuery.ps1](tools/Invoke-MdeHuntingQuery.ps1) | Devices onboarded to Defender for Endpoint and a role that can run advanced hunting. Some items need Defender Vulnerability Management. |
| Configuration Manager site database | `cm-` | SQL Server Management Studio or [tools/Invoke-CmSqlQuery.ps1](tools/Invoke-CmSqlQuery.ps1) | Read access to the site database views |
| Configuration Manager CMPivot | `cmpivot-` | CMPivot in the Configuration Manager console. [tools/Get-QueryText.ps1](tools/Get-QueryText.ps1) strips the header for pasting. | A role that can run CMPivot on the collection |
| PowerShell | `Verb-Noun.ps1` | PowerShell 7, or Windows PowerShell 5.1 where the script says so | The rights each script lists in its help |

[docs/data-sources.md](docs/data-sources.md) explains each source in more detail: which licences and roles it needs, which runner signs in how, and which sources fill the gaps of the others.

## 4. Getting started

1. **Get the files.** Clone the repository or download it as a ZIP file. On Windows, unblock downloaded files before you run them: `Get-ChildItem -Recurse | Unblock-File`.
2. **Choose a category.** Read its README, section 4 "Where to start". It names the two or three items to run first for the data sources you have.
3. **Sign in.** The runners in `tools/` do not sign in for you. Run `Connect-AzAccount` for Resource Graph and Log Analytics, and `Connect-MgGraph -Scopes ThreatHunting.Read.All` for Defender XDR. The Configuration Manager runner uses your Windows sign-in to SQL Server.
4. **Run the items and keep the output together.** Write all results from one round to one dated folder. Each runner names its files `<ID>_<UTC time>Z.csv`. Start the names of script output files with the item ID and an underscore, so the files can be linked to their items.
5. **Record what you ran.** `tools/New-EvidenceManifest.ps1` writes a manifest of the folder: file, item ID, row count, size, SHA-256 hash and time. Keep it with the results. It is your evidence, and the baseline for the next round.
6. **Turn findings into decisions.** Follow section 5 of the category README, and [docs/from-findings-to-plan.md](docs/from-findings-to-plan.md).

A first round with Defender for Endpoint and Azure can look like this, run from the root of the repository:

```powershell
$out = "./out/$(Get-Date -Format 'yyyy-MM-dd')"

Connect-AzAccount
Connect-MgGraph -Scopes ThreatHunting.Read.All

# Coverage: which machines each plane sees
./tools/Invoke-MdeHuntingQuery.ps1 -Path ./01-inventory-and-agent-coverage/mde-onboarding-status.kql -OutputFolder $out
./tools/Invoke-ArgQuery.ps1 -Path ./01-inventory-and-agent-coverage/arg-arc-machines-inventory.kql -UseTenantScope -OutputFolder $out

# Exposure and known exploited vulnerabilities
./tools/Invoke-ArgQuery.ps1 -Path ./02-exposure-and-network/arg-*.kql -UseTenantScope -OutputFolder $out
./tools/Invoke-MdeHuntingQuery.ps1 -Path ./03-patching-and-vulnerabilities/mde-vulnerabilities-with-known-exploit.kql -OutputFolder $out

# Public certificate chains and TLS versions of your own internet-facing endpoints
$targets = Get-Content ./endpoints.txt | Where-Object { $_ -match '\S' -and $_ -notmatch '^\s*#' }
./05-certificates/Get-TlsCertificateChain.ps1 -Target $targets -AcknowledgeAuthorisation -OutputPath "$out/CRT-PS-02_tls-chains.csv"
./06-tls-and-legacy-protocols/Test-TlsProtocolSupport.ps1 -Target $targets -AcknowledgeAuthorisation -OutputPath "$out/TLS-PS-01_tls-versions.csv"

# Evidence manifest for the round
./tools/New-EvidenceManifest.ps1 -Path $out
```

[docs/getting-started.md](docs/getting-started.md) covers installation of the modules, each runner, CMPivot and Configuration Manager, and what to do when a query returns nothing.

## 5. From findings to the plan

Every item has a `MAPS TO` line in its header. It names the task in the whitepaper's 90-day action plan that the result is evidence for, the indicator on the whitepaper's scorecard that it moves, and the matching NIST Cybersecurity Framework 2.0 subcategories and NSM ICT Security Principles measures.

| Phase | Plan tasks | Categories that give evidence |
| --- | --- | --- |
| Days 0-7 | `reassess-risk`, `map-exposure`, `reduce-exposure`, `agree-authority` | 01, 02, 03, 04, 05, 06, 07, 09 |
| Days 8-30 | `map-identities`, `review-boundaries`, `map-ai`, `exercise-response`, `inventory-cryptography` | 01, 02, 05, 06, 08, 09, 10 |
| Days 31-90 | `validate-security`, `govern-ai`, `plan-pqc`, `modernise-operations`, `measure-response`, `review-dependencies` | All, re-run on a schedule |

The method is the same in every category:

1. **Count, with a denominator.** "14 of 212 servers have no Defender sensor" is evidence. "93 percent coverage" without the numbers behind it is not.
2. **Name an owner** for each finding that needs a decision.
3. **Decide:** fix, mitigate, or accept with a dated exception and an owner. Systems that cannot be changed, such as much of OT, get compensating controls and a replacement date.
4. **Run the same item again** after the change. The new result is the evidence that closes the task, and the manifest shows what changed.
5. **Report the numbers on the scorecard,** with the worst cases next to the averages.

The mapping and the allowed values are in [docs/plan-mapping.md](docs/plan-mapping.md). The method, with examples for each plan task, is in [docs/from-findings-to-plan.md](docs/from-findings-to-plan.md).

## 6. Validation status

Each item states in its header how far it has been validated. The statuses are defined in [CONTRIBUTING.md](CONTRIBUTING.md#7-validation-status), and [docs/validation.md](docs/validation.md) explains how to check an item yourself.

| Status | Items |
| --- | --- |
| `schema-checked` | All 105 queries, on 6 and 7 December 2026. Every table, column, view and entity was checked against the vendor documentation. |
| `static-checked` | 22 scripts. They parse and pass PSScriptAnalyzer with no errors or warnings. Most were also run on test data. |
| `run-verified` | 2 scripts, TLS-PS-01 and CRT-PS-02, in a lab against local test servers. |

The maintainers have not yet run the items against a production environment. Treat the first results with care, compare them with what you know about your environment, and report what does not match (see [CONTRIBUTING.md](CONTRIBUTING.md)).

## 7. Safety and handling of results

- **Read-only.** No query changes data, and no script changes configuration. The only thing a script writes is its own output file.
- **Authorised use only.** Run the items only against systems you own or have written permission to assess. Scripts that probe network endpoints without signing in to them (port reachability, TLS handshakes) stop unless you add `-AcknowledgeAuthorisation`. Agree a time window before you probe production or OT networks.
- **Treat the output as confidential.** The results list weaknesses, host names, accounts and expiry dates. Store them where access is controlled and logged, share them with named people through a link rather than as an email attachment, and delete them when they are no longer needed. The `out/` folder is excluded from Git, so results do not end up in a repository by mistake.
- **Nothing leaves your environment.** The items send no data to Spirhed or to anyone else. Queries run in your own tenant or site, and scripts talk only to the systems you point them at.

## 8. What the toolkit does not do

- It does not discover what you expose on the internet. Exposure is read from inside the systems and from the Azure control plane, and the probe scripts test only the endpoints you list, from where you run them. An external attack surface scan is a separate, complementary step.
- It does not prove that something is safe. A query that returns nothing is not proof that nothing is wrong: the data source may not see the system, or the agent may not report. Each item states its blind spots, and each category README lists the blind spots of the category as a whole.
- It does not replace a risk assessment. It gives the facts that a risk assessment needs.
- It does not fix anything. Each item says what to do next, and the change is yours to plan, test and carry out.

## 9. Repository layout

```
README.md                     this file
CHANGELOG.md                  versions and changes, including retired items
CONTRIBUTING.md               authoring standard for queries and scripts
SECURITY.md                   how to report a security problem in the toolkit
AGENTS.md                     rules for AI coding agents working in this repository
LICENSE                       licence terms
01-inventory-and-agent-coverage/ ... 10-ot-and-disconnected/
                              one folder per category: README.md, queries and scripts
docs/                         getting started, data sources, mapping, method, validation, references, catalogue
reference/                    dated reference data (lifecycle dates, port lists) used by the scripts
tools/                        runners, evidence manifest, catalogue builder and content checker
```

## 10. Contributing, security and licence

- **Contributions** are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first: every item follows the same header, cites its sources and states its validation status. Run `pwsh ./tools/Test-ToolkitContent.ps1` before you open a pull request.
- **Security problems** in the toolkit itself are reported privately, as described in [SECURITY.md](SECURITY.md). Do not open a public issue for them, and never attach results from a real environment.
- **Licence:** see [LICENSE](LICENSE).
- **About Spirhed.** Spirhed is a consultancy specialised in Microsoft-based platforms: Azure hybrid cloud, Azure Local, Azure Arc, security, identity, governance and automation. Read the whitepaper and contact us at [www.spirhed.com](https://www.spirhed.com/).
