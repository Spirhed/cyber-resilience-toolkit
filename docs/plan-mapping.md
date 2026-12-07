# Mapping: from toolkit item to plan, scorecard and frameworks

Every item in the toolkit carries a `MAPS TO` line. This file lists the values that line may use, and shows which categories give evidence for which task in the 90-day action plan.

The mapping tells you two things. Before you run an item, it tells you which decision the result is meant to support. After you run it, it tells you where the result belongs as evidence.

## 1. The 90-day action plan

The task IDs and labels below follow the action plan in the whitepaper *Cyber Resilience at Machine Speed* (December 2026 edition). If the published plan changes, this table changes with it.

| Phase | Task ID | Task | Categories that give evidence |
| --- | --- | --- | --- |
| Days 0-7 | `reassess-risk` | Reassess the organisation's cyber risk in light of developments in 2026 | All. Start with 01 and 04. |
| Days 0-7 | `map-exposure` | Map all internet-exposed infrastructure | 02, 05, 06, 09 |
| Days 0-7 | `reduce-exposure` | Remove unnecessary exposure and prioritise critical vulnerabilities | 02, 03, 07 |
| Days 0-7 | `agree-authority` | Agree SOC authority and automated response measures | 01 (which machines the SOC can see and act on) |
| Days 8-30 | `map-identities` | Map privileged identities, service accounts and AI agents | 08 |
| Days 8-30 | `review-boundaries` | Review segmentation, administrative access and lateral movement risk | 02, 06, 10 |
| Days 8-30 | `map-ai` | Map AI services, MCP servers, APIs and integrations | 09 |
| Days 8-30 | `exercise-response` | Run an incident-response exercise with an AI-assisted attack scenario | 01 (coverage gaps found before the exercise) |
| Days 8-30 | `inventory-cryptography` | Begin a cryptographic inventory and PQC risk assessment | 05, 06, 09 |
| Days 31-90 | `validate-security` | Establish continuous security validation | All. Re-run the same items on a schedule and keep the output. |
| Days 31-90 | `govern-ai` | Introduce governance for AI agents and AI-generated code | 09 |
| Days 31-90 | `plan-pqc` | Develop a concrete PQC migration strategy | 05, 06 |
| Days 31-90 | `modernise-operations` | Modernise SOC processes and automated response | 01, 03 |
| Days 31-90 | `measure-response` | Establish security metrics for detection, containment and remediation | 03 (patch latency), 01 (coverage) |
| Days 31-90 | `review-dependencies` | Review supply chains, firmware and critical infrastructure | 04, 10 |

## 2. The scorecard

The whitepaper's scorecard has seven indicators. Use the exact name in `MAPS TO`.

| Indicator | What the toolkit contributes |
| --- | --- |
| Ownership and visibility | The share of machines seen by each management plane, and the machines seen by none (01). Systems out of vendor support with no replacement date (04, 10). |
| Privileged access | Service accounts, local administrators and credentials that expire or never expire (08). |
| Agent accountability | AI services and integrations and how they authenticate (09). Note: this indicator is about AI agents, not monitoring agents. |
| Mitigation latency | Days from release to installation of security updates, and the age of open findings (03, 07). |
| Response performance | Not measured by this toolkit. Coverage gaps from 01 explain where response cannot act. |
| Recoverability | Not measured by this toolkit. |
| Cryptographic visibility | Certificates, keys, protocols and cipher configuration that have been inventoried, with owner (05, 06, 09). |

## 3. NIST Cybersecurity Framework 2.0

Use only the subcategories listed here. The descriptions are short paraphrases of the framework text.

| ID | Subcategory (paraphrased) |
| --- | --- |
| GV.RM-06 | A standard method for calculating, documenting and prioritising cybersecurity risk is established |
| GV.SC-04 | Suppliers are known and prioritised by criticality |
| GV.SC-07 | Supplier risks are understood, recorded, prioritised and monitored |
| ID.AM-01 | Inventories of hardware managed by the organisation are maintained |
| ID.AM-02 | Inventories of software, services and systems managed by the organisation are maintained |
| ID.AM-04 | Inventories of services provided by suppliers are maintained |
| ID.AM-05 | Assets are prioritised by classification, criticality, resources and impact on the mission |
| ID.AM-07 | Inventories of data and metadata for designated data types are maintained |
| ID.AM-08 | Systems, hardware, software, services and data are managed throughout their life cycles |
| ID.RA-01 | Vulnerabilities in assets are identified, validated and recorded |
| ID.RA-05 | Threats, vulnerabilities, likelihoods and impacts are used to understand risk and prioritise the response |
| ID.RA-06 | Risk responses are chosen, prioritised, planned, tracked and communicated |
| ID.RA-08 | Processes for receiving, analysing and responding to vulnerability disclosures are established |
| ID.IM-01 | Improvements are identified from evaluations |
| PR.AA-01 | Identities and credentials for authorised users, services and hardware are managed |
| PR.AA-05 | Access permissions and authorisations are managed with least privilege and separation of duties |
| PR.DS-01 | The confidentiality, integrity and availability of data at rest are protected |
| PR.DS-02 | The confidentiality, integrity and availability of data in transit are protected |
| PR.PS-01 | Configuration management practices are established and applied |
| PR.PS-02 | Software is maintained, replaced and removed commensurate with risk |
| PR.PS-03 | Hardware is maintained, replaced and removed commensurate with risk |
| PR.PS-04 | Log records are generated and made available for continuous monitoring |
| PR.PS-05 | Installation and execution of unauthorised software are prevented |
| PR.IR-01 | Networks and environments are protected from unauthorised logical access and usage |
| DE.CM-01 | Networks and network services are monitored to find potentially adverse events |
| DE.CM-06 | External service provider activities and services are monitored |
| DE.CM-09 | Computing hardware and software, runtime environments and their data are monitored |

Source: NIST, *The NIST Cybersecurity Framework (CSF) 2.0*, NIST CSWP 29, February 2024, https://doi.org/10.6028/NIST.CSWP.29 (read 2026-12-06).

## 4. NSM ICT Security Principles 2.1

NSM's framework has 21 principles in four categories. Map to the measure when one fits, otherwise to the principle.

| ID | Principle or measure (paraphrased) |
| --- | --- |
| 1.1 | Identify management structures, deliverables and supporting systems |
| 1.2 | Identify devices and software |
| 1.2.3 | Identify the devices in use |
| 1.2.4 | Identify the software in use |
| 1.3 | Identify users and access requirements |
| 2.1 | Include security during procurement and development |
| 2.2 | Establish a secure ICT architecture |
| 2.2.3 | Segment the network in line with the risk profile |
| 2.2.4 | Physically isolate the most critical subnets |
| 2.3 | Maintain a secure configuration |
| 2.3.1 | Centrally managed practices for security updates |
| 2.3.3 | Deactivate unnecessary functionality |
| 2.3.4 | Establish and maintain standard security configurations |
| 2.3.5 | Verify that active configurations comply with the approved ones |
| 2.3.7 | Change all standard passwords before deployment |
| 2.3.8 | Do not deactivate exploit protection functions |
| 2.3.10 | Reduce the risk posed by IoT devices |
| 2.4 | Protect the organisation's networks |
| 2.4.1 | Access control on as many network ports as possible |
| 2.4.2 | Encrypt all wireless and wired connections |
| 2.4.4 | Activate the firewall on all clients and servers |
| 2.5 | Control data flow |
| 2.6 | Control identities and access rights |
| 2.6.4 | Minimise privileges for end users and special users |
| 2.6.5 | Minimise privileges for management accounts |
| 2.7 | Protect data at rest and in transit |
| 2.7.1 | Establish a crypto strategy |
| 2.7.2 | Activate encryption in services that offer it, with recommended algorithms and key lengths |
| 2.7.4 | Use encryption when transferring confidential information or when trust in the channel is low |
| 2.8 | Protect email clients and browsers |
| 2.9 | Establish capability to restore data |
| 2.10 | Include security in the change management process |
| 3.1 | Detect and remove known vulnerabilities and threats |
| 3.1.1 | Regular vulnerability assessments with automated tools |
| 3.1.3 | Automated and centralised tools to handle known threats |
| 3.2 | Establish security monitoring |
| 3.2.3 | Decide which parts of the ICT system to monitor |
| 3.2.5 | Verify that the monitoring works as intended |
| 3.3 | Analyse data from security monitoring |
| 3.4 | Perform penetration tests |
| 4.1 | Prepare the organisation for incidents |
| 4.2 | Assess and categorise incidents |
| 4.3 | Control and manage incidents |
| 4.4 | Evaluate and learn from incidents |

Source: Norwegian National Security Authority (NSM), *NSM ICT Security Principles*, version 2.1, 31 May 2024, https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles (read 2026-12-06).

## 5. Category to framework, at a glance

| Category | Plan tasks | Scorecard | NIST CSF 2.0 | NSM |
| --- | --- | --- | --- | --- |
| 01 Inventory and agent coverage | reassess-risk, agree-authority, validate-security | Ownership and visibility | ID.AM-01, ID.AM-02, DE.CM-09, PR.PS-04 | 1.2.3, 1.2.4, 3.2.3, 3.2.5 |
| 02 Exposure and network | map-exposure, reduce-exposure, review-boundaries | Ownership and visibility | ID.AM-01, PR.IR-01, DE.CM-01 | 2.2.3, 2.4.1, 2.4.4 |
| 03 Patching and vulnerabilities | reduce-exposure, measure-response | Mitigation latency | ID.RA-01, ID.RA-05, PR.PS-02 | 2.3.1, 3.1.1 |
| 04 OS versions and end of support | reassess-risk, review-dependencies | Ownership and visibility | ID.AM-08, PR.PS-02, PR.PS-03 | 1.2.4, 2.3.1 |
| 05 Certificates | map-exposure, inventory-cryptography, plan-pqc | Cryptographic visibility | ID.AM-08, PR.AA-01, PR.DS-02 | 2.7.1, 2.7.2 |
| 06 TLS and legacy protocols | map-exposure, inventory-cryptography, review-boundaries | Cryptographic visibility | PR.DS-02, PR.PS-01 | 2.3.3, 2.7.2, 2.7.4 |
| 07 Secure configuration | reduce-exposure, validate-security | Mitigation latency | PR.PS-01, ID.RA-01 | 2.3.3, 2.3.4, 2.3.5 |
| 08 Identities and secrets | map-identities | Privileged access | PR.AA-01, PR.AA-05 | 1.3, 2.6.4, 2.6.5 |
| 09 Cloud platform services | map-exposure, map-ai, inventory-cryptography | Cryptographic visibility, Agent accountability | ID.AM-02, PR.IR-01, PR.DS-02 | 2.2, 2.7.2 |
| 10 OT and disconnected systems | review-boundaries, review-dependencies | Ownership and visibility | ID.AM-08, PR.PS-03, PR.IR-01 | 2.2.4, 2.3.10 |

The table is a starting point. Each item's own `MAPS TO` line is the authoritative mapping for that item.
