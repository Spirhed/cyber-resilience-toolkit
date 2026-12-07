# From findings to plan

The toolkit produces lists. The 90-day action plan in the whitepaper *Cyber Resilience at Machine Speed* needs decisions, owners and evidence. This page explains how to get from one to the other across all categories. Section 5 of each category README gives the detail for its own items.

The plan task IDs and scorecard indicators follow the whitepaper, version 0.5 of 6 December 2026, and are listed in [plan-mapping.md](plan-mapping.md).

## 1. The method

1. **Agree the scope first.** The whitepaper advises starting with a manageable set of critical services and naming their owners. The scope gives you the denominators. Without it, "14 machines without a sensor" has no meaning.
2. **Run the items and keep the output.** One dated folder per round, with a manifest from `tools/New-EvidenceManifest.ps1`. See [getting-started.md](getting-started.md).
3. **Count with a denominator.** Report "14 of 212 in-scope servers have no Defender sensor", not "93 percent coverage". Say where the denominator comes from, for example "servers in Active Directory, INV-PS-01, 2026-12-07".
4. **Decide per finding.** Each finding that needs action gets one of four decisions:
   - **Fix:** change the system through the normal change process.
   - **Mitigate:** a compensating control, such as isolation or monitoring, when the fix is not possible yet.
   - **Accept:** a dated exception with an owner and a review date. Not acting is a decision too, and someone has to own it.
   - **Not applicable:** the finding is wrong or out of scope. Write down why, so the next round does not raise it again.
5. **Name an owner.** Record the decision and the owner in the organisation's own tracker. Never in this repository.
6. **Run the same item again.** After the change, the new result is the evidence that closes the finding. For accepted findings, the evidence is the recorded exception.

**Which findings first.** Start with what is reachable from the internet and known to be exploited: internet-facing exposure (category 02), vulnerabilities with known exploits on internet-facing devices (PAT-MDE-02, PAT-MDE-03), certificates and TLS on internet-facing endpoints (CRT-PS-02, TLS-PS-01) and management ports open to the internet (EXP-ARG-02, EXP-MDE-03). Then the machines that no tool sees (INV-PS-02), because every other count is wrong while they are missing.

## 2. The registers the plan needs

The whitepaper asks for records, not only for actions. The toolkit fills most columns of these registers. The owner, the decision and the business context always come from people.

| Register | Plan tasks | Filled from | Section in the category README |
| --- | --- | --- | --- |
| Machines and coverage | `reassess-risk`, `agree-authority` | 01 (INV-PS-02 compares the sources) | 01, section 5 |
| Internet exposure | `map-exposure`, `reduce-exposure` | 02, with certificates and TLS from 05 and 06 and platform services from 09 | 02, 05, 06 and 09, section 5 |
| Vulnerability work list | `reduce-exposure` | 03 | 03, section 5 |
| Unsupported systems | `reassess-risk`, `review-dependencies` | 04 and 10 (OTL-PS-03 builds the register) | 04 and 10, section 5 |
| Privileged identities and credentials | `map-identities` | 08, with managed identities from IDN-ARG-02 | 08, section 5 |
| AI services, APIs and integrations | `map-ai`, `govern-ai` | 09 (CLD-ARG-06, CLD-ARG-07, CLD-ARG-11, CLD-PS-02) | 09, section 5 |
| Cryptographic inventory | `inventory-cryptography`, `plan-pqc` | 05, 06 and 09 | 05, 06 and 09, section 5 |

For the cryptographic inventory, the whitepaper asks that the risk record distinguishes certificates, key exchange, signatures and long-lived equipment. Category 05 gives the certificates, category 06 the protocols and key exchange groups, category 09 the platform settings and key vault objects, and categories 04 and 10 the long-lived systems.

## 3. Plan task by task

| Phase | Task | Toolkit evidence | Not covered by the toolkit |
| --- | --- | --- | --- |
| Days 0-7 | `reassess-risk` | Counts of machines, coverage gaps, unsupported systems and exploitable vulnerabilities: INV-PS-02, OSV-MDE-03, OSV-CM-02, PAT-MDE-02, OTL-CM-01, OTL-MDE-01 | The risk judgement itself, the business impact and the threat assessment |
| Days 0-7 | `map-exposure` | EXP-ARG-01, EXP-ARG-03, EXP-MDE-01, EXP-MDE-02, EXP-MDE-04, CRT-PS-02, CRT-ARG-01, TLS-PS-01, TLS-ARG-01, CLD-ARG-01 to CLD-ARG-05, CLD-ARG-07, CLD-ARG-08 | Discovery from the internet of systems you do not know about |
| Days 0-7 | `reduce-exposure` | EXP-ARG-02, EXP-MDE-03, PAT-MDE-01 to PAT-MDE-04, PAT-ARG-01, PAT-CM-01, CFG-MDE-02, CFG-MDE-03, TLS-PS-03, and a new run after each change | The changes themselves |
| Days 0-7 | `agree-authority` | Which machines response can see and act on: INV-MDE-01, INV-MDE-03, INV-ARG-04, INV-ARG-05, INV-PS-02 | The agreement on who may isolate what, and when |
| Days 8-30 | `map-identities` | IDN-ARG-01, IDN-ARG-02, IDN-MDE-01 to IDN-MDE-03, IDN-LAW-01, IDN-CMP-01, IDN-PS-01 to IDN-PS-03 | Microsoft Entra roles and sign-in data, and AI agent identities outside Azure |
| Days 8-30 | `review-boundaries` | EXP-PS-01, EXP-MDE-05, EXP-LAW-02, TLS-PS-03, TLS-LAW-01 to TLS-LAW-03, TLS-MDE-01 to TLS-MDE-05, OTL-MDE-02 to OTL-MDE-05, OTL-LAW-01, OTL-PS-04, CLD-ARG-08 | The configuration of firewalls, routers and switches |
| Days 8-30 | `map-ai` | CLD-ARG-01, CLD-ARG-06, CLD-ARG-07, CLD-ARG-11, CLD-PS-02 | AI services outside Azure, MCP servers, and AI use inside applications |
| Days 8-30 | `exercise-response` | Known blind spots before the exercise: INV-LAW-01, INV-MDE-03, INV-PS-02 | The exercise |
| Days 8-30 | `inventory-cryptography` | CRT-MDE-01 to CRT-MDE-05, CRT-ARG-01, CRT-ARG-02, CRT-PS-01, CRT-PS-02, TLS-PS-01, TLS-PS-02, TLS-MDE-01, TLS-MDE-02, TLS-CMP-02, TLS-ARG-01, CLD-ARG-02 to CLD-ARG-06, CLD-ARG-09, CLD-PS-01 | Cryptography inside applications, code signing, data at rest and embedded devices |
| Days 31-90 | `validate-security` | Every item, re-run with the same scope on a fixed schedule, with a manifest per run | Attack simulation and penetration testing |
| Days 31-90 | `govern-ai` | CLD-ARG-07, CLD-ARG-11 | Governance of AI-generated code and of agent mandates |
| Days 31-90 | `plan-pqc` | CRT-MDE-03, CRT-MDE-05, CRT-ARG-02, CRT-PS-01, CRT-PS-02, TLS-PS-02, and the OpenSSL check in the category 06 README | Supplier roadmaps and support for post-quantum algorithms in products |
| Days 31-90 | `modernise-operations` | Agent lifecycle and update orchestration: INV-ARG-03, INV-LAW-02, INV-CM-03, INV-CMP-01, PAT-ARG-03 | SOC processes and automated response |
| Days 31-90 | `measure-response` | Patch latency and coverage over time: PAT-ARG-04, PAT-ARG-05, PAT-ARG-07, PAT-LAW-01, PAT-MDE-05, PAT-PS-03, and INV-PS-02 with `-Summary` | Detection and containment times |
| Days 31-90 | `review-dependencies` | OSV-ARG-01 to OSV-ARG-03, OSV-MDE-02, OSV-CM-03, OTL-CM-01, OTL-MDE-01 to OTL-MDE-03, OTL-LAW-01, OTL-PS-01 to OTL-PS-03 | Firmware, supplier and supply-chain dependencies beyond what inventory shows |

The whitepaper places public certificate-chain and TLS checks in the first week, during exposure mapping. CRT-PS-02 and TLS-PS-01 are built for that.

## 4. The scorecard

The whitepaper's scorecard has seven indicators, each with an explicit denominator. The table paraphrases its definitions and shows what the toolkit contributes.

| Indicator | Whitepaper definition, paraphrased | What the toolkit gives | What you add |
| --- | --- | --- | --- |
| Ownership and visibility | In-scope exposed assets with a named owner and tested telemetry, out of all known in-scope exposed assets | The exposed assets (02, 09) and whether each one reports to the security tools (01) | The owner of each asset |
| Privileged access | In-scope human administrators who meet the agreed authentication and device standard, with exceptions reported apart | The administrators and where their rights are used (08) | The authentication and device standard, and the check against it |
| Agent accountability | Production AI agents with owner, mandate, scoped tools, audit and tested disablement, out of all inventoried production agents | A partial inventory: AI services in Azure and how callers authenticate (09) | The agents themselves, their mandates and the disablement test |
| Mitigation latency | Time from a validated, applicable exposure to verified mitigation, by risk class | Days from release to installation, and the age of open findings (03, 07) | The risk classes and the targets per class |
| Response performance | Median and 95th percentile times to detection and verified containment | Not measured. Coverage gaps from 01 explain where response cannot act. | All of it |
| Recoverability | Selected services that pass recovery exercises against agreed time and data-loss objectives | Not measured | All of it |
| Cryptographic visibility | Critical services whose algorithm, supplier and certificate dependencies have been assessed | Algorithms, protocols and certificates per system (05, 06, 09) | The mapping from systems to services, and the supplier dependencies |

The whitepaper advises agreeing targets only after the first baseline, and reviewing the worst cases as well as the averages.

## 5. NSM and NIST

Every item's `MAPS TO` line names the NIST Cybersecurity Framework 2.0 subcategories and the NSM ICT Security Principles measures it gives evidence for. Use it when an auditor or a supervisory authority asks how you know.

To list the items that give evidence for one subcategory or measure, search the headers from the repository root:

```powershell
Select-String -Path ./*/*.kql, ./*/*.sql, ./*/*.ps1 -Pattern 'PR\.DS-02' | Select-Object -Property Path -Unique
```

Evidence is not the same as compliance. A result shows the state of the systems the data source sees, on the day you ran it. Whether a measure is met is a judgement the organisation makes, with the result as one input.

## 6. Reporting to leadership

Keep the report short and in numbers:

- One line per indicator: the count and its denominator, the change since the baseline, the worst case, and the owner.
- One line per exception: the system, the consequence if it fails or is attacked, the owner, the decision and the date of the next review.

The whitepaper asks that the board sees the consequence, the owner and the next decision for the exceptions. A dated exception with an owner is acceptable. A finding without an owner is not.
