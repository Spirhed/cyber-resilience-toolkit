# References

The sources behind the statements in the [README](../README.md) and the documents in `docs/`, with the date they were read. Every query and script also lists the pages that confirm its own schema, in its `SOURCES` header or `.LINK` entries, and every category README has a Sources section.

Rules for this list, from [CONTRIBUTING.md](../CONTRIBUTING.md): cite the authority, paraphrase, and never change a date, a deadline or a rule without a source and the date it was read.

## 1. The whitepaper

- Spirhed, *Cyber Resilience at Machine Speed: Building secure, resilient enterprises in the age of agentic AI*, version 0.5, 6 December 2026: https://www.spirhed.com/insights/whitepapers/cyber-resilience-at-machine-speed/ - the 90-day action plan, its task IDs and the scorecard. The task IDs were checked against the whitepaper's checklist on 2026-12-07.

## 2. Frameworks

- Norwegian National Security Authority (NSM), *NSM ICT Security Principles*, version 2.1, 31 May 2024: https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles (read 2026-12-06)
- NIST, *The NIST Cybersecurity Framework (CSF) 2.0*, NIST CSWP 29, February 2024: https://doi.org/10.6028/NIST.CSWP.29 (read 2026-12-06)
- NIST, *Guide to Operational Technology (OT) Security*, NIST SP 800-82 Rev. 3: https://doi.org/10.6028/NIST.SP.800-82r3 (retrieved 2026-12-06) - OT component lifetimes, unsupported operating systems and patching in OT
- UK NCSC, *Secure connectivity principles for OT*: https://www.ncsc.gov.uk/collection/operational-technology/secure-connectivity/introduction and principle 1: https://www.ncsc.gov.uk/collection/operational-technology/secure-connectivity/principle-1 (retrieved 2026-12-06) - obsolete products treated as untrusted, compensating controls and replacement plans

## 3. Announcements and advice, October to December 2026

- NSM, *NSM hever det nasjonale cyberrisikonivaaet til HOEYT* (title written in ASCII), published 27 October 2026: https://nsm.no/aktuelt/nsm-hever-det-nasjonale-cyberrisikonivaet-til-hoyt (retrieved 2026-12-07) - the national cyber risk level raised to high, with a request for preventive measures
- NSM, *NSM anbefaler en rask overgang til kvantesikker kryptografi*, published 3 December 2026, updated 4 December 2026: https://nsm.no/aktuelt/nsm-anbefaler-en-rask-overgang-til-kvantesikker-kryptografi (retrieved 2026-12-07) - start the move to quantum-safe cryptography now: risk assessment, mapping, strategy, migration; a national roadmap is announced
- NIST, *NIST Statement on Implications of Recent Research on Cryptographic Security*, 3 December 2026: https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security (retrieved 2026-12-07) - speed up the planned move to post-quantum cryptography, starting with high-risk systems
- Chrome Security Team, Google, *Keeping HTTPS connections safe in Chrome*, 3 December 2026: https://blog.google/security/keeping-https-connections-safe-in-chrome/ (retrieved 2026-12-07) - intended distrust of ECDSA P-256 CA keys from 15 March 2027, and hybrid post-quantum key agreement

The whitepaper cites further signals from the same weeks, among them the joint statement from ONCD, NSA and CISA of 2 December 2026, the UK AI Security Institute and AWS. See its source register.

## 4. Standards and deadlines

- CA/Browser Forum, *Baseline Requirements for the Issuance and Management of Publicly-Trusted TLS Server Certificates*, version 2.3.2, section 6.3.2: https://github.com/cabforum/servercert/blob/main/docs/BR.md (retrieved 2026-12-06) - maximum validity 200 days from 15 March 2026, 100 days from 15 March 2027, 47 days from 15 March 2029
- IETF, RFC 8996, *Deprecating TLS 1.0 and TLS 1.1*, March 2021 (BCP 195): https://www.rfc-editor.org/rfc/rfc8996 (retrieved 2026-12-07)
- CISA, *Known Exploited Vulnerabilities Catalog*: https://www.cisa.gov/known-exploited-vulnerabilities-catalog (retrieved 2026-12-07)
- IANA, *Service Name and Transport Protocol Port Number Registry*: https://www.iana.org/assignments/service-names-port-numbers (retrieved 2026-12-06) - the port lists in `reference/`

## 5. Microsoft

Windows defaults:

- https://learn.microsoft.com/windows/win32/secauthn/protocols-in-tls-ssl--schannel-ssp- (retrieved 2026-12-07) - default state of each TLS version per Windows version
- https://learn.microsoft.com/windows-server/get-started/removed-deprecated-features-windows-server (retrieved 2026-12-07) - TLS 1.0 and 1.1 disabled by default in Windows Server 2025; NTLMv1 removed; RC4 in Kerberos deprecated
- https://learn.microsoft.com/windows/whats-new/deprecated-features (retrieved 2026-12-07) - all versions of NTLM deprecated; NTLMv1 removed from Windows 11 24H2 and Windows Server 2025
- https://learn.microsoft.com/windows-server/storage/file-server/smb-signing (retrieved 2026-12-07) - SMB signing defaults by Windows version and edition
- https://learn.microsoft.com/windows-server/identity/ad-ds/ldap-signing (retrieved 2026-12-07) - LDAP signing defaults on Windows Server 2025
- https://learn.microsoft.com/windows/release-health/windows-message-center (retrieved 2026-12-07) - entry of 14 July 2026 on Kerberos RC4 protections, KB5073381

Azure:

- https://learn.microsoft.com/azure/storage/common/transport-layer-security-configure-migrate-to-tls2 (retrieved 2026-12-07) - 3 February 2026 as the date when Azure Blob Storage stops supporting TLS 1.0 and 1.1; Azure Files, Queue and Table Storage in the same account follow the same requirements
- https://learn.microsoft.com/azure/storage/common/transport-layer-security-configure-minimum-version (retrieved 2026-12-07) - Azure Storage supports TLS 1.2 and 1.3, yet an account without a minimum permits TLS 1.0 or later; the page does not cover Azure Files, although accounts with file shares use the same setting; the minimum is enforced at the application layer
- https://learn.microsoft.com/azure/azure-sql/database/connectivity-settings (retrieved 2026-12-06) - TLS 1.0 and 1.1 retired in Azure SQL
- https://learn.microsoft.com/azure/azure-monitor/agents/azure-monitor-agent-migration (retrieved 2026-12-07) - Log Analytics agent retired on 31 August 2024; its data upload can stop at any time after 2 March 2026

Data sources, roles and limits: see the Sources section of [data-sources.md](data-sources.md).
