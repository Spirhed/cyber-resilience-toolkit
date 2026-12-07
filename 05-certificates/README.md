# 05 Certificates

Item prefix: `CRT`. All items are read-only. CRT-PS-02 connects to the endpoints you name and stops unless you add `-AcknowledgeAuthorisation`.

## 1. What this category answers

Which certificates do we have, where are they, when do they expire, and which of them use keys or algorithms that we have to replace?

The items read the certificate inventories that Defender Vulnerability Management, Azure machine inventory and Azure App Service keep. Two scripts fill the gaps. CRT-PS-01 reads the Windows certificate stores of a computer, or certificate files exported from devices that no inventory covers. CRT-PS-02 connects to TLS endpoints and reads the certificate chain each one presents. For each certificate the output gives the subject, issuer, key algorithm and size, the curve where the source shows it, the signature algorithm, lifetime and expiry, and the machine or endpoint where it was found. Together that is the certificate part of a cryptographic inventory.

## 2. Why it matters now

**Certificates live shorter.** The CA/Browser Forum Baseline Requirements (version 2.3.2, section 6.3.2) limit the validity of publicly trusted TLS server certificates by issue date:

| Issued | Maximum validity |
| --- | --- |
| Before 15 March 2026 | 398 days |
| From 15 March 2026 | 200 days |
| From 15 March 2027 | 100 days |
| From 15 March 2029 | 47 days |

A certificate that someone renews by hand today has to be renewed more often each year, so renewal by hand no longer scales. A certificate that is not renewed in time expires, and clients that validate it stop connecting. CRT-ARG-01 shows how each App Service certificate is renewed. The finding LIFETIME_OVER_PUBLIC_MAXIMUM in CRT-PS-01 and CRT-PS-02 marks server certificates that live longer than a public CA may issue for their issue date.

**Chrome stops trusting P-256 CA keys.** On 3 December 2026 the Chrome Security Team announced that Chrome intends to stop trusting certification authority keys that use ECDSA P-256 from 15 March 2027, and to show a full-page warning after that date for sites whose certificates chain to such a CA. Those sites need a replacement certificate from a CA that does not use a P-256 key before 15 March 2027. The same post encourages operators to move server keys away from P-256 and to adopt hybrid post-quantum key agreement (X25519MLKEM768); [category 06](../06-tls-and-legacy-protocols/README.md) covers key agreement. CRT-PS-02 reports P256_CA_IN_CHAIN for the chain an endpoint presents, CRT-PS-01 reports P256_CA_KEY for CA certificates in Windows stores, and CRT-MDE-05 lists candidates across onboarded devices.

**The authorities ask for an inventory now.** On 3 December 2026 NSM recommended that all organisations start the move to quantum-safe cryptography at once. Its first two steps are to assess the risk and to map their own systems and their own use of cryptography, with priority for the cryptography that protects critical data and functions. NSM has announced a national roadmap with recommended deadlines. NIST asked organisations the same day to speed up their planned move to post-quantum cryptography, starting with high-risk systems. Certificates with RSA or elliptic curve keys use the quantum-vulnerable public key algorithms that this move replaces, and the renewal date of each certificate is a natural point to change them.

**The plan depends on it.** In the 90-day action plan of the whitepaper *Cyber Resilience at Machine Speed* (December 2026 edition) this category serves `inventory-cryptography` ("Begin a cryptographic inventory and PQC risk assessment", days 8-30) and `plan-pqc` ("Develop a concrete PQC migration strategy", days 31-90). The certificates on internet-facing endpoints also serve `map-exposure` (days 0-7). The [NSM ICT Security Principles](https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles) ask for a crypto strategy (measure 2.7.1) and for encryption with recommended algorithms and key lengths (2.7.2). The [NIST Cybersecurity Framework 2.0](https://doi.org/10.6028/NIST.CSWP.29) asks that systems are managed throughout their life cycles (ID.AM-08) and that credentials for services and hardware are managed (PR.AA-01). See [docs/plan-mapping.md](../docs/plan-mapping.md).

## 3. Items

| ID | File | Data source | Question |
| --- | --- | --- | --- |
| CRT-ARG-01 | [arg-app-service-certificates-expiry.kql](arg-app-service-certificates-expiry.kql) | Azure Resource Graph | Which App Service certificates have expired or expire within 90 days, and how is each one renewed? |
| CRT-ARG-02 | [arg-machine-inventory-certificates-expiry.kql](arg-machine-inventory-certificates-expiry.kql) | Azure Resource Graph | Which certificates on our Azure virtual machines and Arc-enabled servers have expired or expire within 90 days, and on which machines? |
| CRT-MDE-01 | [mde-certificates-expiring.kql](mde-certificates-expiring.kql) | Microsoft Defender XDR advanced hunting | Which certificates on our onboarded devices have expired or are about to, and on which devices? |
| CRT-MDE-02 | [mde-certificates-weak-crypto.kql](mde-certificates-weak-crypto.kql) | Microsoft Defender XDR advanced hunting | Which certificates on our onboarded devices have keys shorter than 2048 bits or are signed with SHA-1, MD5 or MD2? |
| CRT-MDE-03 | [mde-certificates-crypto-summary.kql](mde-certificates-crypto-summary.kql) | Microsoft Defender XDR advanced hunting | Which signature algorithms and key sizes do the certificates on our onboarded devices use, and how many certificates and devices does each combination cover? |
| CRT-MDE-04 | [mde-certificates-long-lived-and-self-signed.kql](mde-certificates-long-lived-and-self-signed.kql) | Microsoft Defender XDR advanced hunting | Which valid certificates on our onboarded devices live longer than our lifetime threshold, or are self-signed, and on how many devices is each one? |
| CRT-MDE-05 | [mde-certificates-ecdsa-p256-candidates.kql](mde-certificates-ecdsa-p256-candidates.kql) | Microsoft Defender XDR advanced hunting | Which certificates on our onboarded devices may use an ECDSA P-256 key or be signed by an ECDSA CA, so that we can check them before Chrome stops trusting P-256 CA keys? |
| CRT-PS-01 | [Get-CertificateInventory.ps1](Get-CertificateInventory.ps1) | PowerShell (Windows certificate stores, or certificate files) | Which certificates are in the machine stores of a Windows computer, or in exported certificate files, and which of them have expired, have weak keys or use P-256? |
| CRT-PS-02 | [Get-TlsCertificateChain.ps1](Get-TlsCertificateChain.ps1) | PowerShell (TLS handshake with each endpoint) | Which certificate chain does each TLS endpoint present, when does it expire, and does it have trust, name, key or P-256 findings? |

The two scripts report findings as codes, for example EXPIRED, EXPIRES_SOON, RSA_KEY_UNDER_2048, WEAK_SIGNATURE_HASH, P256_CA_KEY or P256_CA_IN_CHAIN, LIFETIME_OVER_PUBLIC_MAXIMUM and SELF_SIGNED_LEAF. CRT-PS-02 adds NAME_MISMATCH, CHAIN_NOT_TRUSTED and NO_TLS12_OR_LATER. The help of each script explains every code: `Get-Help ./05-certificates/Get-TlsCertificateChain.ps1 -Full`.

Validation status: the queries are schema-checked, CRT-MDE-01 on 2026-12-06 and the others on 2026-12-07. CRT-PS-01 is static-checked; its `-CertificatePath` mode was run against generated test certificates with PowerShell 7 on macOS. CRT-PS-02 is run-verified on 2026-12-07 in the maintainers' lab: PowerShell 7 on macOS against local OpenSSL test servers with generated certificates. No item has been run against a production environment by the maintainers, and the Windows store mode of CRT-PS-01 has not been run on Windows. The header of each item gives the details, and [docs/validation.md](../docs/validation.md) explains the statuses.

## 4. Where to start

Pick the rows that match the data sources you have.

| If you have | Run first | What you get |
| --- | --- | --- |
| Defender for Endpoint with Defender Vulnerability Management certificate inventory (the add-on or the standalone licence) | CRT-MDE-03, then CRT-MDE-01, CRT-MDE-02 and CRT-MDE-05 | The key sizes and signature algorithms in use, with counts, then the certificates that expire, are weak or may be hit by the Chrome change, per device |
| Azure virtual machines or Arc-enabled servers with machine inventory (preview) turned on | CRT-ARG-02 | Expiring certificates per machine, from one inventory for both |
| Azure App Service | CRT-ARG-01 | App Service certificates that expire within 90 days, and whether App Service, Key Vault or a person renews each one |
| A list of TLS endpoints, for example the internet-facing services from [category 02](../02-exposure-and-network/README.md) | CRT-PS-02 | The chain each endpoint actually presents, with expiry, trust, name, key and P-256 findings |
| Windows servers outside these inventories, or certificate files exported from appliances | CRT-PS-01 | The certificates in the local machine stores, or in the files, with the same findings |

A run from the repository root can look like this. Sign in first as described in the help of each runner in `tools/`. The runners write `<ID>_<UTC time>Z.csv` to the output folder. Start the name of each script output file with the item ID and an underscore, as below, so that `tools/New-EvidenceManifest.ps1` can link the file to its item.

```powershell
$out = './out/2026-12-07'

# Inventories
./tools/Invoke-MdeHuntingQuery.ps1 -Path ./05-certificates/mde-*.kql -OutputFolder $out
./tools/Invoke-ArgQuery.ps1 -Path ./05-certificates/arg-*.kql -UseTenantScope -OutputFolder $out

# Endpoints: one target per line in endpoints.txt (host, host:port or [IPv6 address]:port)
$targets = Get-Content ./endpoints.txt | Where-Object { $_ -match '\S' -and $_ -notmatch '^\s*#' }
./05-certificates/Get-TlsCertificateChain.ps1 -Target $targets -AcknowledgeAuthorisation `
    -OutputPath "$out/CRT-PS-02_tls-chains.csv"

# Windows certificate stores on servers outside the inventories
./05-certificates/Get-CertificateInventory.ps1 -ComputerName web01.example.com, web02.example.com `
    -OutputPath "$out/CRT-PS-01_certificate-stores.csv"
```

Connect only to endpoints that you own or have written permission to test; `-AcknowledgeAuthorisation` records that you have. Some OT and embedded devices handle unexpected connections badly. Test them only with the owner's consent and in an agreed time window, or export their certificates and read the files with `Get-CertificateInventory.ps1 -CertificatePath` ([category 10](../10-ot-and-disconnected/README.md)).

To see the whole chain of one endpoint, including the key of each CA certificate, add `-ExpandChain`. That gives one row per certificate in the chain:

```powershell
./05-certificates/Get-TlsCertificateChain.ps1 -Target portal.example.com -ExpandChain -AcknowledgeAuthorisation |
    Format-Table Position, Subject, KeyAlgorithm, KeySize, Curve, NotAfter
```

## 5. From findings to plan

Every finding needs an owner and a decision: replace or renew the certificate by a date, automate its renewal, remove it when nothing uses it, or record why it stays as it is, with a reason and a date for review. The decisions are the evidence, not the raw lists.

Work through the findings in this order:

1. Expired certificates and certificates that expire soon on internet-facing and business-critical endpoints.
2. Chains with a P-256 CA key on publicly reachable sites, which need a new certificate before 15 March 2027.
3. Weak keys and hashes: RSA keys under 2048 bits, and signatures with SHA-1, MD5 or MD2.
4. Certificates that live longer than the public maximum, and self-signed certificates on servers that clients should be able to verify.

For each certificate in the inventory, record the issuing CA, who owns the service, and whether renewal runs without manual steps. Renewal that runs by itself is what makes both the shorter lifetimes and a later change of algorithm manageable.

| Plan task | Items | What the output feeds | Evidence that closes the task |
| --- | --- | --- | --- |
| `map-exposure` (days 0-7) | CRT-PS-02, CRT-ARG-01 | The certificates that internet-facing endpoints and App Service apps present, with expiry and chain | Every internet-facing endpoint from category 02 has a row in a CRT-PS-02 result, and every finding has an owner |
| `inventory-cryptography` (days 8-30) | CRT-MDE-03 first, then all items | The certificate part of the cryptographic inventory: where each certificate is, its key algorithm, size and curve, its signature algorithm and its expiry | A dated inventory (the CSV files with a manifest from `tools/New-EvidenceManifest.ps1`) that names the sources used and the machines and endpoints they do not cover |
| `plan-pqc` (days 31-90) | CRT-MDE-03, CRT-MDE-05, CRT-ARG-02, CRT-PS-01, CRT-PS-02 | Which systems use RSA and elliptic curve keys, which chains have P-256 CA keys, and when each certificate is replaced anyway | A migration list per system with certificate type, owner, issuing CA, renewal method and planned replacement date, in which the P-256 chains on public sites are due before 15 March 2027 |

**Scorecard.** The indicator *Cryptographic visibility* moves with three numbers from this category: the share of machines and endpoints that have a certificate inventory, the number of certificates per finding code, and the number of public endpoints whose chain has a P-256 CA key. Keep the numbers from each run, so that the trend shows.

## 6. What these items cannot tell you

- **Certificates outside the sources.** The Defender certificate inventory covers onboarded devices only, and Microsoft documents it for Windows devices (see the item headers). Java keystores, certificate files on Linux, appliances, network equipment, hardware security modules and OT devices are not in it. CRT-PS-02 reads what an endpoint presents and CRT-PS-01 reads exported files, but someone has to name the endpoints and export the files.
- **Key Vault, Application Gateway and Front Door.** This category does not read certificates in Key Vault; [category 09](../09-cloud-platform-services/README.md) does (CLD-PS-01). Certificates bound to Application Gateway and Front Door are not covered by any item yet.
- **Whether a certificate is used.** A store or an inventory also holds certificates that nothing uses. Presence is not use. CRT-PS-02 shows the certificate that an endpoint uses.
- **The curve, from Defender.** DeviceTvmCertificateInfo gives the key size and the signature algorithm, not the curve. CRT-MDE-05 therefore lists candidates. CRT-PS-01 and CRT-PS-02 read the curve from the certificate itself.
- **Self-signed, by name.** CRT-MDE-02, CRT-MDE-04 and CRT-MDE-05 treat a certificate as self-signed when the subject and issuer names are equal. That is a heuristic. The scripts check the signature instead.
- **Revocation.** CRT-PS-02 builds and validates the chain on the computer that runs it, without a revocation check. While it builds the chain, the operating system may fetch missing CA certificates from the address in the certificate.
- **Trust as clients see it.** CHAIN_NOT_TRUSTED means that the computer running the script could not build a trusted chain. Browsers and other clients have their own trust stores and can reach a different result.
- **Post-quantum readiness.** The items show where RSA and elliptic curve keys are. They do not show whether a system, its CA or its vendor can move to post-quantum algorithms. That has to come from the owners and vendors, and it belongs in the plan for `plan-pqc`.
- **A point in time.** The inventories reflect the last scan of each device, and CRT-PS-02 sees one handshake. Load balancers with several back ends can present different certificates on different connections.

## 7. Sources

Frameworks, plan and announcements:

- CA/Browser Forum, *Baseline Requirements for the Issuance and Management of Publicly-Trusted TLS Server Certificates*, version 2.3.2, section 6.3.2: https://github.com/cabforum/servercert/blob/main/docs/BR.md (retrieved 2026-12-06)
- Chrome Security Team, Google, 3 December 2026, on ECDSA P-256 CA keys and hybrid post-quantum key agreement: https://blog.google/security/keeping-https-connections-safe-in-chrome/ (retrieved 2026-12-07)
- NSM, 3 December 2026, updated 4 December 2026, recommendation to move quickly to quantum-safe cryptography: https://nsm.no/aktuelt/nsm-anbefaler-en-rask-overgang-til-kvantesikker-kryptografi (retrieved 2026-12-07)
- NIST, 3 December 2026, statement on the implications of recent research for cryptographic security: https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security (retrieved 2026-12-07)
- Norwegian National Security Authority (NSM), *NSM ICT Security Principles*, version 2.1: https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles (read 2026-12-06, as recorded in [docs/plan-mapping.md](../docs/plan-mapping.md))
- NIST, *The NIST Cybersecurity Framework (CSF) 2.0*, NIST CSWP 29: https://doi.org/10.6028/NIST.CSWP.29 (read 2026-12-06, as recorded in [docs/plan-mapping.md](../docs/plan-mapping.md))
- Plan task IDs and scorecard indicators: [docs/plan-mapping.md](../docs/plan-mapping.md)

Microsoft Learn pages behind the statements in this README. Each item lists the pages that confirm its schema in its own SOURCES header or `.LINK` entries.

- https://learn.microsoft.com/defender-vulnerability-management/tvm-certificate-inventory (retrieved 2026-12-06) - certificate inventory in Defender Vulnerability Management, a premium capability
- https://learn.microsoft.com/defender-xdr/advanced-hunting-devicetvmcertificateinfo-table (retrieved 2026-12-06) - DeviceTvmCertificateInfo columns
- https://learn.microsoft.com/azure/governance/machine-configuration/how-to/machine-inventory/overview (retrieved 2026-12-06) - machine inventory (preview) for Azure virtual machines and Arc-enabled servers
- https://learn.microsoft.com/azure/governance/machine-configuration/how-to/machine-inventory/view-and-query-machine-inventory (retrieved 2026-12-06) - querying machine inventory in Resource Graph
- https://learn.microsoft.com/rest/api/appservice/certificates/get (retrieved 2026-12-06) - App Service certificate properties
