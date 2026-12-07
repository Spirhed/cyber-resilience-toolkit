# 06 TLS and legacy protocols

Item prefix: `TLS`. All items are read-only. TLS-PS-01 connects to the endpoints you name and stops unless you add `-AcknowledgeAuthorisation`. Some log items need an audit setting that someone turns on first; the PREREQS field of the item says which, and turning it on is a change that goes through your normal change process.

## 1. What this category answers

Which TLS versions and settings do our servers and services accept, and where do old protocols and weak authentication methods still work or still get used: SMB1, unsigned SMB and LDAP, LM and NTLMv1, NTLM, Kerberos with RC4, LLMNR and NetBIOS?

The items look at the question from three sides. You need all three before you turn anything off.

- **Configuration**: what a Windows computer or an Azure resource is set to accept. TLS-PS-02, TLS-PS-03, TLS-ARG-01, TLS-CMP-01 to TLS-CMP-03, TLS-MDE-01 and TLS-MDE-02.
- **Behaviour**: what an endpoint actually accepts in a handshake. TLS-PS-01, and the OpenSSL check in section 4.
- **Use**: who still uses an old protocol, from the logs. TLS-LAW-01 to TLS-LAW-03 and TLS-MDE-03 to TLS-MDE-05.

Configuration shows where a door is open, the handshake proves that it is open, and the logs show who still walks through it.

## 2. Why it matters now

**The defaults have moved, but only for new systems.**

- *TLS.* The IETF deprecated TLS 1.0 and 1.1 in RFC 8996 (March 2021): they must not be used. Microsoft's Schannel protocol table still lists TLS 1.0 as enabled by default on every Windows version up to Windows 11 24H2 and Windows Server 2025, and TLS 1.1 from Windows 8 and Windows Server 2012. Another Microsoft page says that both are disabled by default in Windows Server 2025. TLS-PS-02 reports this conflict instead of guessing, and TLS-PS-01 shows what the endpoint accepts. In Azure, Microsoft's migration page gives 3 February 2026 as the date when Azure Blob Storage stops supporting TLS 1.0 and 1.1 for all storage accounts, and Azure SQL has retired them.
- *SMB.* Microsoft documents that Windows 11 24H2 (Enterprise, Pro and Education) requires SMB signing for outbound and inbound connections by default, and that Windows Server 2025 requires it for outbound connections. Earlier versions require it by default only for the SYSVOL and NETLOGON shares on domain controllers.
- *LDAP.* Windows Server 2025 requires LDAP signing by default for new Active Directory deployments. An in-place upgrade keeps the earlier policy.
- *NTLM.* NTLMv1 is removed from Windows 11 24H2 and Windows Server 2025. All versions of NTLM are deprecated, and Microsoft states that NTLMv2 will be removed from Windows Server in a future release.
- *Kerberos.* Since the Windows security updates of April and July 2026, domain controllers no longer assume RC4 for accounts without an explicit encryption type (KB5073381). An explicit setting that allows RC4 still allows it.

Servers on older versions keep the old defaults, and upgrades keep the old settings, so the new defaults protect new installations only until someone changes the rest. TLS-PS-02 and TLS-PS-03 state, for each setting, which default applies on the build they read.

**These are lateral movement paths.** NTLM relay, LLMNR and NetBIOS name poisoning, SMB1, unsigned SMB and LDAP, and Kerberos tickets encrypted with RC4 that can be cracked offline are well-documented ways to steal credentials and move between systems. Microsoft's guidance for each protocol starts the same way: audit who uses it, move them, then turn it off.

**TLS 1.3 is the basis for post-quantum key exchange.** NSM and NIST asked organisations on 3 December 2026 to speed up the move to post-quantum cryptography, and Chrome's announcement of the same day encourages hybrid ML-KEM key agreement (X25519MLKEM768). The hybrid groups work with TLS 1.3 only. An endpoint without TLS 1.3 therefore cannot use post-quantum key exchange, and an endpoint with TLS 1.3 does not necessarily offer it: clients that only support classical groups still connect. Microsoft's Schannel documentation lists the hybrid ML-KEM groups as available in Windows Insider Preview builds and disabled by default. Azure App Service negotiates X25519MLKEM768 automatically with compatible TLS 1.3 clients, and Azure Front Door has a key exchange policy that can include hybrid groups.

**The plan depends on it.** In the 90-day action plan of the whitepaper *Cyber Resilience at Machine Speed* (December 2026 edition) this category serves `map-exposure` and `reduce-exposure` (days 0-7), `review-boundaries` ("Review segmentation, administrative access and lateral movement risk", days 8-30) and `inventory-cryptography` (days 8-30). The [NSM ICT Security Principles](https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles) ask organisations to deactivate unnecessary functionality (measure 2.3.3), to establish and maintain standard security configurations (2.3.4), to use recommended algorithms and key lengths (2.7.2) and to encrypt when trust in the channel is low (2.7.4). The [NIST Cybersecurity Framework 2.0](https://doi.org/10.6028/NIST.CSWP.29) asks for protection of data in transit (PR.DS-02) and for configuration management (PR.PS-01). See [docs/plan-mapping.md](../docs/plan-mapping.md).

## 3. Items

| ID | File | Data source | Question |
| --- | --- | --- | --- |
| TLS-ARG-01 | [arg-minimum-tls-version.kql](arg-minimum-tls-version.kql) | Azure Resource Graph | Which storage accounts and Azure SQL logical servers allow TLS versions below 1.2, or have no minimum TLS version set? |
| TLS-CMP-01 | [cmpivot-smb1-configuration.kql](cmpivot-smb1-configuration.kql) | Configuration Manager CMPivot | On which online Windows devices is the SMBv1 server disabled or enabled through the SMB1 registry value, and where is the value not set? |
| TLS-CMP-02 | [cmpivot-schannel-protocol-registry.kql](cmpivot-schannel-protocol-registry.kql) | Configuration Manager CMPivot | Which online Windows devices have Schannel registry values for TLS 1.0 (or another protocol version), and do the values disable or allow it for the client and the server role? |
| TLS-CMP-03 | [cmpivot-ntlm-compatibility-level.kql](cmpivot-ntlm-compatibility-level.kql) | Configuration Manager CMPivot | Which online Windows devices still send LM or NTLMv1 responses, and which domain controllers still accept LM and NTLM, according to the LAN Manager authentication level? |
| TLS-LAW-01 | [law-ntlmv1-logons.kql](law-ntlmv1-logons.kql) | Azure Monitor Log Analytics | Which accounts, workstations and servers still authenticate with NTLMv1 or LM, and how often? |
| TLS-LAW-02 | [law-ldap-unsigned-binds.kql](law-ldap-unsigned-binds.kql) | Azure Monitor Log Analytics | Which domain controllers accept LDAP binds without signing or over clear text, and which clients and identities make those binds? |
| TLS-LAW-03 | [law-smb1-access-audit.kql](law-smb1-access-audit.kql) | Azure Monitor Log Analytics | Which servers still receive SMBv1 connection attempts, how often, and since when? |
| TLS-MDE-01 | [mde-tls-and-protocol-configuration-findings.kql](mde-tls-and-protocol-configuration-findings.kql) | Microsoft Defender XDR advanced hunting | Which devices fail Defender Vulnerability Management configuration checks that concern TLS, SSL, SMB, NTLM, LDAP, Kerberos or name resolution protocols? |
| TLS-MDE-02 | [mde-tls-protocol-versions-enabled.kql](mde-tls-protocol-versions-enabled.kql) | Microsoft Defender XDR advanced hunting | On which devices does Defender Vulnerability Management report TLS protocol versions as enabled, and which versions? |
| TLS-MDE-03 | [mde-cleartext-protocol-connections.kql](mde-cleartext-protocol-connections.kql) | Microsoft Defender XDR advanced hunting | Which devices connect to, or offer, services on cleartext protocol ports, and with which remote addresses and processes? |
| TLS-MDE-04 | [mde-ntlm-logons.kql](mde-ntlm-logons.kql) | Microsoft Defender XDR advanced hunting | Which accounts log on to which devices with NTLM instead of Kerberos, from where, and how often? |
| TLS-MDE-05 | [mde-smb-to-internet.kql](mde-smb-to-internet.kql) | Microsoft Defender XDR advanced hunting | Which devices try to reach SMB services on the internet, which addresses do they try, and which processes start the connections? |
| TLS-PS-01 | [Test-TlsProtocolSupport.ps1](Test-TlsProtocolSupport.ps1) | PowerShell (TLS handshakes with each endpoint) | Which TLS protocol versions (1.0, 1.1, 1.2 and 1.3) does each endpoint accept? |
| TLS-PS-02 | [Get-SchannelConfiguration.ps1](Get-SchannelConfiguration.ps1) | PowerShell (registry and TLS cmdlets on Windows) | What TLS configuration applies on a Windows computer: Schannel protocol versions, minimum key sizes, cipher suites, elliptic curves, and the .NET Framework and WinHTTP defaults? |
| TLS-PS-03 | [Get-LegacyProtocolStatus.ps1](Get-LegacyProtocolStatus.ps1) | PowerShell (SMB cmdlets, registry, CIM and event log on Windows) | What state are SMB1, SMB signing and guest access, LM and NTLM, LDAP signing and channel binding, LLMNR, NetBIOS, Kerberos encryption types and old network services in on a Windows computer? |

The scripts report findings as codes. Examples: TLS10_ACCEPTED and TLS11_ACCEPTED (TLS-PS-01); LEGACY_PROTOCOL_ENABLED, LEGACY_PROTOCOL_NOT_DISABLED, WEAK_CIPHER_SUITE_ENABLED and STATIC_RSA_KEY_EXCHANGE (TLS-PS-02); SMB1_SERVER_ENABLED, SMB_SERVER_SIGNING_NOT_REQUIRED, LM_OR_NTLMV1_SENT, LDAP_CHANNEL_BINDING_NOT_ALWAYS, LLMNR_ENABLED and KERBEROS_RC4_OR_DES_ALLOWED (TLS-PS-03). The help of each script explains every code: `Get-Help ./06-tls-and-legacy-protocols/Get-LegacyProtocolStatus.ps1 -Full`.

Validation status: the queries are schema-checked on 2026-12-07. TLS-PS-01 is run-verified on 2026-12-07 in the maintainers' lab: PowerShell 7 on macOS against local OpenSSL test servers limited to different protocol versions. Its results for TLS 1.0, 1.1 and 1.2 were confirmed there; TLS 1.3 could not be tested on that platform. TLS-PS-02 and TLS-PS-03 are static-checked, and their logic was tested with simulated registry and CIM data; they have not been run on Windows by the maintainers. No item has been run against a production environment by the maintainers. The header of each item gives the details, and [docs/validation.md](../docs/validation.md) explains the statuses.

## 4. Where to start

Pick the rows that match the data sources you have.

| If you have | Run first | What you get |
| --- | --- | --- |
| Defender for Endpoint with Defender Vulnerability Management | TLS-MDE-02 and TLS-MDE-01, then TLS-MDE-04, TLS-MDE-03 and TLS-MDE-05 | The devices with old TLS versions enabled or failed protocol checks, then who still logs on with NTLM, uses cleartext protocols or reaches SMB on the internet |
| Configuration Manager | TLS-CMP-02, TLS-CMP-01 and TLS-CMP-03 | The Schannel, SMB1 and LAN Manager registry values on the clients that are online |
| Log Analytics or Microsoft Sentinel with Windows events from the domain controllers and file servers | TLS-LAW-01, TLS-LAW-02 and TLS-LAW-03 | Who still uses NTLMv1 or LM, unsigned or cleartext LDAP binds, and SMB1, with counts |
| Azure subscriptions | TLS-ARG-01, then [category 09](../09-cloud-platform-services/README.md) for the other services | Storage accounts and SQL servers whose minimum TLS setting is below 1.2 or not set |
| A list of TLS endpoints, for example the internet-facing services from [category 02](../02-exposure-and-network/README.md) | TLS-PS-01 | Which TLS versions each endpoint accepts |
| Windows servers, and the domain controllers in particular | TLS-PS-03, then TLS-PS-02 | Per setting, what applies on each server and whether it leaves an old protocol or a weak method open |

A run from the repository root can look like this. Sign in first as described in the help of each runner in `tools/`. The runners write `<ID>_<UTC time>Z.csv` to the output folder. Start the name of each script output file with the item ID and an underscore, as below, so that `tools/New-EvidenceManifest.ps1` can link the file to its item.

```powershell
$out = './out/2026-12-07'

# Configuration and use, from the platforms
./tools/Invoke-MdeHuntingQuery.ps1 -Path ./06-tls-and-legacy-protocols/mde-*.kql -OutputFolder $out
./tools/Invoke-LawQuery.ps1 -Path ./06-tls-and-legacy-protocols/law-*.kql -WorkspaceId 00000000-0000-0000-0000-000000000000 -OutputFolder $out
./tools/Invoke-ArgQuery.ps1 -Path ./06-tls-and-legacy-protocols/arg-*.kql -UseTenantScope -OutputFolder $out

# What the endpoints accept: one target per line in endpoints.txt (host, host:port or [IPv6 address]:port)
$targets = Get-Content ./endpoints.txt | Where-Object { $_ -match '\S' -and $_ -notmatch '^\s*#' }
./06-tls-and-legacy-protocols/Test-TlsProtocolSupport.ps1 -Target $targets -AcknowledgeAuthorisation `
    -OutputPath "$out/TLS-PS-01_tls-versions.csv"

# What the Windows servers are set to. Run as administrator; remote computers are read over WinRM.
./06-tls-and-legacy-protocols/Get-LegacyProtocolStatus.ps1 -ComputerName dc01.example.com, fs01.example.com `
    -OutputPath "$out/TLS-PS-03_legacy-protocols.csv"
./06-tls-and-legacy-protocols/Get-SchannelConfiguration.ps1 -ComputerName srv01.example.com, srv02.example.com `
    -OutputPath "$out/TLS-PS-02_schannel.csv"
```

The CMPivot items run in the Configuration Manager console. Copy the query body with `./tools/Get-QueryText.ps1 -Path ./06-tls-and-legacy-protocols/cmpivot-smb1-configuration.kql | Set-Clipboard` and start on a small pilot collection.

Run TLS-PS-01 from a computer whose own TLS support you know. A client can only test the versions it can offer: Windows offers TLS 1.3 from Windows Server 2022 and Windows 11, and in the maintainers' test PowerShell 7 on macOS could not offer TLS 1.3, so that column says NotTested there. Some OT and embedded devices handle unexpected connections badly. Test them only with the owner's consent and in an agreed time window ([category 10](../10-ot-and-disconnected/README.md)).

**Check for post-quantum key exchange.** The scripts do not report which key exchange group an endpoint chooses. An OpenSSL build with ML-KEM support can test it. The maintainers used OpenSSL 3.6.2. On their Mac, `/usr/bin/openssl` is LibreSSL 3.3.6, which rejects the group name.

```bash
openssl s_client -connect www.example.com:443 -servername www.example.com -groups X25519MLKEM768 </dev/null 2>&1 | grep -i 'Negotiated TLS1.3 group'
```

The line `Negotiated TLS1.3 group: X25519MLKEM768` shows that the endpoint agreed to hybrid post-quantum key exchange. No such line means that it did not, with this client. Record the result per endpoint in the cryptographic inventory.

## 5. From findings to plan

Every finding needs an owner and a decision: turn the protocol or setting off by a date, after you have found and moved its users; replace the system that needs it; or isolate the system and record why it stays, with a reason, a compensating measure and a date for review. The decisions are the evidence, not the raw lists.

Find the users before you turn anything off. The log items (TLS-LAW-01 to TLS-LAW-03, TLS-MDE-03 and TLS-MDE-04) and the audit events named in the help of TLS-PS-03 show who would break. OT systems, printers, scanners, NAS devices and old applications are the usual dependants, and OT environments have long put uptime ahead of updates: agree each change with the system owner.

Work through the findings in this order:

1. Internet-facing endpoints that accept TLS 1.0 or 1.1, or nothing newer than TLS 1.1 (TLS-PS-01), and devices that reach SMB on the internet (TLS-MDE-05).
2. Domain controllers: LDAP signing and channel binding, LM and NTLMv1, and Kerberos encryption types (TLS-PS-03, TLS-LAW-01, TLS-LAW-02, TLS-MDE-04).
3. SMB1, SMB signing and guest access on file servers and clients (TLS-PS-03, TLS-LAW-03, TLS-CMP-01).
4. Schannel versions, cipher suites and key sizes on the other servers (TLS-PS-02, TLS-CMP-02, TLS-MDE-01, TLS-MDE-02).
5. LLMNR and NetBIOS over TCP/IP, where nothing depends on them (TLS-PS-03).

| Plan task | Items | What the output feeds | Evidence that closes the task |
| --- | --- | --- | --- |
| `map-exposure` (days 0-7) | TLS-PS-01, TLS-ARG-01, TLS-MDE-03, TLS-MDE-05 | The TLS versions that internet-facing endpoints accept, Azure resources with old minimum TLS settings, cleartext services and SMB traffic to the internet | Every internet-facing endpoint has a TLS-PS-01 result, and every endpoint that accepts TLS 1.0 or 1.1 has an owner and a decision |
| `reduce-exposure` (days 0-7) | TLS-PS-03 | Old protocols and weak authentication settings that can be turned off where the logs show no users | The changes, made through the change process, and a new run that shows the findings gone |
| `review-boundaries` (days 8-30) | TLS-PS-03, TLS-LAW-01 to TLS-LAW-03, TLS-MDE-01 to TLS-MDE-05, TLS-CMP-01, TLS-CMP-03 | The protocols that make lateral movement easier, where they are open, and who still uses them | A list per protocol (SMB1, LM and NTLMv1, unsigned LDAP, NTLM, RC4) with its users, an owner, and the date it will be turned off or the reason it stays |
| `inventory-cryptography` (days 8-30) | TLS-PS-01, TLS-PS-02, TLS-MDE-01, TLS-MDE-02, TLS-CMP-02, TLS-ARG-01 and the OpenSSL check | The TLS versions, cipher suites and key exchange groups in use, as part of the cryptographic inventory | A dated record per system of the TLS versions it accepts, whether TLS 1.3 is available and whether hybrid post-quantum key exchange is offered |
| `plan-pqc` (days 31-90) | TLS-PS-02, with the TLS-PS-01 results and the OpenSSL check | Which systems cannot reach TLS 1.3, and so cannot use post-quantum key exchange, and which already offer it | The migration list names the systems without TLS 1.3, with an owner and a plan to upgrade, replace or put a TLS-terminating proxy in front of each |
| `validate-security` (days 31-90) | TLS-CMP-02, and the same items re-run with the same scope | Whether the settings still match the approved configuration | Dated output folders with a manifest from `tools/New-EvidenceManifest.ps1`, showing that the findings stay closed |

**Scorecard.** The indicator *Cryptographic visibility* moves with the share of endpoints and servers that have a TLS result, the number of endpoints that accept TLS 1.0 or 1.1, and the number that accept TLS 1.3. The use counts from the log items (NTLMv1 logons, unsigned LDAP binds, SMB1 sessions) show progress on `review-boundaries` and should fall towards zero over the runs.

## 6. What these items cannot tell you

- **Configuration is not behaviour, and behaviour is not use.** A registry value can be overridden by Group Policy or by an application that sets its own protocols. A handshake shows what the endpoint accepts from one client, not what its users need. Only the logs show who still uses a protocol, and only for the systems that log it.
- **The limits of the test client.** TLS-PS-01 tests with the TLS stack of the computer that runs it. A version that this computer does not offer is reported as NotNegotiated or NotTested, even if the endpoint supports it. SSL 2.0 and 3.0 are not tested, and the script does not list every cipher suite. For a full list, use a dedicated scanner such as the nmap script ssl-enum-ciphers or testssl.sh from an authorised host.
- **Microsoft's documentation disagrees on one default.** For TLS 1.0 and 1.1 on Windows Server 2025 (build 26100), the Schannel protocol table and the list of removed and deprecated features give different defaults. TLS-PS-02 reports the default as unclear and raises LEGACY_PROTOCOL_NOT_DISABLED until Enabled is set to 0, so that the state does not depend on the default.
- **Logs need settings.** TLS-LAW-03 needs SMB1 access auditing on each server. TLS-LAW-02 needs a data collection rule for the Directory Service log, and per-client detail (event 2889) needs LDAP diagnostic logging. TLS-LAW-01 needs logon success auditing on the domain controllers. DeviceLogonEvents is not collected on Windows 7 or Windows Server 2008 R2. A system that does not log the event is silent, not clean.
- **CMPivot sees only online clients**, and Microsoft Learn does not document the name of the column that holds registry data, so the CMPivot items return all columns.
- **Systems that are not Windows.** Linux services, Java applications, appliances, load balancers and network equipment have their own TLS settings. TLS-PS-01 and the OpenSSL check reach them from the network; their configuration has to come from their owners.
- **Kerberos settings on accounts.** TLS-PS-03 reads the domain controller default and the policy on the computer, not msDS-SupportedEncryptionTypes on each account. Read the encryption type fields in events 4768 and 4769 for that.
- **Azure beyond two resource types.** TLS-ARG-01 covers storage accounts and Azure SQL logical servers. [Category 09](../09-cloud-platform-services/README.md) covers the TLS settings of other platform services.
- **A point in time.** The log and Defender queries look back 14 days by default, set in each query. A protocol used once a quarter, for a year-end job for example, can be missing from that window.

## 7. Sources

Frameworks, plan and announcements:

- IETF, RFC 8996, *Deprecating TLS 1.0 and TLS 1.1*, March 2021 (BCP 195): https://www.rfc-editor.org/rfc/rfc8996 (retrieved 2026-12-07)
- Chrome Security Team, Google, 3 December 2026, on ECDSA P-256 CA keys and hybrid post-quantum key agreement: https://blog.google/security/keeping-https-connections-safe-in-chrome/ (retrieved 2026-12-07)
- NSM, 3 December 2026, updated 4 December 2026, recommendation to move quickly to quantum-safe cryptography: https://nsm.no/aktuelt/nsm-anbefaler-en-rask-overgang-til-kvantesikker-kryptografi (retrieved 2026-12-07)
- NIST, 3 December 2026, statement on the implications of recent research for cryptographic security: https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security (retrieved 2026-12-07)
- Norwegian National Security Authority (NSM), *NSM ICT Security Principles*, version 2.1: https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles (read 2026-12-06, as recorded in [docs/plan-mapping.md](../docs/plan-mapping.md))
- NIST, *The NIST Cybersecurity Framework (CSF) 2.0*, NIST CSWP 29: https://doi.org/10.6028/NIST.CSWP.29 (read 2026-12-06, as recorded in [docs/plan-mapping.md](../docs/plan-mapping.md))
- Plan task IDs and scorecard indicators: [docs/plan-mapping.md](../docs/plan-mapping.md)

Microsoft Learn pages behind the statements in this README. Each item lists the pages that confirm its schema in its own SOURCES header or `.LINK` entries.

- https://learn.microsoft.com/windows/win32/secauthn/protocols-in-tls-ssl--schannel-ssp- (retrieved 2026-12-07) - default state of each protocol version per Windows version
- https://learn.microsoft.com/windows-server/get-started/removed-deprecated-features-windows-server (retrieved 2026-12-07) - TLS 1.0 and 1.1 disabled by default in Windows Server 2025; NTLMv1 removed; LANMAN and NTLMv2 deprecated; RC4 in Kerberos deprecated
- https://learn.microsoft.com/windows/whats-new/deprecated-features (retrieved 2026-12-07) - all versions of NTLM deprecated; NTLMv1 removed from Windows 11 24H2 and Windows Server 2025
- https://learn.microsoft.com/windows-server/storage/file-server/smb-signing (retrieved 2026-12-07) - SMB signing defaults by Windows version and edition
- https://learn.microsoft.com/windows-server/identity/ad-ds/ldap-signing (retrieved 2026-12-07) - LDAP signing defaults on Windows Server 2025, upgrade behaviour, events 2886 to 2889
- https://learn.microsoft.com/windows-server/identity/ad-ds/ldap-channel-binding (retrieved 2026-12-07) - channel binding defaults by Windows Server version
- https://learn.microsoft.com/windows/release-health/windows-message-center (retrieved 2026-12-07) - entry of 14 July 2026: enforcement phase for Kerberos RC4 protections, KB5073381
- https://learn.microsoft.com/windows-server/security/kerberos/detect-remediate-rc4-kerberos (retrieved 2026-12-07) - finding and removing RC4 use in Kerberos
- https://learn.microsoft.com/azure/storage/common/transport-layer-security-configure-migrate-to-tls2 (retrieved 2026-12-07) - Azure Blob Storage stops supporting TLS 1.0 and 1.1 on 3 February 2026
- https://learn.microsoft.com/windows/win32/secauthn/tls-supported-groups-in-windows-11-24h2-and-later (retrieved 2026-12-07) - hybrid ML-KEM groups in Schannel: TLS 1.3 only, Insider Preview builds, disabled by default
- https://learn.microsoft.com/azure/app-service/overview-tls (retrieved 2026-12-07) - App Service negotiates X25519MLKEM768 with compatible TLS 1.3 clients; TLS 1.3 alone does not require post-quantum key exchange
- https://learn.microsoft.com/azure/frontdoor/tls-key-exchange-policy (retrieved 2026-12-07) - Front Door key exchange policy with hybrid post-quantum groups, TLS 1.3 only
