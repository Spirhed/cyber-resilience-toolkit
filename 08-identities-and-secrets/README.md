# 08 Identities and secrets

Item prefix: `IDN`. All items are read-only.

## 1. What this category answers

Which accounts hold administrator rights on our computers and in Azure, where are those rights used, which service accounts and application credentials exist, and when do the credentials expire?

The items list the members of local Administrators groups, logons with local or domain administrator rights, changes to privileged Active Directory and local groups, the accounts that Windows services and scheduled tasks run as, privileged Azure role assignments, managed identities, and the client secrets and certificates of Microsoft Entra ID applications. The scripts read names, types, dates and flags only, never passwords, secrets or key material.

**Out of scope: these need their own tools.** This category does not review Microsoft Entra ID roles or Conditional Access policies, and it does not do an Active Directory tiering analysis (which accounts, groups, permissions and delegations lead to control of the domain). Both need tools built for that purpose. IDN-MDE-03 and IDN-LAW-01 give first signals for tiering, not the analysis.

## 2. Why it matters now

**Administrator credentials are what attackers reuse.** Microsoft's reference on administrative tools and logon types shows that interactive, Remote Desktop, batch and service logons leave reusable credentials on the computer, and that batch logons (scheduled tasks) and service logons (Windows services) store the password as an LSA secret ([Administrative tools and logon types](https://learn.microsoft.com/windows-server/identity/securing-privileged-access/reference-tools-logon-types)). An administrator account used on an ordinary server, or one service account used on many servers, can turn one compromised computer into many.

**Service accounts and application credentials can outlive the people and projects that created them.** Microsoft recommends group managed service accounts for on-premises services unless a service does not support them ([Secure group managed service accounts](https://learn.microsoft.com/entra/architecture/service-accounts-group-managed)), and managed identities for services that run in Azure ([Securing service accounts](https://learn.microsoft.com/entra/architecture/secure-service-accounts)). For app registrations, Microsoft's guidance is a managed identity or a federated credential where possible, otherwise a certificate, and not client secrets ([Security best practices for application properties](https://learn.microsoft.com/entra/identity-platform/security-best-practices-for-app-registration)).

**Some Azure roles can give away access.** Microsoft classes Owner, Contributor, User Access Administrator, Role Based Access Control Administrator and Reservations Administrator as privileged administrator roles ([Azure built-in roles](https://learn.microsoft.com/azure/role-based-access-control/built-in-roles#privileged)). A standing assignment at a management group reaches every subscription below it.

**The plan and the frameworks ask for it.** In the 90-day action plan of the whitepaper *Cyber Resilience at Machine Speed* (December 2026 edition), this category is the evidence for mapping privileged identities, service accounts and AI agents (`map-identities`, days 8 to 30). Several items also feed the review of administrative access and lateral movement risk (`review-boundaries`, days 8 to 30) and continuous security validation (`validate-security`, days 31 to 90). The [NIST Cybersecurity Framework 2.0](https://doi.org/10.6028/NIST.CSWP.29) asks that identities and credentials for users, services and hardware are managed (PR.AA-01) and that access is managed with least privilege and separation of duties (PR.AA-05). The [NSM ICT Security Principles](https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles) ask the organisation to identify users and access requirements (measure 1.3) and to minimise privileges for end users and special users (2.6.4) and for management accounts (2.6.5). See [docs/plan-mapping.md](../docs/plan-mapping.md).

## 3. Items

| ID | File | Data source | Question |
| --- | --- | --- | --- |
| IDN-MDE-01 | [mde-local-admin-logons.kql](mde-local-admin-logons.kql) | Microsoft Defender XDR advanced hunting | Which accounts log on to our devices with local administrator rights, how often, and on how many devices? |
| IDN-MDE-02 | [mde-service-account-interactive-logons.kql](mde-service-account-interactive-logons.kql) | Microsoft Defender XDR advanced hunting | Which service accounts are used for interactive or Remote Desktop logons, and on which devices? |
| IDN-MDE-03 | [mde-domain-admin-logons.kql](mde-domain-admin-logons.kql) | Microsoft Defender XDR advanced hunting | On which devices do accounts log on with a token that holds Domain Admins, Enterprise Admins or Schema Admins, and which accounts are they? |
| IDN-LAW-01 | [law-privileged-group-changes.kql](law-privileged-group-changes.kql) | Azure Monitor Log Analytics | Who was added to or removed from Domain Admins, Enterprise Admins, Schema Admins, the built-in operator groups or a local Administrators group, when, and by whom? |
| IDN-ARG-01 | [arg-privileged-role-assignments.kql](arg-privileged-role-assignments.kql) | Azure Resource Graph | Who holds Owner, Contributor, User Access Administrator, Role Based Access Control Administrator or Reservations Administrator in Azure, and at which scope? |
| IDN-ARG-02 | [arg-managed-identity-inventory.kql](arg-managed-identity-inventory.kql) | Azure Resource Graph | Which user-assigned managed identities exist, which Azure resources use a managed identity, and what are their principal IDs? |
| IDN-CMP-01 | [cmpivot-local-administrators.kql](cmpivot-local-administrators.kql) | Configuration Manager CMPivot | Who is a member of the local Administrators group on each online client right now? |
| IDN-PS-01 | [Get-ServiceAccountUsage.ps1](Get-ServiceAccountUsage.ps1) | PowerShell (CIM and ScheduledTasks, local or over WinRM) | Which Windows services and scheduled tasks run as named accounts on this computer, or on each named computer, and for which of them does Windows keep the password on the computer? |
| IDN-PS-02 | [Get-LocalAdministratorMember.ps1](Get-LocalAdministratorMember.ps1) | PowerShell (CIM, local or over WinRM) | Who are the direct members of the local Administrators group on this computer, or on each named computer, and which members need a closer look? |
| IDN-PS-03 | [Get-EntraAppCredentialExpiry.ps1](Get-EntraAppCredentialExpiry.ps1) | PowerShell (Microsoft Graph PowerShell SDK, read-only) | Which client secrets and certificates do our Microsoft Entra ID app registrations and service principals have, and when do they expire? |

Validation status: the queries are schema-checked and the scripts are static-checked, on the dates in each item's header. None of the items has been run against a live environment by the maintainers yet.

## 4. Where to start

Pick the rows that match the data sources you have.

| If you have | Run first | What you get |
| --- | --- | --- |
| Defender for Endpoint | IDN-MDE-01 and IDN-MDE-03, then IDN-MDE-02 | The accounts that use local administrator rights and on how many devices, the devices where domain administrator tokens appear, and service accounts used for interactive logons |
| Microsoft Entra ID | IDN-PS-03 | Every client secret and certificate of your applications, with its expiry and lifetime |
| Azure | IDN-ARG-01, then IDN-ARG-02 | Privileged role assignments by scope, widest first, and the managed identities that can hold such roles |
| Windows security events in Log Analytics or Microsoft Sentinel | IDN-LAW-01 | Every change to privileged groups in the period, with the account that made it |
| Configuration Manager | IDN-CMP-01 | The current members of the local Administrators group on the online clients |
| A list of servers and none of the above | IDN-PS-02 and IDN-PS-01 | Local administrators and service accounts as each server reports them |

A run from the repository root can look like this. Sign in first as described in the help of each runner in `tools/`. Each runner writes `<ID>_<UTC time>Z.csv` to the output folder. Start the name of each script output file with the item ID and an underscore, as below, so that `tools/New-EvidenceManifest.ps1` can link the file to its item.

```powershell
$out = './out/2026-12-07'

./tools/Invoke-MdeHuntingQuery.ps1 -Path ./08-identities-and-secrets/mde-*.kql -OutputFolder $out
./tools/Invoke-ArgQuery.ps1 -Path ./08-identities-and-secrets/arg-*.kql -UseTenantScope -OutputFolder $out
./tools/Invoke-LawQuery.ps1 -Path ./08-identities-and-secrets/law-*.kql -WorkspaceId 00000000-0000-0000-0000-000000000000 -OutputFolder $out
./08-identities-and-secrets/Get-LocalAdministratorMember.ps1 -ComputerName srv01.example.com, srv02.example.com -OutputPath "$out/IDN-PS-02_local-admins.csv"
./08-identities-and-secrets/Get-ServiceAccountUsage.ps1 -ComputerName srv01.example.com, srv02.example.com -OutputPath "$out/IDN-PS-01_service-accounts.csv"

Connect-MgGraph -Scopes Application.Read.All
./08-identities-and-secrets/Get-EntraAppCredentialExpiry.ps1 -OutputPath "$out/IDN-PS-03_app-credentials.csv"
```

Two parameters need your own values before the results mean much. IDN-MDE-02 finds service accounts by name (`serviceAccountPattern`, default names that start with svc or sa): set it to your naming standard, and use the Account column of IDN-PS-01 to see the names actually in use. IDN-MDE-03 lists every device by default: put your domain controllers and dedicated administration workstations in `expectedDevices`, so that only the unexpected devices remain. IDN-CMP-01 runs in the Configuration Manager console: start it on a small pilot collection.

## 5. From findings to plan

The output becomes one list of privileged identities. Fill it from the items like this:

| List column | From this category |
| --- | --- |
| Identity | AccountName from IDN-MDE-01, IDN-MDE-02 and IDN-MDE-03; Member from IDN-PS-02 or the CMPivot result of IDN-CMP-01; Account from IDN-PS-01; principalId from IDN-ARG-01 and IDN-ARG-02; DisplayName and AppId from IDN-PS-03 |
| Kind | Administrator account, group, service account (named or managed), managed identity or application |
| Where it is used | The devices in the Defender items and the computers in the scripts; the scope in IDN-ARG-01 |
| Privilege | Local administrator, domain administrator token, Azure role and scope |
| Credential | Password kept on computers (STORED_PASSWORD in IDN-PS-01), managed by Windows (names ending in $), managed identity, or a secret or certificate with its end date (IDN-PS-03) |
| Source | The item ID and the date of the run, for example IDN-PS-03 2026-12-07 |
| Owner, Purpose, Decision, NextReviewDate | Not in any data source. The owners fill them in. |

The Decision column takes Keep, Reduce (fewer rights or a narrower scope), Replace (for example a group managed service account, a managed identity or a certificate) or Remove. An identity that nobody will own is a candidate for removal.

| Plan task | Items | What the output feeds | Evidence that closes the task |
| --- | --- | --- | --- |
| `map-identities` (days 8-30) | All items | The list of privileged accounts, service accounts, managed identities and application credentials | Every identity on the list has an owner, a purpose and a decision; identities without an owner are disabled or have a removal date |
| `review-boundaries` (days 8-30) | IDN-MDE-01, IDN-MDE-03, IDN-CMP-01, IDN-PS-02 | Where administrator rights are held and used across devices | For each domain administrator logon outside the expected devices, and each broad group or direct user in a local Administrators group, the change made or an accepted exception with an end date |
| `validate-security` (days 31-90) | IDN-LAW-01, IDN-ARG-01, IDN-PS-03, then all items again | Changes to privileged groups, new privileged role assignments and credentials close to expiry | Dated runs in which every change matches an approved request, and no credential expires without a renewal decision |

**Scorecard.** The indicator *Privileged access* covers service accounts, local administrators and credentials that expire or never expire (category 08). Count the service accounts and application credentials without an owner, the local administrator members outside the approved set, and the credentials that expire within 30 days or live longer than your standard. The indicator moves when the list gets owners and decisions, and when the next run of the same items shows fewer findings.

## 6. What these items cannot tell you

- **Microsoft Entra ID roles and Conditional Access.** Not covered. Directory role assignments, privileged role activation, Conditional Access policies and their exclusions need their own review and tools.
- **Active Directory tiering and attack paths.** Not covered. Permissions on directory objects, delegation, nested group membership, Group Policy rights and Kerberos delegation decide who can take control of the domain, and need an analysis tool built for that. IDN-MDE-03 shows where domain administrator tokens are used and IDN-LAW-01 shows changes to privileged groups; neither is a tiering analysis.
- **Nested group members.** IDN-CMP-01, IDN-PS-02, IDN-ARG-01 and IDN-LAW-01 show direct members or assignments. Members of nested groups must be looked up in Active Directory or Microsoft Entra ID.
- **Account properties in Active Directory.** Password age, the password-never-expires flag, last logon and Kerberos delegation settings of accounts are not read. Read them from Active Directory.
- **Eligible assignments.** IDN-ARG-01 shows active Azure role assignments; eligible assignments in Privileged Identity Management do not show.
- **What an application can do.** IDN-PS-03 lists credentials, not API permissions, directory roles or sign-in activity.
- **AI agents.** Agents that use an app registration or a managed identity appear in IDN-PS-03 and IDN-ARG-02 like any other application. Category 09 maps AI services and integrations (`map-ai`).
- **Devices and logs that no source sees.** The Defender items cover onboarded devices, and advanced hunting keeps 30 days of data by default. IDN-LAW-01 needs the security events to be audited and collected. CMPivot sees only online clients.
- **Secrets stored elsewhere.** Passwords and keys in scripts, configuration files, file shares or source code are not searched for.

## 7. Sources

Frameworks and plan:

- Norwegian National Security Authority (NSM), *NSM ICT Security Principles*, version 2.1: https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles (read 2026-12-06, as recorded in [docs/plan-mapping.md](../docs/plan-mapping.md))
- NIST, *The NIST Cybersecurity Framework (CSF) 2.0*, NIST CSWP 29: https://doi.org/10.6028/NIST.CSWP.29 (read 2026-12-06, as recorded in [docs/plan-mapping.md](../docs/plan-mapping.md))
- Plan task IDs and scorecard indicators: [docs/plan-mapping.md](../docs/plan-mapping.md)

Microsoft Learn pages behind the statements in this README. Each item lists the pages that confirm its schema in its own SOURCES header or `.LINK` entries.

- https://learn.microsoft.com/windows-server/identity/securing-privileged-access/reference-tools-logon-types (retrieved 2026-12-07) - logon types that leave reusable credentials; batch and service logons store the password as an LSA secret
- https://learn.microsoft.com/entra/architecture/service-accounts-group-managed (retrieved 2026-12-07) - group managed service accounts recommended for on-premises services
- https://learn.microsoft.com/entra/architecture/secure-service-accounts (retrieved 2026-12-07) - managed identities recommended for services in Azure
- https://learn.microsoft.com/entra/identity-platform/security-best-practices-for-app-registration (retrieved 2026-12-07) - credential guidance for app registrations: managed identity, federated credential, certificate, no secrets
- https://learn.microsoft.com/azure/role-based-access-control/built-in-roles#privileged (retrieved 2026-12-07) - privileged administrator roles in Azure
- https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview (retrieved 2026-12-07) - data retention in advanced hunting
- https://learn.microsoft.com/en-us/intune/configmgr/core/servers/manage/cmpivot-overview (retrieved 2026-12-07) - CMPivot queries the clients that are online
