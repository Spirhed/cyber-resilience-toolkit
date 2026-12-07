# 09 Cloud platform services

Item prefix: `CLD`. All items are read-only. The eleven queries read Azure Resource Graph. The two scripts read through Azure Resource Manager with the caller's own rights, and CLD-PS-01 also lists the objects in each key vault through the Key Vault data plane. Neither script reads a secret value, a key or a named value.

## 1. What this category answers

Which Azure platform services (PaaS) do we run, and which of them accept traffic from public networks? Which still accept TLS below 1.2, or access keys, shared access signatures and local passwords next to Microsoft Entra ID? Which AI services and API gateways exist, and how do callers authenticate to them? Where are secrets kept outside Key Vault, and which keys, secrets and certificates have expired, expire soon or never expire?

Certificates on servers, endpoints and App Service are covered in [05-certificates](../05-certificates/), TLS and legacy protocols on servers and network devices in [06-tls-and-legacy-protocols](../06-tls-and-legacy-protocols/), and managed identities and privileged role assignments in [08-identities-and-secrets](../08-identities-and-secrets/). This category covers the platform services themselves.

## 2. Why it matters now

**The plan needs it.** The 90-day action plan in the whitepaper *Cyber Resilience at Machine Speed* (December 2026 edition) asks you to map all internet-exposed infrastructure in days 0 to 7 (`map-exposure`), and to map AI services, MCP servers, APIs and integrations and begin a cryptographic inventory in days 8 to 30 (`map-ai`, `inventory-cryptography`). In days 31 to 90 it asks for governance of AI agents (`govern-ai`). Platform services belong in all four, and they are easy to miss in an inventory built around servers. See [docs/plan-mapping.md](../docs/plan-mapping.md).

**TLS 1.0 and 1.1 are being switched off across Azure.** Microsoft announced that TLS 1.2 or later would be required for all connections to Azure services by 31 August 2025, unless the documentation of a service says otherwise ([announcement](https://learn.microsoft.com/en-us/lifecycle/announcements/tls-support-ending-10-31-2024)). Several services give their own dates: Azure Cache for Redis enforces TLS 1.2 from 1 April 2025, Azure SQL, Azure Cosmos DB and IoT Hub name 31 August 2025, and Blob Storage named 3 February 2026. A resource that still states a lower minimum may no longer get it, but the setting shows a configuration that has not been brought up to date. CLD-ARG-02, CLD-ARG-03, CLD-ARG-04, CLD-ARG-06 and CLD-ARG-09 find them.

**Old platforms and defaults are still in place.** The built-in Azure Policy definition for API Management says that the stv1 compute platform would be retired on 31 August 2024 ([policy reference](https://learn.microsoft.com/azure/api-management/policy-reference)), and API Management instances created on or before 1 April 2018 have TLS 1.0, TLS 1.1 and 3DES enabled unless someone turned them off (CLD-ARG-06). Key Vault purge protection is optional and off by default, and Microsoft describes the legacy access policy model as having known security weaknesses and no support for Privileged Identity Management ([soft delete](https://learn.microsoft.com/en-us/azure/key-vault/general/soft-delete-overview), [secure your key vault](https://learn.microsoft.com/en-us/azure/key-vault/general/secure-key-vault)). CLD-ARG-05 finds those vaults.

**Keys work for anyone who holds them.** Microsoft recommends that organisations that use Microsoft Entra ID disable key authentication on AI services ([authentication](https://learn.microsoft.com/azure/ai-services/authentication)). AI Search uses API keys by default ([role-based access](https://learn.microsoft.com/azure/search/search-security-enable-roles)), and an Azure Machine Learning workspace reaches its default storage account with a shared key unless it is set to identity-based access ([shared key access](https://learn.microsoft.com/azure/machine-learning/how-to-disable-local-auth-storage)). When applications and AI agents call platform services with shared keys, the service cannot tell one caller from another. CLD-ARG-07 and CLD-ARG-11 show where keys are still accepted, and CLD-PS-02 shows where API Management keeps its secrets.

**A private endpoint does not close the public one.** Microsoft states that private endpoints do not necessarily restrict public network access to a service ([private endpoint overview](https://learn.microsoft.com/en-us/azure/private-link/private-endpoint-overview)). CLD-ARG-08 compares the two.

**The authorities ask for it.** The [NSM ICT Security Principles](https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles) ask for a secure ICT architecture (measure 2.2), control of identities and access rights (2.6), a crypto strategy (2.7.1) and encryption with recommended algorithms (2.7.2). The [NIST Cybersecurity Framework 2.0](https://doi.org/10.6028/NIST.CSWP.29) asks for inventories of services (ID.AM-02), managed identities and credentials (PR.AA-01), protection of data in transit (PR.DS-02) and protection of networks and environments from unauthorised logical access (PR.IR-01). The Microsoft cloud security benchmark controls NS-2, DP-3, DP-6, IM-1 and IM-8 describe the same controls for Azure; the items cite the version 1 pages, because version 2 is in preview ([overview](https://learn.microsoft.com/en-us/security/benchmark/azure/overview)).

## 3. Items

| ID | File | Data source | Question |
| --- | --- | --- | --- |
| CLD-ARG-01 | [arg-paas-inventory-by-type.kql](arg-paas-inventory-by-type.kql) | Azure Resource Graph | Which Azure platform services do we run, how many of each, and in which subscriptions and regions? |
| CLD-ARG-02 | [arg-storage-accounts-tls-and-public-access.kql](arg-storage-accounts-tls-and-public-access.kql) | Azure Resource Graph | Which storage accounts accept TLS below 1.2, anonymous blob access, plain HTTP, traffic from all networks or Shared Key authorization? |
| CLD-ARG-03 | [arg-sql-servers-tls-and-public-access.kql](arg-sql-servers-tls-and-public-access.kql) | Azure Resource Graph | Which Azure SQL logical servers and managed instances accept TLS below 1.2, are reachable on a public endpoint, or still allow SQL authentication next to Microsoft Entra ID? |
| CLD-ARG-04 | [arg-app-service-tls-and-https.kql](arg-app-service-tls-and-https.kql) | Azure Resource Graph | Which web apps and function apps serve plain HTTP, accept TLS below 1.2, or have a public endpoint? |
| CLD-ARG-05 | [arg-key-vault-protection-and-network.kql](arg-key-vault-protection-and-network.kql) | Azure Resource Graph | Which key vaults and managed HSMs can be purged before their retention period ends, still use access policies, or accept traffic from all networks? |
| CLD-ARG-06 | [arg-api-management-inventory.kql](arg-api-management-inventory.kql) | Azure Resource Graph | Which API Management gateways do we run, are they reachable from the internet, do they run on the retired stv1 platform, and do they still accept TLS 1.0, TLS 1.1 or 3DES? |
| CLD-ARG-07 | [arg-ai-services-inventory.kql](arg-ai-services-inventory.kql) | Azure Resource Graph | Which Azure AI resources do we run, which accept traffic from public networks, and which still accept API keys instead of Microsoft Entra ID? |
| CLD-ARG-08 | [arg-private-endpoint-coverage.kql](arg-private-endpoint-coverage.kql) | Azure Resource Graph | Which platform services are reachable only through their public endpoint, which have a private endpoint but still accept public traffic, and which have private endpoint connections that are not approved? |
| CLD-ARG-09 | [arg-minimum-tls-version-summary.kql](arg-minimum-tls-version-summary.kql) | Azure Resource Graph | Which platform services state a minimum TLS version below 1.2, state none at all, or still offer a port without TLS? |
| CLD-ARG-10 | [arg-defender-for-cloud-plans.kql](arg-defender-for-cloud-plans.kql) | Azure Resource Graph | Which Defender for Cloud plans are on in each subscription, and are the plans that protect App Service, Storage, databases, Key Vault, APIs, Resource Manager and containers among them? |
| CLD-ARG-11 | [arg-local-authentication-summary.kql](arg-local-authentication-summary.kql) | Azure Resource Graph | Which platform services still accept access keys, shared access signatures or local passwords next to Microsoft Entra ID? |
| CLD-PS-01 | [Get-KeyVaultObjectExpiry.ps1](Get-KeyVaultObjectExpiry.ps1) | PowerShell (Az.KeyVault, Key Vault data plane in list mode) | Which certificates, keys and secrets do our key vaults hold, and which have expired, expire soon or never expire? |
| CLD-PS-02 | [Get-ApimNamedValueAudit.ps1](Get-ApimNamedValueAudit.ps1) | PowerShell (Az.ApiManagement through Azure Resource Manager) | Where do our API Management instances keep their named values: as Key Vault references, as secrets in the service, or as plain values? |

Validation status: the queries are schema-checked and the scripts static-checked, both on 2026-12-07. The logic of both scripts was also run with mocked Az cmdlets on PowerShell 7 on macOS. None of the items has been run against a live environment by the maintainers yet. The header of each item gives the details.

**Check the first run.** Every property path was confirmed on the ARM template reference, which describes what you send to Azure. Resource Graph does not document which API version it returns for each resource type, and some values, such as `SecuredByPerimeter` and TLS 1.3, appear only in preview API versions. Compare a few rows of the first run with the portal before you act on the findings.

## 4. Where to start

Pick the row that matches what you need first.

| If you need | Run first | What you get |
| --- | --- | --- |
| An overview of the platform services you run | CLD-ARG-01, then CLD-ARG-08 and CLD-ARG-11 | The platform services per subscription and region, which are reachable only through their public endpoint, and which still accept keys, shared access signatures or passwords |
| The AI and API part of the map | CLD-ARG-07 and CLD-ARG-06, then CLD-PS-02 | The AI resources and API gateways, how callers authenticate to them, and where the gateways keep their secrets |
| A start on the cryptographic inventory | CLD-ARG-09 and CLD-ARG-05, then CLD-PS-01 | The minimum TLS version per service, how the key vaults are protected, and every key, secret and certificate with its expiry date |

A run from the repository root can look like this. Sign in with `Connect-AzAccount` first, as described in the help of `tools/Invoke-ArgQuery.ps1`. The account needs Reader on the subscriptions; CLD-PS-01 also needs data-plane read on each vault, as its help explains. Start the name of each script output file with the item ID and an underscore, as below, so that `tools/New-EvidenceManifest.ps1` can link the file to its item.

```powershell
$out = './out/2026-12-07'

# Azure Resource Graph: all eleven queries, one CSV per query
./tools/Invoke-ArgQuery.ps1 -Path ./09-cloud-platform-services/arg-*.kql -UseTenantScope -OutputFolder $out

# Key vault objects and expiry dates in two subscriptions
./09-cloud-platform-services/Get-KeyVaultObjectExpiry.ps1 -SubscriptionId 00000000-0000-0000-0000-000000000000, 11111111-1111-1111-1111-111111111111 -OutputPath "$out/CLD-PS-01_keyvault-expiry.csv"

# API Management named values in the subscription of the current Az context
./09-cloud-platform-services/Get-ApimNamedValueAudit.ps1 -OutputPath "$out/CLD-PS-02_apim-named-values.csv"
```

CLD-ARG-01 summarises its result, and the Resource Graph language reference describes `summarize` as "simplified first page only". If the query returns 1,000 rows, run it per management group or per subscription.

## 5. From findings to plan

Every finding needs an owner and a decision: change the configuration by a date, or accept it with a reason, a compensating control and a review date. The decisions are the evidence, not the raw lists.

| Plan task | Items | What the output feeds | Evidence that closes the task |
| --- | --- | --- | --- |
| `map-exposure` (days 0-7) | CLD-ARG-01, CLD-ARG-02, CLD-ARG-03, CLD-ARG-04, CLD-ARG-05, CLD-ARG-07, CLD-ARG-08 | Platform services that accept traffic from public networks, and those reachable only through their public endpoint | Every platform service with public access has an owner and a recorded decision: needed, restricted to named networks, or closed |
| `map-ai` (days 8-30) | CLD-ARG-01, CLD-ARG-06, CLD-ARG-07, CLD-ARG-11, CLD-PS-02 | AI resources, API gateways and messaging services, with how callers authenticate and where gateway secrets are kept | A register of AI services, APIs and integrations with an owner, the calling identities and the authentication method for each, reconciled with the owners' own lists |
| `inventory-cryptography` (days 8-30) | CLD-ARG-02, CLD-ARG-03, CLD-ARG-04, CLD-ARG-05, CLD-ARG-06, CLD-ARG-09, CLD-PS-01 | Minimum TLS versions and old ciphers per service, key vault protection, and every key, secret and certificate with its expiry date | The cryptographic inventory has a platform section: TLS settings per service and key vault objects with owner and expiry, and a plan for the findings |
| `govern-ai` (days 31-90) | CLD-ARG-07, CLD-ARG-11 | AI services that still accept keys, and the managed identities that call them | A rule that AI services use Microsoft Entra ID with managed identities, with exceptions recorded, and a later run that shows key authentication turned off |
| `review-boundaries` (days 8-30) | CLD-ARG-08 | Services with public and private access side by side | A decision per service on whether public access stays, and a run after the changes |
| `validate-security` (days 31-90) | CLD-ARG-10, and all items on a schedule | Defender plan coverage, and the same items run again with the same scope | Dated output folders with a manifest from `tools/New-EvidenceManifest.ps1`, showing the findings shrink |

**Scorecard.** This category feeds two indicators with numbers you can count in every run. *Cryptographic visibility*: the share of platform resources that state a minimum TLS version of 1.2 or higher (CLD-ARG-09, CLD-ARG-04, CLD-ARG-06), and the share of key vault objects with an owner and an expiry date (CLD-PS-01). *Agent accountability*: the share of AI services and integrations that accept only Microsoft Entra ID (CLD-ARG-07, CLD-ARG-11), and the share of API Management secrets kept in Key Vault (CLD-PS-02). Both should rise. CLD-ARG-01, CLD-ARG-08 and CLD-ARG-10 also feed *Ownership and visibility*: platform services with a named owner, and subscriptions where the Defender plans for the services you run are on.

## 6. What these items cannot tell you

- **Who uses keys and old TLS.** The items show what a service accepts, not what clients actually use. Only the service's own logs show which clients still connect with keys, shared access signatures or TLS below 1.2. Check the logs before you turn anything off.
- **Settings Resource Graph does not hold.** SQL server firewall rules, App Service site configuration beyond the minimum TLS version, App Service basic publishing credentials, AI model deployments and Azure Managed Redis databases are not listed in any Resource Graph table, so the queries cannot show them. Each item names its own gaps under LIMITATIONS.
- **Firewall rules in detail.** The queries read the default action of a service firewall and, for some services, the number of IP rules. They do not judge whether the allowed addresses are right, and they do not see network security perimeter rules.
- **AI and APIs outside Azure.** AI features in SaaS products, third-party AI APIs, MCP servers and agents that run elsewhere, and integrations without an Azure resource are not visible here. Combine the result with the app registrations and service principals from [08-identities-and-secrets](../08-identities-and-secrets/), with network logs and with the owners' own lists.
- **Other clouds.** The items read Azure only.
- **What you cannot read.** The queries show only subscriptions the signed-in account can read, and CLD-PS-01 cannot list a vault without data-plane permission or from a network the vault firewall blocks. It reports those vaults as NotRead rows rather than leaving them out.
- **A point in time.** Resource Graph shows the current configuration, and the scripts show the moment they run. Keep the output of each run to see change.

## 7. Sources

Frameworks and plan:

- Norwegian National Security Authority (NSM), *NSM ICT Security Principles*, version 2.1: https://nsm.no/advice-and-guidance/publications/nsm-ict-security-principles (read 2026-12-06, as recorded in [docs/plan-mapping.md](../docs/plan-mapping.md))
- NIST, *The NIST Cybersecurity Framework (CSF) 2.0*, NIST CSWP 29: https://doi.org/10.6028/NIST.CSWP.29 (read 2026-12-06, as recorded in [docs/plan-mapping.md](../docs/plan-mapping.md))
- Plan task IDs and scorecard indicators: [docs/plan-mapping.md](../docs/plan-mapping.md)

Microsoft Learn pages behind the statements in this README. Each item lists the pages that confirm its schema in its own SOURCES header or `.LINK` entries.

- https://learn.microsoft.com/en-us/lifecycle/announcements/tls-support-ending-10-31-2024 (retrieved 2026-12-06) - TLS 1.2 or later required for all connections to Azure services by 31 August 2025, unless the service documentation says otherwise
- https://learn.microsoft.com/en-us/azure/azure-cache-for-redis/cache-remove-tls-10-11 (retrieved 2026-12-06) - TLS 1.2 requirement for Azure Cache for Redis enforced from 1 April 2025
- https://learn.microsoft.com/en-us/azure/azure-sql/database/connectivity-settings (retrieved 2026-12-06) - support for TLS 1.0 and 1.1 in Azure SQL ends 31 August 2025
- https://learn.microsoft.com/en-us/azure/cosmos-db/self-serve-minimum-tls-enforcement (retrieved 2026-12-06) - all Cosmos DB accounts must use TLS 1.2 or higher from 31 August 2025
- https://learn.microsoft.com/en-us/azure/iot-hub/iot-hub-tls-support (retrieved 2026-12-06) - support for TLS 1.0 and 1.1 in IoT Hub ended 31 August 2025
- https://learn.microsoft.com/en-us/azure/storage/common/transport-layer-security-configure-migrate-to-tls2 (retrieved 2026-12-06) - Blob Storage stops supporting TLS 1.0 and 1.1 on 3 February 2026
- https://learn.microsoft.com/azure/api-management/policy-reference (retrieved 2026-12-07) - built-in policy: stv1 compute platform retired effective 31 August 2024
- https://learn.microsoft.com/en-us/azure/templates/microsoft.apimanagement/2022-08-01/service (retrieved 2026-12-06) - protocol and cipher settings default to enabled for instances created on or before 1 April 2018
- https://learn.microsoft.com/en-us/azure/key-vault/general/soft-delete-overview (retrieved 2026-12-06) - purge protection is optional and off by default
- https://learn.microsoft.com/en-us/azure/key-vault/general/secure-key-vault (retrieved 2026-12-06) - legacy access policies have known security weaknesses and no Privileged Identity Management support
- https://learn.microsoft.com/azure/ai-services/authentication (retrieved 2026-12-07) - disable key authentication when Microsoft Entra ID is used; Entra authentication needs a custom subdomain
- https://learn.microsoft.com/azure/search/search-security-enable-roles (retrieved 2026-12-07) - key-based authentication is the default for AI Search
- https://learn.microsoft.com/azure/machine-learning/how-to-disable-local-auth-storage (retrieved 2026-12-07) - a Machine Learning workspace uses a shared key for its default storage account unless identity-based access is set
- https://learn.microsoft.com/en-us/azure/private-link/private-endpoint-overview (retrieved 2026-12-06) - private endpoints do not necessarily restrict public network access
- https://learn.microsoft.com/en-us/azure/api-management/api-management-howto-properties (retrieved 2026-12-06) - named value types, the recommendation to use Key Vault, rotation and policy editing rights
- https://learn.microsoft.com/en-us/azure/defender-for-cloud/recommendations-reference-keyvault (retrieved 2026-12-06) - keys and secrets valid forever give an attacker more time
- https://learn.microsoft.com/en-us/azure/governance/resource-graph/concepts/query-language (retrieved 2026-12-07) - supported operators, join and mv-expand limits, summarize marked as simplified first page only
- https://learn.microsoft.com/en-us/sql/sql-server/azure-arc/migration-inventory (retrieved 2026-12-07) - a Resource Graph sample query that uses case() and strcat(); the language reference says only that Resource Graph supports a subset of the KQL scalar functions
- https://learn.microsoft.com/en-us/azure/governance/resource-graph/reference/supported-tables-resources (retrieved 2026-12-06) - the resource types each Resource Graph table holds
- https://learn.microsoft.com/en-us/security/benchmark/azure/overview (retrieved 2026-12-06) - Microsoft cloud security benchmark version 2 is in preview
- https://learn.microsoft.com/en-us/security/benchmark/azure/mcsb-network-security (retrieved 2026-12-06) - NS-2
- https://learn.microsoft.com/en-us/security/benchmark/azure/mcsb-data-protection (retrieved 2026-12-06) - DP-3 and DP-6
- https://learn.microsoft.com/en-us/security/benchmark/azure/mcsb-identity-management (retrieved 2026-12-06) - IM-1 and IM-8
