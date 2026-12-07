# Data sources

The toolkit reads six kinds of data. Each one sees part of the estate, and each one is blind where another can see. This page explains what each source sees, what you need to use it, where its limits are, and which source fills its gaps.

Facts on this page were checked against the linked Microsoft Learn pages on 7 December 2026. Licence names and limits change; check the linked page before you plan around a number.

## 1. Overview

| Source | Sees | Does not see | What you need |
| --- | --- | --- | --- |
| Azure Resource Graph | Azure resources and Arc-enabled servers: configuration, extensions, update assessments, policy compliance and Defender for Cloud results | Machines outside Azure and Azure Arc, and what happens inside an operating system unless an extension reports it | Reader on the subscriptions or management groups in scope |
| Azure Monitor Log Analytics | What agents and connectors send to the workspace: heartbeats, security events, VM insights connections, Windows Update for Business reports | Machines that do not send, events that are not collected, data older than the retention | Read access to the workspace or the table |
| Microsoft Defender XDR advanced hunting | Onboarded devices: inventory, vulnerabilities, configuration assessment, certificates, network and logon events, and devices discovered on the network | Devices that are not onboarded (apart from what device discovery sees), data older than the retention | Defender for Endpoint Plan 2 or a suite that includes it, and a role that grants advanced hunting |
| Configuration Manager site database | Clients and discovered systems: hardware and software inventory, update compliance, configuration baselines | Systems without a client (apart from discovery records), and changes since the last inventory cycle | Read access to the site database views |
| Configuration Manager CMPivot | Online Configuration Manager clients, in real time | Offline clients, and clients of other sites unless you run it from the central administration site | The Run CMPivot permission on the collection and Read on Inventory Reports |
| PowerShell | What one computer or one network path shows, directly | Everything you do not point the script at | The rights each script lists in its help |

## 2. Azure Resource Graph

**What it is.** A query service over the data that Azure Resource Manager holds. The toolkit uses the `Resources` table (including Arc-enabled servers and their extensions), `ResourceContainers`, `PolicyResources`, `SecurityResources`, `GuestConfigurationResources`, `AuthorizationResources`, `AppServiceResources`, and the Azure Update Manager tables `patchassessmentresources` and `patchinstallationresources`. No agent or data collection is needed for most items.

**Access.** Resource Graph needs at least read access to the resources you query. It returns only the resources the account can read. A missing role assignment therefore gives you fewer rows, not an error. Before you trust a count, check that the account has Reader on every subscription in scope.

**Limits.**

- Resource Graph returns at most 1,000 rows per request. `tools/Invoke-ArgQuery.ps1` pages through the result with the skip token. Paging needs the `id` column and no `limit` or `take`, which is why the toolkit's queries keep that rule.
- Azure PowerShell and Azure CLI send only the first 1,000 subscriptions to Resource Graph. In larger tenants, query by management group or in batches of subscriptions.
- Resource Graph throttles each user per time window. If you run many queries in a row, for example a whole folder at once, expect throttled requests and run them again a little later.

**How to run.** Paste the query into Resource Graph Explorer in the Azure portal, or run `tools/Invoke-ArgQuery.ps1` with `-UseTenantScope`, `-ManagementGroup` or `-Subscription`.

## 3. Azure Monitor Log Analytics

**What it is.** The workspace that agents, data collection rules and connectors send data to. Microsoft Sentinel uses the same workspace. The toolkit uses `Heartbeat`, `SecurityEvent`, `Event`, `VMConnection`, `VMBoundPort` and `UCClientUpdateStatus` (Windows Update for Business reports).

**Collection comes first.** Many Log Analytics items need data that is not collected by default: security events from domain controllers, an audit policy for a specific event, VM insights with the Map feature, or Windows Update for Business reports. The `PREREQS` line of each item says what must be collected. When an item returns nothing, check collection before you conclude anything. Turning on collection or auditing is a change: do it through your normal change process.

**The legacy agent.** Microsoft retired the Log Analytics agent on 31 August 2024 and states that after 2 March 2026 its data upload can stop at any time without notice. INV-LAW-02 lists machines that still report through it.

**Access.** Log Analytics Reader on the workspace, or read access to the tables the item uses.

**Limits.** A query through the API returns at most 500,000 rows and about 100 MiB of data, and may run for at most 10 minutes. The time range comes from the `lookback` parameter in each query.

**How to run.** Paste the query into Logs in the Azure portal or in Microsoft Sentinel, or run `tools/Invoke-LawQuery.ps1 -WorkspaceId <workspace GUID>`.

## 4. Microsoft Defender XDR advanced hunting

**What it is.** The query interface to the data that Microsoft Defender collects. The toolkit uses the `Device*` tables from Defender for Endpoint and the `DeviceTvm*` tables from Defender Vulnerability Management.

**Licences.** Microsoft's plan comparison lists advanced hunting with Defender for Endpoint Plan 2, not with Plan 1 or Defender for Business. The vulnerability tables need Defender Vulnerability Management. Some capabilities, among them the certificate inventory that category 05 reads, are premium capabilities that need the Defender Vulnerability Management add-on or the standalone offer. Each item names what it needs in its `PREREQS` line.

**Access.** A role that grants advanced hunting, as listed under "Get access" on the advanced hunting overview page. If your organisation uses device groups, a user sees only the devices that the role gives access to, so the same query can return different numbers for different people.

**Limits.**

- Advanced hunting holds 30 days of raw data by default. With some licences, supported tables can be queried for up to 90 days. Several `DeviceTvm*` tables, such as `DeviceTvmCertificateInfo`, are inventories without a time column, so retention matters less for them.
- `tools/Invoke-MdeHuntingQuery.ps1` pauses 3 seconds between queries by default (`-PauseSeconds`) to stay within the call limits.
- Through the Microsoft Graph API, a query returns at most 100,000 rows and 50 MB, and a request that runs longer than three minutes times out. The service also limits CPU and the number of calls per tenant. Narrow the query parameters when a result is cut off.
- Some tables, such as `DeviceTvmCertificateInfo`, exist only in Defender XDR advanced hunting and return nothing in Microsoft Sentinel.

**How to run.** Paste the query into Hunting > Advanced hunting in the Defender portal, or run `tools/Invoke-MdeHuntingQuery.ps1` after `Connect-MgGraph -Scopes ThreatHunting.Read.All`. The signed-in account also needs a role that grants advanced hunting; the Graph permission alone is not enough.

## 5. Configuration Manager site database

**What it is.** The SQL Server database of the Configuration Manager site. The toolkit reads only the documented reporting views (names that start with `v_`), as Microsoft recommends for custom reports, never the tables.

**Freshness.** Inventory data is as fresh as the last inventory cycle. Microsoft describes the typical cycle as weekly. Check the client settings of your site before you read "last seen" dates.

**Access.** A login with read access to the site database views, for example the `db_datareader` role on the site database or a reporting role. Do not use an account with `sysadmin` rights. The SQL files contain only `SELECT` statements against views and set the isolation level to `READ UNCOMMITTED`, so they do not hold locks on a production database. `tools/Invoke-CmSqlQuery.ps1` also refuses any file that contains statements that change data.

**How to run.** Open the file in SQL Server Management Studio, or run `tools/Invoke-CmSqlQuery.ps1 -ServerInstance <SQL instance> -Database CM_<site code>` in Windows PowerShell 5.1 on Windows. The runner uses Windows authentication.

## 6. Configuration Manager CMPivot

**What it is.** A real-time query against the clients in a collection. Each online client runs the query and sends back the result.

**Access.** The Run CMPivot permission on the collection and Read on Inventory Reports. Before Configuration Manager 2107, CMPivot also needs Read on SMS Scripts.

**Limits.**

- Only clients that are online at the time of the query answer. Offline clients are missing from the result, without warning in the result itself.
- CMPivot returns data only for clients connected to the current site, unless you run it from the central administration site.
- Some security software blocks the scripts that CMPivot runs from the client's script store. If clients answer with errors, check that first.

**How to run.** Start CMPivot from the collection in the Configuration Manager console, or use CMPivot standalone. Print the query without its header with `tools/Get-QueryText.ps1 -Path <file> | Set-Clipboard` and paste it. Save the result in the round's folder with the item ID at the start of the file name.

## 7. PowerShell

**What it is.** Self-contained scripts that read what one computer shows about itself, or what one network path shows. Use them where no central source sees the system, to check a central source, or to collect from OT and disconnected hosts.

**Three kinds of script.**

- **Local or remote reads.** Run on the computer, or with `-ComputerName` over PowerShell remoting. The remote computer's own access control decides what you may read.
- **Network probes.** TLS handshakes, certificate chains and TCP reachability (CRT-PS-02, TLS-PS-01, EXP-PS-01, OTL-PS-04). They connect to the targets without signing in, and stop unless you add `-AcknowledgeAuthorisation`. They test only the targets you list, from where you run them.
- **Offline work.** OTL-PS-01 collects a snapshot on a disconnected host. You carry the file out and merge the snapshots on an analyst workstation with OTL-PS-02.

**Access.** Each script lists its requirements under `Requires` in its help: `Get-Help <script> -Full`.

## 8. Which source fills which gap

| Gap | Fill it with |
| --- | --- |
| Machines without a Defender sensor | Active Directory (INV-PS-01), Configuration Manager (INV-CM-01, INV-CM-02), Azure Arc (INV-ARG-01) and Defender device discovery (INV-MDE-02), compared with INV-PS-02 |
| Machines outside Azure and Azure Arc | Defender for Endpoint, Configuration Manager, or the PowerShell scripts on the machine |
| Disconnected and OT hosts | The offline snapshot (OTL-PS-01), merged with OTL-PS-02 and registered with OTL-PS-03 |
| Events that are not collected | Defender for Endpoint events where they cover the same question, or collection turned on through change control |
| What an endpoint really accepts, as opposed to what it is configured for | The network probes in categories 05 and 06, run from the network zone that matters |
| Offline Configuration Manager clients | The site database (last inventory) instead of CMPivot |

## 9. Sources

All retrieved 2026-12-07.

- https://learn.microsoft.com/azure/governance/resource-graph/overview - permissions in Azure Resource Graph
- https://learn.microsoft.com/azure/governance/resource-graph/troubleshoot/general - throttling, and the 1,000-subscription limit of Azure PowerShell and Azure CLI
- https://learn.microsoft.com/azure/governance/resource-graph/paginate-powershell - paging with the skip token
- https://learn.microsoft.com/azure/azure-monitor/fundamentals/service-limits - Log Analytics query API limits
- https://learn.microsoft.com/azure/azure-monitor/agents/azure-monitor-agent-migration - retirement of the Log Analytics agent
- https://learn.microsoft.com/defender-xdr/advanced-hunting-overview - retention and access for advanced hunting
- https://learn.microsoft.com/graph/api/resources/security-api-overview - quotas for advanced hunting through Microsoft Graph
- https://learn.microsoft.com/graph/api/security-security-runhuntingquery - permission ThreatHunting.Read.All
- https://learn.microsoft.com/defender-endpoint/api/run-advanced-query-api - device group scoping of advanced hunting results
- https://learn.microsoft.com/defender-business/mdb-overview - comparison of Defender for Business and Defender for Endpoint Plan 1 and Plan 2
- https://learn.microsoft.com/defender-vulnerability-management/tvm-certificate-inventory - certificate inventory as a premium capability
- https://learn.microsoft.com/intune/configmgr/core/servers/manage/operations-and-maintenance-for-reporting - use the `v_` views, not the tables
- https://learn.microsoft.com/intune/configmgr/core/servers/manage/cmpivot - CMPivot permissions, limits and the typical inventory cycle
