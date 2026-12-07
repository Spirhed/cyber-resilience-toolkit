# Getting started

This page takes you from an empty folder to a first set of results that you can keep as evidence. Read the [README](../README.md) first for the purpose of the toolkit, and [data-sources.md](data-sources.md) for what each data source needs.

## 1. What you need

| To | You need |
| --- | --- |
| Run queries in the portals | A browser and the roles listed in [data-sources.md](data-sources.md). Nothing to install. |
| Use the runners in `tools/` | PowerShell 7 (recommended) or Windows PowerShell 5.1, and the modules below. The Configuration Manager runner needs Windows PowerShell 5.1 on Windows. |
| Run the scripts in the category folders | Windows PowerShell 5.1 or PowerShell 7. Most scripts read Windows settings and run on Windows. Scripts that only make network connections or process CSV files do not read Windows settings; the maintainers ran TLS-PS-01 and CRT-PS-02 in PowerShell 7 on macOS. Each script states its platform and rights under `Requires` in its help. |

Install the modules you need, once, for your own user:

```powershell
# Runners for Azure Resource Graph and Log Analytics
Install-Module Az.Accounts, Az.ResourceGraph, Az.OperationalInsights -Scope CurrentUser

# Runner for Defender XDR advanced hunting
Install-Module Microsoft.Graph.Authentication, Microsoft.Graph.Security -Scope CurrentUser

# Only for the scripts that need them
Install-Module Az.KeyVault, Az.ApiManagement -Scope CurrentUser        # CLD-PS-01, CLD-PS-02
Install-Module Microsoft.Graph.Applications -Scope CurrentUser         # IDN-PS-03

# Only for contributors
Install-Module PSScriptAnalyzer -Scope CurrentUser
```

## 2. Get the files

Clone the repository with Git, or download it as a ZIP file and extract it.

On Windows, files downloaded from the internet are marked as such, and PowerShell may refuse to run them. Read the scripts you intend to run, then unblock the files:

```powershell
Get-ChildItem -Path . -Recurse -File | Unblock-File
```

If the execution policy on your computer still stops the scripts, and your organisation's policy allows it, relax it for the current PowerShell session only:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
```

Each script in a category folder is self-contained, so you can copy it alone to a server. Two exceptions: OSV-PS-01 and OTL-PS-02 read `reference/windows-lifecycle.csv`. Copy that file along and point to it with `-LifecyclePath`, or keep the repository's folder structure. The runners in `tools/` need `tools/common.ps1`.

## 3. Sign in

The runners never sign in for you, so you always know which account runs the query.

| Source | Sign in with | Minimum access |
| --- | --- | --- |
| Azure Resource Graph | `Connect-AzAccount` | Reader on the subscriptions or management groups in scope |
| Log Analytics | `Connect-AzAccount` | Log Analytics Reader on the workspace |
| Defender XDR advanced hunting | `Connect-MgGraph -Scopes ThreatHunting.Read.All` | The Graph permission, and a role that grants advanced hunting |
| Configuration Manager site database | Your Windows sign-in | Read access to the site database views |
| CMPivot | The Configuration Manager console | Run CMPivot on the collection, Read on Inventory Reports |

Use a named personal account with read-only roles, activated through Privileged Identity Management where your organisation uses it. Do not use a Global Administrator or `sysadmin` account to run read-only queries.

The first time someone connects with `Connect-MgGraph -Scopes ThreatHunting.Read.All` in a tenant, an administrator may have to grant consent for the permission.

## 4. Run a query

Every query file starts with a header (lines that begin with `//` or `--`) and ends with the query. The header tells you what the query answers, what it needs, how to read the result and what it cannot see. Read it once before you run the query.

**In a portal.** Copy the whole file into the query window. The portals treat the header as comments. CMPivot is easier without the header:

```powershell
./tools/Get-QueryText.ps1 -Path ./06-tls-and-legacy-protocols/cmpivot-smb1-configuration.kql | Set-Clipboard
```

**With a runner.** Each runner removes the header, runs the query and, with `-OutputFolder`, writes one CSV file per query, named `<ID>_<UTC time>Z.csv`. Wildcards select several files at once.

```powershell
$out = "./out/$(Get-Date -Format 'yyyy-MM-dd')"

# Azure Resource Graph: whole tenant, one management group, or listed subscriptions
./tools/Invoke-ArgQuery.ps1 -Path ./04-os-versions-and-end-of-support/arg-*.kql -UseTenantScope -OutputFolder $out
./tools/Invoke-ArgQuery.ps1 -Path ./09-cloud-platform-services/arg-*.kql -ManagementGroup mg-example -OutputFolder $out

# Log Analytics: the workspace ID is the GUID on the workspace overview page
./tools/Invoke-LawQuery.ps1 -Path ./01-inventory-and-agent-coverage/law-*.kql -WorkspaceId 00000000-0000-0000-0000-000000000000 -OutputFolder $out

# Defender XDR advanced hunting
./tools/Invoke-MdeHuntingQuery.ps1 -Path ./03-patching-and-vulnerabilities/mde-*.kql -OutputFolder $out

# Configuration Manager site database (Windows PowerShell 5.1 on Windows)
.\tools\Invoke-CmSqlQuery.ps1 -Path .\04-os-versions-and-end-of-support\cm-*.sql -ServerInstance sql01.example.com -Database CM_EX1 -OutputFolder $out
```

**Parameters.** Most queries begin with `let` statements, such as `let lookback = 30d;`. The `PARAMETERS` section of the header explains each one. Change the value in your copy of the query when the default does not fit.

## 5. Run a script

Read the help first. It explains every parameter, every output column and every finding code:

```powershell
Get-Help ./05-certificates/Get-CertificateInventory.ps1 -Full
```

Most scripts run on the local computer by default and accept `-ComputerName` for remote computers over PowerShell remoting. The network probes need a list of targets and the switch `-AcknowledgeAuthorisation`, which confirms that you may test those targets:

```powershell
# One endpoint per line; lines that start with # are comments
$targets = Get-Content ./endpoints.txt | Where-Object { $_ -match '\S' -and $_ -notmatch '^\s*#' }
./06-tls-and-legacy-protocols/Test-TlsProtocolSupport.ps1 -Target $targets -AcknowledgeAuthorisation -OutputPath "$out/TLS-PS-01_tls-versions.csv"
```

Start the file name of each script result with the item ID and an underscore, as above. That is how `tools/New-EvidenceManifest.ps1` links the file to its item.

## 6. Keep the results as evidence

1. Use one folder per round, named by date, under `out/`. The folder is excluded from Git.
2. When the round is complete, write the manifest:

   ```powershell
   ./tools/New-EvidenceManifest.ps1 -Path $out -Note 'Baseline before the 90-day plan'
   ```

   It writes `manifest.csv` and `manifest.md` with the file name, item ID, row count, size, SHA-256 hash and time of each result.
3. Move the folder to where the organisation keeps audit evidence, with access control and logging. The results are confidential: they list weaknesses, host names and accounts.
4. Run the same items again after each change and at a fixed interval. Compare the new manifest and results with the baseline. That comparison is the evidence for the plan.

## 7. When a query returns nothing

An empty result is not proof that everything is fine. Check these in order:

1. **Is the data collected?** The `PREREQS` line names the agent, connector, audit policy or data collection rule the query depends on.
2. **Can your account see everything in scope?** Resource Graph and Defender return only what your roles and device groups allow, without saying that the result is partial.
3. **Is the time window long enough?** Look for a `lookback` parameter at the top of the query.
4. **Is the data still kept?** Defender advanced hunting holds 30 days of raw data by default. A Log Analytics workspace keeps data as long as its retention allows.
5. **Are the machines online?** CMPivot answers only for online clients.

If all five hold and the result is still empty, the finding may well be absent. Write down which checks you made, so the empty result can serve as evidence.

## 8. Common errors

| Message | What to do |
| --- | --- |
| `No Azure context. Run Connect-AzAccount first.` | Sign in with `Connect-AzAccount`, and select the right tenant. |
| `Search-AzGraph was not found` or `Invoke-AzOperationalInsightsQuery was not found` | Install the module named in the message. |
| `No Microsoft Graph session` | Run `Connect-MgGraph -Scopes ThreatHunting.Read.All`. |
| A Defender query is cut off or times out | Narrow the parameters at the top of the query (time window, device filter) and run it again. |
| The Configuration Manager runner refuses a file | The file contains a statement that changes data. Toolkit files never do; check that the file has not been changed. |
| A network probe stops before it sends anything | Add `-AcknowledgeAuthorisation` once you have confirmed that you may test the targets. |
| A script says `NotChecked` or `NotAvailable` in some columns | Run it in an elevated session. The help explains which checks need administrator rights. |

## 9. Next step

Take the results to section 5 of the category README, "From findings to plan", and to [from-findings-to-plan.md](from-findings-to-plan.md).
