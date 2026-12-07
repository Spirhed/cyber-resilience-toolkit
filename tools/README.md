# Tools

Helpers that run the queries, keep the results as evidence and check the toolkit itself. None of them changes the systems you examine. All of them have full help: `Get-Help ./tools/<name>.ps1 -Full`.

## 1. Runners

The runners read a query file, remove its header, run the query and return the rows. With `-OutputFolder` they write one CSV file per query, named `<ID>_<UTC time>Z.csv`, and return a summary row per query. Wildcards in `-Path` select several files at once. The runners never sign in: you sign in first, so you always know which account runs the query.

| Runner | Runs | Sign in first | Needs | Validation |
| --- | --- | --- | --- | --- |
| [Invoke-ArgQuery.ps1](Invoke-ArgQuery.ps1) | `arg-*.kql` with Azure Resource Graph, paging through all rows | `Connect-AzAccount` | Az.Accounts, Az.ResourceGraph; Reader on the scope | static-checked 2026-12-06 |
| [Invoke-LawQuery.ps1](Invoke-LawQuery.ps1) | `law-*.kql` against one Log Analytics workspace (`-WorkspaceId`) | `Connect-AzAccount` | Az.Accounts, Az.OperationalInsights; read access to the workspace | static-checked 2026-12-06 |
| [Invoke-MdeHuntingQuery.ps1](Invoke-MdeHuntingQuery.ps1) | `mde-*.kql` with Defender XDR advanced hunting through Microsoft Graph, with a pause between queries | `Connect-MgGraph -Scopes ThreatHunting.Read.All` | Microsoft.Graph.Authentication, Microsoft.Graph.Security; a role that grants advanced hunting | static-checked 2026-12-06 |
| [Invoke-CmSqlQuery.ps1](Invoke-CmSqlQuery.ps1) | `cm-*.sql` against the Configuration Manager site database, with read-only intent; refuses files that change data | Windows sign-in | Windows PowerShell 5.1 on Windows; read access to the site database views | static-checked 2026-12-06 |

Examples:

```powershell
./tools/Invoke-ArgQuery.ps1 -Path ./0*/arg-*.kql -UseTenantScope -OutputFolder ./out/2026-12-07
./tools/Invoke-LawQuery.ps1 -Path ./01-inventory-and-agent-coverage/law-*.kql -WorkspaceId 00000000-0000-0000-0000-000000000000 -OutputFolder ./out/2026-12-07
./tools/Invoke-MdeHuntingQuery.ps1 -Path ./05-certificates/mde-*.kql -OutputFolder ./out/2026-12-07
.\tools\Invoke-CmSqlQuery.ps1 -Path .\01-inventory-and-agent-coverage\cm-*.sql -ServerInstance sql01.example.com -Database CM_EX1 -OutputFolder .\out\2026-12-07
```

CMPivot has no runner: CMPivot queries run in the Configuration Manager console. Use `Get-QueryText.ps1` below to copy them without the header.

## 2. Working with results

| Tool | What it does | Validation |
| --- | --- | --- |
| [Get-QueryText.ps1](Get-QueryText.ps1) | Prints the query part of a query file, without the header, ready to paste into a portal or CMPivot. `-IncludeHeader` prints the header fields first. | run-verified 2026-12-06, against the toolkit's own files |
| [New-EvidenceManifest.ps1](New-EvidenceManifest.ps1) | Writes `manifest.csv` and `manifest.md` for a folder of results: file, item ID, row count, size, SHA-256 hash and time. Keep the manifest with the results as evidence and as the baseline for the next round. | run-verified 2026-12-06, against generated test files |

```powershell
./tools/Get-QueryText.ps1 -Path ./08-identities-and-secrets/cmpivot-local-administrators.kql | Set-Clipboard
./tools/New-EvidenceManifest.ps1 -Path ./out/2026-12-07 -Note 'Baseline before the 90-day plan'
```

The manifest links a file to its item by the ID at the start of the file name. The runners name their files that way. Name script results the same way, for example `CRT-PS-02_tls-chains.csv`.

## 3. Checking the toolkit

| Tool | What it does | Validation |
| --- | --- | --- |
| [Test-ToolkitContent.ps1](Test-ToolkitContent.ps1) | Checks every query and script against [CONTRIBUTING.md](../CONTRIBUTING.md): header keys and order, IDs, file names, sources with dates, `MAPS TO` values, read-only SQL, help blocks, no state-changing cmdlets, PSScriptAnalyzer, ASCII only. Exit code 0 when no errors are found. | run-verified 2026-12-06, against the toolkit's own files |
| [New-Catalogue.ps1](New-Catalogue.ps1) | Writes [docs/catalogue.md](../docs/catalogue.md) from the file headers: ID, file, data source, question, plan tasks and validation status of every item. | run-verified 2026-12-06, against the toolkit's own files |

Run both before every commit:

```powershell
pwsh ./tools/Test-ToolkitContent.ps1
pwsh ./tools/New-Catalogue.ps1
```

## 4. Shared code

[common.ps1](common.ps1) holds the functions the runners share: reading a query file, removing the header, expanding wildcards and naming output files. It is the one exception to the rule that every script is self-contained. Copy it together with a runner.
