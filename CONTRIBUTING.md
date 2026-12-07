# Contributing and authoring standard

This file is the standard every query and script in the toolkit follows. It applies to people and to AI coding agents alike. If a file does not meet the standard, it is not ready to merge.

## 1. Principles

1. **Read-only.** Nothing in this repository changes the systems it examines. Queries are `SELECT` or KQL read operations. Scripts read configuration, inventory and logs. The only thing a script may write is its own output file.
2. **Authorised use only.** Run the content only against systems you own or have written permission to assess. Scripts that touch the network (probes, port surveys) say so in their header and require an explicit acknowledgement switch.
3. **No customer data.** No customer names, host names, tenant IDs, IP addresses or findings from real environments in code, examples, tests, documentation or commit messages. Use `example.com`, `example.no`, `contoso` style placeholders and documentation IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
4. **Never invent schema.** Every table, column, view, CMPivot entity, cmdlet and parameter is checked against the vendor's documentation before it is used. The page and the date go in the file header. If the documentation does not confirm it, do not use it.
5. **Cite sources.** Every claim about why something matters points to an authority (NSM, NIST, CISA, NCSC, the vendor). Paraphrase. Do not copy long passages.
6. **State the limits.** Each file says what it cannot see. A query that returns nothing is not proof that nothing is wrong, and the header says why.
7. **Honest validation status.** Each file states how far it has been validated (section 7). Do not write "tested" when the file has only been read.
8. **Self-contained files.** A script can be copied alone to a server and run. Do not make scripts depend on each other. The runners in `tools/` are the one exception and share `tools/common.ps1`.
9. **ASCII only.** All files use ASCII characters. Windows PowerShell 5.1 reads files without a byte order mark as ANSI, and non-ASCII characters break silently.
10. **Plain language.** Short sentences. Say what the reader should do. No marketing language.

## 2. Layout and naming

```
NN-category-name/
  README.md                 category introduction, item table, how to use the findings
  arg-<topic>.kql           Azure Resource Graph
  law-<topic>.kql           Azure Monitor Log Analytics
  mde-<topic>.kql           Microsoft Defender XDR advanced hunting
  cm-<topic>.sql            Configuration Manager site database (SQL views)
  cmpivot-<topic>.kql       Configuration Manager CMPivot
  Verb-Noun.ps1             PowerShell, approved verbs only
```

File names are lower case with hyphens, except PowerShell files, which use `Verb-Noun.ps1`.

### Item IDs

Every item has a stable ID: `<CATEGORY>-<SOURCE>-<NN>`.

| Category folder | Prefix |
| --- | --- |
| 01-inventory-and-agent-coverage | INV |
| 02-exposure-and-network | EXP |
| 03-patching-and-vulnerabilities | PAT |
| 04-os-versions-and-end-of-support | OSV |
| 05-certificates | CRT |
| 06-tls-and-legacy-protocols | TLS |
| 07-secure-configuration | CFG |
| 08-identities-and-secrets | IDN |
| 09-cloud-platform-services | CLD |
| 10-ot-and-disconnected | OTL |

| Source | Code |
| --- | --- |
| Azure Resource Graph | ARG |
| Log Analytics | LAW |
| Defender XDR advanced hunting | MDE |
| Configuration Manager SQL | CM |
| CMPivot | CMP |
| PowerShell | PS |

Example: `CRT-MDE-01`. IDs are never reused. A retired item keeps its ID in `CHANGELOG.md`.

## 3. Header for queries (KQL, SQL, CMPivot)

Every query file starts with this block. KQL uses `//`, SQL uses `--`. The keys are fixed, upper case, in this order. `tools/Test-ToolkitContent.ps1` checks that they are present, and `tools/New-Catalogue.ps1` reads them.

```
// TITLE       : <what the query shows, one line>
// ID          : <CATEGORY-SOURCE-NN>
// CATEGORY    : <NN-category-name>
// QUESTION    : <the question the query answers, as a question>
// DATA SOURCE : <Azure Resource Graph | Azure Monitor Log Analytics | Microsoft Defender XDR advanced hunting | Configuration Manager SQL | Configuration Manager CMPivot>
// TABLES      : <tables, views or entities used, comma separated>
// PREREQS     : <licences, connectors, data collection, roles and permissions needed>
// AUTHOR      : Spirhed
// VERSION     : <1.0.0> (<YYYY-MM-DD>)
// WHY         : <why this matters. Two to five lines. Name the authority.>
// HOW TO RUN  : <portal blade or runner in tools/, and anything to set first>
// PARAMETERS  : <the let or DECLARE values at the top and what they mean, or "None">
// HOW TO READ : <what the columns mean and what counts as a finding>
// NEXT STEP   : <what to do with the result: owner, interim control, date, which plan task it feeds>
// MAPS TO     : Plan: <task ids> | Scorecard: <indicator> | NIST CSF 2.0: <ids> | NSM: <ids>
// LIMITATIONS : <what the query cannot see, and false positives to expect>
// SOURCES     :
//   - <URL> (retrieved YYYY-MM-DD) - <what the page documents>
// VALIDATION  : <schema-checked YYYY-MM-DD | run-verified YYYY-MM-DD, environment type>
```

A value that needs more than one line continues on the next line with the same comment prefix and the text indented to the value column.

The `MAPS TO` vocabulary is in [docs/plan-mapping.md](docs/plan-mapping.md). Use only IDs listed there.

### KQL rules

- Parameters first, as `let` statements, with a comment on each.
- Event tables always have a time filter as the first `where`. Use a `let lookback = 14d;` parameter.
- Inventory tables without a timestamp (for example the `DeviceTvm*` tables) need no time filter. Say so in `LIMITATIONS`.
- Name the columns in a final `project`. Do not return whole rows.
- End with `order by` or `summarize`, so the first rows are the ones that matter.
- No `externaldata`. Static lookups go in an inline `datatable`, with the source in the header.
- `mv-expand` on two columns is a Cartesian product. Pack the values and expand one column.
- Azure Resource Graph: keep `id` in the output and do not use `limit` or `take`, or the runner cannot page past 1,000 rows. Resource types and property names are compared in lower case with `=~` or `tolower()`.
- Defender XDR: the `DeviceTvm*` tables exist only in Defender XDR advanced hunting. They return no rows in Microsoft Sentinel. Say so in `LIMITATIONS` when a query uses them.

### SQL rules (Configuration Manager)

- Query the documented views (`v_*`, `vSMS_*`) and never the tables.
- Start with `SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED;` so the query does not hold locks on a production site database.
- `SELECT` only. No temporary tables that persist, no `INSERT`, `UPDATE`, `DELETE`, `EXEC`.
- Parameters as `DECLARE` at the top.
- Name the columns. No `SELECT *`.

### CMPivot rules

- CMPivot runs live against clients that are online in the chosen collection. State this in `LIMITATIONS`.
- Use only documented entities and operators. State the minimum Configuration Manager version when an entity is newer than the baseline.
- Start with a small pilot collection. Say so in `HOW TO RUN`.

## 4. Standard for PowerShell

- Runs on Windows PowerShell 5.1 unless the header says otherwise. Start the file with `#Requires -Version 5.1`, then one blank line, then the help block. PowerShell ignores the help block when `#Requires` sits on the line directly above `<#`, and `Get-Help` then shows nothing.
- Comment-based help comes first, then `[CmdletBinding()]` and `param()`.
- `Set-StrictMode -Version Latest` and `$ErrorActionPreference = 'Stop'`.
- Full cmdlet names, no aliases. No `Write-Host` for data. Emit objects to the pipeline. Use `Write-Verbose` and `Write-Warning` for messages.
- Optional `-OutputPath` writes the same objects to CSV (`Export-Csv -NoTypeInformation -Encoding UTF8`).
- No prompts. No credentials as plain text. Use `[pscredential]` when a credential is needed.
- No state changes: no `Set-`, `Remove-`, `Stop-`, `Restart-`, `Enable-`, `Disable-`, `Install-` cmdlets against the examined system, no registry writes, no service changes.
- A script that probes network endpoints without signing in to them (port reachability, TLS handshakes) has an `-AcknowledgeAuthorisation` switch and stops with an error before it sends anything when the switch is missing. The switch is not declared `Mandatory`, because PowerShell would then prompt for it.
- A script that reads through an administrative interface with the caller's own rights (WinRM, LDAP to a domain controller, the Configuration Manager database) does not need the switch, because the target's own access control decides. The `Network` field in `.NOTES` says what the script connects to.
- Handle the error per target and continue. One unreachable host must not stop a run across fifty.
- Passes `Invoke-ScriptAnalyzer` with no errors and no warnings. A suppressed rule is justified in a comment.

### Help block

```powershell
<#
.SYNOPSIS
    <one line>

.DESCRIPTION
    <what the script collects and from where>

    WHY IT MATTERS
    <two to five lines, naming the authority>

    HOW TO READ THE RESULT
    <the output columns and what counts as a finding>

    WHAT TO DO NEXT
    <owner, interim control, date, which plan task it feeds>

.PARAMETER <Name>
    <one per parameter>

.EXAMPLE
    <at least two, with a line that explains each>

.OUTPUTS
    <object type and the main properties>

.NOTES
    ID          : <CATEGORY-PS-NN>
    Category    : <NN-category-name>
    Author      : Spirhed
    Version     : <1.0.0> (<YYYY-MM-DD>)
    Requires    : <PowerShell version, modules, rights>
    Changes     : None. Read-only.
    Network     : <None | what it connects to>
    Maps to     : Plan: <task ids> | Scorecard: <indicator> | NIST CSF 2.0: <ids> | NSM: <ids>
    Limitations : <what it cannot see>
    Validation  : <static-checked YYYY-MM-DD | run-verified YYYY-MM-DD, environment type>

.LINK
    <source URL, one per .LINK>
#>
```

## 5. Category README

Each category folder has a `README.md` with these sections, in this order:

1. **What this category answers.** Three to six lines.
2. **Why it matters now.** The authority and the event behind it, with links.
3. **Items.** A table: ID, file, data source, question.
4. **Where to start.** Which two or three items to run first, depending on which data sources the reader has.
5. **From findings to plan.** How the output becomes decisions: which task in the 90-day plan it feeds, what evidence closes the task, which indicator on the scorecard moves.
6. **What these items cannot tell you.** The blind spots of the category as a whole.
7. **Sources.** Links with retrieval date.

## 6. Mapping

`MAPS TO` ties each item to four things: the task in the whitepaper's 90-day action plan, the indicator on its scorecard, the NIST Cybersecurity Framework 2.0 subcategory and the NSM ICT Security Principles measure. The allowed values are listed in [docs/plan-mapping.md](docs/plan-mapping.md). Map to what the item gives evidence for, not to everything it touches. Two or three IDs per framework is normal.

## 7. Validation status

| Status | Meaning |
| --- | --- |
| `schema-checked` | Every table, column, view, entity, cmdlet and parameter was checked against the vendor documentation on the stated date. The item has not been run against live data by the maintainers. |
| `static-checked` | PowerShell only. The script parses without errors and passes PSScriptAnalyzer with no errors or warnings. It has not been run against a production system by the maintainers. |
| `run-verified` | A maintainer ran the item against a real environment on the stated date and checked that the output is correct. State the environment type (lab, production) and never its name. |

Raise the status in the header and in `CHANGELOG.md` when an item has been run and checked. See [docs/validation.md](docs/validation.md) for how to verify an item.

## 8. Checklist before merge

- [ ] Header complete, keys in the standard order.
- [ ] Every schema name confirmed on the cited page, with the retrieval date.
- [ ] Read-only. No customer data. ASCII only.
- [ ] `pwsh ./tools/Test-ToolkitContent.ps1` passes.
- [ ] The category README table lists the item.
- [ ] `pwsh ./tools/New-Catalogue.ps1` has been run and `docs/catalogue.md` is updated.
- [ ] `CHANGELOG.md` has an entry.

## 9. Commits

- One logical change per commit. Imperative subject line under 72 characters.
- No customer names or findings in commit messages.
- Do not rewrite published history.
