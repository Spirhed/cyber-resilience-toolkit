# Instructions for AI coding agents

This file is for AI coding agents that work in this repository, such as Claude Code, GitHub Copilot or Codex. People should read [CONTRIBUTING.md](CONTRIBUTING.md) instead; it contains the same rules in full.

## Rules that are never broken

1. **No AI attribution in commits.** No `Co-Authored-By` trailers, "generated with" lines or similar that name an AI tool, in commit messages, pull request texts or files.
2. **No customer data.** No customer names, customer host names or findings from customer engagements in code, tests, text, examples or commit messages. Use `example.no` and `example.com`, and the documentation address ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24.
3. **Never change rules, deadlines or dates without a source and a date.** A lifecycle date, a retirement date, a limit or a recommendation changes only when you cite the page that says so and the date you read it.
4. **Read-only.** Nothing in this repository may change the systems it examines. A script writes only its own output file.
5. **Never invent schema.** Every table, column, view, CMPivot entity, cmdlet and parameter must be confirmed in the vendor's documentation before it is used, with the page and the retrieval date in the file header. If the documentation does not confirm it, do not use it, and say so under `LIMITATIONS`.
6. **Honest validation status.** Do not raise a status beyond what was done. Reading a file is not testing it. See [docs/validation.md](docs/validation.md).
7. **Do not push or publish.** Commit locally only when asked. A maintainer reviews, pushes and publishes.

## How to work

- Follow [CONTRIBUTING.md](CONTRIBUTING.md): the header standard for queries, the help standard for scripts, the README sections, the item IDs and the mapping rules.
- Use only the plan task IDs, scorecard indicators, NIST subcategories and NSM measures listed in [docs/plan-mapping.md](docs/plan-mapping.md).
- Write ASCII only. Windows PowerShell 5.1 reads files without a byte order mark as ANSI, and other characters break silently.
- Write plain English: short sentences, no marketing language.
- Never reuse an item ID. A retired item keeps its ID in [CHANGELOG.md](CHANGELOG.md).

## Before you finish a change

1. Run `pwsh ./tools/Test-ToolkitContent.ps1` and fix every error and warning.
2. Run `pwsh ./tools/New-Catalogue.ps1` so that [docs/catalogue.md](docs/catalogue.md) matches the files.
3. Add a line to [CHANGELOG.md](CHANGELOG.md).
4. Update the category README if an item was added, removed or renamed.
5. Write the commit message in the imperative, under 72 characters in the subject line, without customer names and without AI attribution.
