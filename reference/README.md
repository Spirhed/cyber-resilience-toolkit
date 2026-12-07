# Reference data

Dated lists that some items and scripts use: vendor lifecycle dates and port numbers. Each row names its source (`SourceUrl`) and the date it was checked (`VerifiedOn`).

## 1. Files

| File | Content | Rows | Used by | Checked |
| --- | --- | --- | --- | --- |
| [windows-lifecycle.csv](windows-lifecycle.csv) | End of mainstream support, end of extended support or servicing, and ESU availability for Windows Server and Windows client versions | 36 | OSV-PS-01 and OTL-PS-02 read the file. The end-of-support queries in category 04 carry their own dates and cite the same Microsoft lifecycle pages. | 2026-12-06 and 2026-12-07 |
| [sql-server-lifecycle.csv](sql-server-lifecycle.csv) | End of mainstream and extended support, and ESU years, for SQL Server versions | 7 | OSV-ARG-02 and OSV-CM-03 carry their own dates and cite the same Microsoft lifecycle pages | 2026-12-06 |
| [management-ports.csv](management-ports.csv) | Ports used for remote administration and file transfer, with the IANA service name and why each port is listed | 16 | EXP-PS-01, EXP-PS-02 and EXP-PS-03 carry a copy of the list, so they stay self-contained | 2026-12-06 |
| [ot-protocol-ports.csv](ot-protocol-ports.csv) | IANA-registered ports of industrial protocols such as Modbus | 39 | OTL-MDE-03 and OTL-LAW-01 carry the list in the query; OTL-PS-01 and OTL-PS-04 carry a copy | 2026-12-06 |

## 2. Limits

- **Lifecycle dates change.** Microsoft can extend a date or add an ESU year. Check the `SourceUrl` of a row before you plan around it, and update the file when a date changes.
- **The Windows file records one conflict.** For Windows 11 Home and Pro version 26H2, the lifecycle page shows 2028-10-09 and the release health page 2028-10-10. The file uses the lifecycle page and says so in the `Notes` column.
- **A port is not a protocol.** The port lists match on port numbers. Another service on the same port gives a false match, and a protocol on a non-standard port is missed.

## 3. Changing a file

1. Change a value only with its source and the date you read it: update `SourceUrl` and `VerifiedOn` in the same row.
2. If an item carries a copy of the list or the dates inside it, update the item in the same change, and its `VERSION` and `SOURCES`.
3. Run `pwsh ./tools/Test-ToolkitContent.ps1`, and add a line to [CHANGELOG.md](../CHANGELOG.md).
