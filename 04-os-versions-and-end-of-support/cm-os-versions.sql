-- TITLE       : Operating system versions and builds on Configuration Manager clients, with counts
-- ID          : OSV-CM-01
-- CATEGORY    : 04-os-versions-and-end-of-support
-- QUESTION    : Which operating system versions and builds do our Configuration Manager clients run, and how many of each?
-- DATA SOURCE : Configuration Manager SQL
-- TABLES      : v_R_System, v_GS_OPERATING_SYSTEM, v_GS_WORKSTATION_STATUS
-- PREREQS     : Read access to the site database views (db_datareader or a reporting role). Hardware
--               inventory enabled, with Caption, Version and BuildNumber collected for the Operating
--               System class.
-- AUTHOR      : Spirhed
-- VERSION     : 1.0.0 (2026-12-07)
-- WHY         : You cannot plan the replacement of versions you have not counted. Under Microsoft's Fixed
--               Lifecycle Policy, security updates stop when extended support ends, unless a paid Extended
--               Security Updates (ESU) program covers the product. NIST SP 800-82 Rev. 3 notes that OT
--               components often stay in service for 10 to 15 years or more, so old versions remain long
--               after the vendor has stopped fixing them. This query gives the version distribution that
--               the end-of-support items in this folder build on.
-- HOW TO RUN  : SQL Server Management Studio against the site database (CM_<site code>), or
--               tools/Invoke-CmSqlQuery.ps1 -Path ./04-os-versions-and-end-of-support/cm-os-versions.sql
--               -ServerInstance cm-sql01.example.com -Database CM_P01
-- PARAMETERS  : @ActiveOnly - 1 counts only clients marked active (Active0 = 1), 0 counts all clients.
--               Default 1.
--               @StaleDays  - a hardware inventory scan older than this many days counts as stale.
--               Default 30.
-- HOW TO READ : One row per operating system caption, version, build and service pack. Clients is the
--               number of clients with that combination. StaleInventory is how many of them have no
--               hardware scan, or one older than @StaleDays: their version may have changed since. Version
--               6.1, 6.2 and 6.3 are Windows Server 2008 R2, 2012 and 2012 R2 (or Windows 7, 8 and 8.1),
--               which are all past their last security update date (see reference/windows-lifecycle.csv).
--               Run cm-os-end-of-support.sql for the status of each client.
-- NEXT STEP   : Use the counts to size the replacement work and to agree the scope of the register of
--               unsupported systems. Every caption that is out of support needs an owner and a decision.
--               The result is evidence for the task "Reassess the organisation's cyber risk".
-- MAPS TO     : Plan: reassess-risk, review-dependencies | Scorecard: Ownership and visibility |
--               NIST CSF 2.0: ID.AM-02, ID.AM-08 | NSM: 1.2.4
-- LIMITATIONS : Covers only devices with the Configuration Manager client and a hardware inventory
--               record. Devices without the client (appliances, OT, servers managed by others) are not
--               counted. Version0 and BuildNumber0 follow the documented naming rule (WMI property name
--               followed by 0); if your site does not collect these properties, enable them under client
--               settings, Hardware Inventory, Set Classes. Caption0 is the text Windows reports and can be
--               localised. Active0 reflects client activity as Configuration Manager sees it, not whether
--               the machine still exists.
-- SOURCES     :
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/sample-queries-hardware-inventory-configuration-manager (retrieved 2026-12-07) - v_GS_OPERATING_SYSTEM joined to v_R_System on ResourceID, Caption0, CSDVersion0, v_GS_WORKSTATION_STATUS.LastHWScan, Active0
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/hardware-inventory-views-configuration-manager (retrieved 2026-12-07) - hardware inventory views and the ResourceID join column
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/discovery-views-configuration-manager (retrieved 2026-12-07) - v_R_System discovery view
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/advanced-exercise-2-solution-create-new-report-hardware-inventory-configuration-manager (retrieved 2026-12-07) - Client0 = 1 filter on v_R_System
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/configuration-manager-schema-view-mapping (retrieved 2026-12-07) - view column names are the WMI property names followed by 0
--   - https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-operatingsystem (retrieved 2026-12-07) - Caption, Version, BuildNumber and CSDVersion properties
--   - https://learn.microsoft.com/en-us/windows/win32/sysinfo/operating-system-version (retrieved 2026-12-06) - version numbers 6.1, 6.2 and 6.3
--   - https://learn.microsoft.com/en-us/lifecycle/policies/fixed (retrieved 2026-12-06) - Fixed Lifecycle Policy
--   - https://doi.org/10.6028/NIST.SP.800-82r3 (retrieved 2026-12-06) - NIST SP 800-82 Rev. 3, OT component lifetimes
-- VALIDATION  : schema-checked 2026-12-07

SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED;

DECLARE @ActiveOnly int = 1;   -- 1 = only clients marked active, 0 = all clients
DECLARE @StaleDays  int = 30;  -- a hardware scan older than this many days counts as stale

SELECT
    OS.Caption0                       AS OperatingSystem,
    OS.Version0                       AS Version,
    OS.BuildNumber0                   AS Build,
    OS.CSDVersion0                    AS ServicePack,
    COUNT(DISTINCT SYS.ResourceID)    AS Clients,
    SUM(CASE WHEN WS.LastHWScan IS NULL
              OR WS.LastHWScan < DATEADD(day, -@StaleDays, GETDATE())
             THEN 1 ELSE 0 END)       AS StaleInventory,
    MIN(WS.LastHWScan)                AS OldestHardwareScan,
    MAX(WS.LastHWScan)                AS NewestHardwareScan
FROM v_R_System SYS
INNER JOIN v_GS_OPERATING_SYSTEM OS
    ON OS.ResourceID = SYS.ResourceID
LEFT JOIN v_GS_WORKSTATION_STATUS WS
    ON WS.ResourceID = SYS.ResourceID
WHERE SYS.Client0 = 1
  AND (@ActiveOnly = 0 OR SYS.Active0 = 1)
GROUP BY OS.Caption0, OS.Version0, OS.BuildNumber0, OS.CSDVersion0
ORDER BY TRY_CAST(OS.BuildNumber0 AS int), OS.Caption0;   -- oldest builds first
