-- TITLE       : Configuration Manager clients that are inactive or have stale inventory or update scans
-- ID          : INV-CM-03
-- CATEGORY    : 01-inventory-and-agent-coverage
-- QUESTION    : Which Configuration Manager clients have stopped reporting, and what is the first sign of it?
-- DATA SOURCE : Configuration Manager SQL
-- TABLES      : v_R_System, v_R_System_Valid, v_GS_WORKSTATION_STATUS, v_UpdateScanStatus, v_StateNames
-- PREREQS     : Read access to the site database views (db_datareader or a reporting role), Windows
--               authentication. Hardware inventory and software update scanning turned on for the clients.
-- AUTHOR      : Spirhed
-- VERSION     : 1.0.0 (2026-12-07)
-- WHY         : This is the worklist part of INV-CM-01. A client that is inactive, or that has not sent
--               hardware inventory or finished an update scan within the limit, is a machine where updates
--               and software deployment no longer work, while reports still count it as managed. NSM 2.3.1
--               asks for centrally managed practices for security updates, and NSM 3.2.5 for verifying that
--               monitoring works as intended.
-- HOW TO RUN  : SQL Server Management Studio connected to the site database (CM_<site code>). Or run
--               tools/Invoke-CmSqlQuery.ps1 -Path ./01-inventory-and-agent-coverage/cm-inactive-clients.sql
--               -ServerInstance cm-sql01.example.com -Database CM_P01 -OutputFolder ./out
-- PARAMETERS  : @StaleDays - hardware inventory or update scan older than this many days counts as stale
--               (default 14).
-- HOW TO READ : One row per client that fails at least one check. Reason gives the first check that fails,
--               in this order: client not active, no hardware inventory, hardware inventory stale, no
--               update scan, update scan stale. The other columns show every signal, so a client can be
--               stale on several counts. Clients with the oldest hardware inventory come first. Every row is
--               a finding.
-- NEXT STEP   : The Configuration Manager owner sorts the list into three groups within two weeks: repair the
--               client, confirm the machine is retired and clean up its records under the normal change
--               process, or record why the machine is offline. Re-run monthly and keep the results as
--               evidence for plan tasks validate-security and modernise-operations.
-- MAPS TO     : Plan: validate-security, modernise-operations | Scorecard: Ownership and visibility |
--               NIST CSF 2.0: DE.CM-09, PR.PS-02 | NSM: 2.3.1, 3.2.5
-- LIMITATIONS : Machines that are switched off for a long time on purpose (spares, seasonal systems) appear
--               as stale. If the update scan view holds more than one row for a client, the row with the
--               latest scan time is used. A client that reports normally but fails to install updates is not caught here;
--               see category 03. Day limits use the SQL Server clock.
-- SOURCES     :
--   - https://learn.microsoft.com/intune/configmgr/develop/core/understand/sqlviews/discovery-views-configuration-manager (retrieved 2026-12-06) - v_R_System and v_R_System_Valid columns
--   - https://learn.microsoft.com/intune/configmgr/develop/core/understand/sqlviews/sample-queries-hardware-inventory-configuration-manager#list-clients-with-hardware-inventory-scans-more-than-two-days-old (retrieved 2026-12-06) - v_GS_WORKSTATION_STATUS.LastHWScan, Active0, DATEADD pattern
--   - https://learn.microsoft.com/intune/configmgr/develop/core/understand/sqlviews/sample-queries-discovery-configuration-manager#joining-resource-software-updates-and-status-views (retrieved 2026-12-06) - v_UpdateScanStatus LastScanTime, LastScanState; v_StateNames TopicType 501
--   - https://learn.microsoft.com/intune/configmgr/core/clients/manage/monitor-clients (retrieved 2026-12-06) - client activity and client status
-- VALIDATION  : schema-checked 2026-12-07

SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED;

DECLARE @StaleDays int = 14;   -- inventory or update scan older than this many days counts as stale

SELECT
    sys.Netbios_Name0                           AS MachineName,
    CASE
        WHEN ISNULL(sys.Active0, 0) = 0 THEN 'Client not active'
        WHEN ws.LastHWScan IS NULL THEN 'No hardware inventory'
        WHEN ws.LastHWScan < DATEADD(day, -@StaleDays, GETDATE()) THEN 'Hardware inventory stale'
        WHEN uss.LastScanTime IS NULL THEN 'No update scan'
        ELSE 'Update scan stale'
    END                                         AS Reason,
    sys.Active0                                 AS ClientActive,
    ws.LastHWScan                               AS LastHardwareInventory,
    DATEDIFF(day, ws.LastHWScan, GETDATE())     AS DaysSinceHardwareInventory,
    uss.LastScanTime                            AS LastUpdateScan,
    DATEDIFF(day, uss.LastScanTime, GETDATE())  AS DaysSinceUpdateScan,
    sn.StateName                                AS LastUpdateScanState,
    sys.Operating_System_Name_and0              AS OperatingSystem,
    sys.Resource_Domain_OR_Workgr0              AS DomainOrWorkgroup,
    sys.ResourceID                              AS ResourceID
FROM v_R_System AS sys
INNER JOIN v_R_System_Valid AS valid
    ON valid.ResourceID = sys.ResourceID
LEFT JOIN v_GS_WORKSTATION_STATUS AS ws
    ON ws.ResourceID = sys.ResourceID
OUTER APPLY (
    SELECT TOP (1) u.LastScanTime, u.LastScanState
    FROM v_UpdateScanStatus AS u
    WHERE u.ResourceID = sys.ResourceID
    ORDER BY u.LastScanTime DESC
) AS uss
LEFT JOIN v_StateNames AS sn
    ON sn.TopicType = 501
   AND sn.StateID = uss.LastScanState
WHERE sys.Client0 = 1
  AND (   ISNULL(sys.Active0, 0) = 0
       OR ws.LastHWScan IS NULL
       OR ws.LastHWScan < DATEADD(day, -@StaleDays, GETDATE())
       OR uss.LastScanTime IS NULL
       OR uss.LastScanTime < DATEADD(day, -@StaleDays, GETDATE()))
ORDER BY ws.LastHWScan ASC, uss.LastScanTime ASC, sys.Netbios_Name0 ASC;
