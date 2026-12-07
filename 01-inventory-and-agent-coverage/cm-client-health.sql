-- TITLE       : Configuration Manager clients with activity, last hardware inventory and last update scan
-- ID          : INV-CM-01
-- CATEGORY    : 01-inventory-and-agent-coverage
-- QUESTION    : Which machines have a Configuration Manager client, and is each client still reporting?
-- DATA SOURCE : Configuration Manager SQL
-- TABLES      : v_R_System, v_R_System_Valid, v_GS_WORKSTATION_STATUS, v_UpdateScanStatus, v_StateNames
-- PREREQS     : Read access to the site database views (db_datareader or a reporting role), Windows
--               authentication. Hardware inventory and software update scanning turned on for the clients.
-- AUTHOR      : Spirhed
-- VERSION     : 1.0.0 (2026-12-07)
-- WHY         : Configuration Manager is often the plane that installs updates and software on Windows
--               machines. A client that is installed but has not sent inventory or completed an update scan
--               for weeks is not managed in practice, even though the console still counts it. NSM 2.3.1
--               asks for centrally managed practices for security updates; a client that does not scan
--               does not get them. The list is also the Configuration Manager input to INV-PS-02.
-- HOW TO RUN  : SQL Server Management Studio connected to the site database (CM_<site code>). Or run
--               tools/Invoke-CmSqlQuery.ps1 -Path ./01-inventory-and-agent-coverage/cm-client-health.sql
--               -ServerInstance cm-sql01.example.com -Database CM_P01 -OutputFolder ./out
-- PARAMETERS  : None.
-- HOW TO READ : One row per machine with a client, excluding obsolete and decommissioned records.
--               ClientActive is the site's activity flag (1 = active); by default a client is active when
--               it has communicated with the site in the past 7 days. DaysSinceHardwareInventory and
--               DaysSinceUpdateScan count whole days since the last hardware inventory and the last
--               software update scan. LastUpdateScanState is the state name of the last scan. Inactive
--               clients and clients without inventory come first. INV-CM-03 lists only the unhealthy ones.
-- NEXT STEP   : Save the CSV as the Configuration Manager input to INV-PS-02 (-ConfigMgrPath, column
--               MachineName). Hand the unhealthy clients to the Configuration Manager owner through
--               INV-CM-03. The result feeds plan tasks reassess-risk and validate-security.
-- MAPS TO     : Plan: reassess-risk, validate-security | Scorecard: Ownership and visibility |
--               NIST CSF 2.0: ID.AM-01, ID.AM-02 | NSM: 1.2.3, 2.3.1
-- LIMITATIONS : Shows what the site database holds, which is only as fresh as the last client report.
--               MachineName is the NetBIOS name, at most 15 characters; use -MatchOnNetBiosLength in
--               INV-PS-02 when other sources hold longer host names. If the update scan view holds more
--               than one row for a client, the row with the latest scan time is used. Day counts use the
--               SQL Server clock. Machines without a client are in INV-CM-02.
-- SOURCES     :
--   - https://learn.microsoft.com/intune/configmgr/develop/core/understand/sqlviews/discovery-views-configuration-manager (retrieved 2026-12-06) - v_R_System and v_R_System_Valid columns
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/reference/core/clients/manage/sms_r_system-server-wmi-class (retrieved 2026-12-06) - meaning of Active, Client, Client_Type, Obsolete and Decommissioned
--   - https://learn.microsoft.com/intune/configmgr/develop/core/understand/sqlviews/sample-queries-hardware-inventory-configuration-manager#list-clients-with-hardware-inventory-scans-more-than-two-days-old (retrieved 2026-12-06) - v_GS_WORKSTATION_STATUS.LastHWScan joined to v_R_System on ResourceID
--   - https://learn.microsoft.com/intune/configmgr/develop/core/understand/sqlviews/sample-queries-discovery-configuration-manager#joining-resource-software-updates-and-status-views (retrieved 2026-12-06) - v_UpdateScanStatus LastScanTime, LastWUAVersion, LastScanState; v_StateNames TopicType 501
--   - https://learn.microsoft.com/intune/configmgr/core/clients/manage/monitor-clients (retrieved 2026-12-06) - client activity: active when the client communicated in the past 7 days
-- VALIDATION  : schema-checked 2026-12-07

SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED;

SELECT
    sys.Netbios_Name0                           AS MachineName,
    sys.Resource_Domain_OR_Workgr0              AS DomainOrWorkgroup,
    sys.Operating_System_Name_and0              AS OperatingSystem,
    sys.Active0                                 AS ClientActive,
    ws.LastHWScan                               AS LastHardwareInventory,
    DATEDIFF(day, ws.LastHWScan, GETDATE())     AS DaysSinceHardwareInventory,
    uss.LastScanTime                            AS LastUpdateScan,
    DATEDIFF(day, uss.LastScanTime, GETDATE())  AS DaysSinceUpdateScan,
    sn.StateName                                AS LastUpdateScanState,
    uss.LastWUAVersion                          AS WindowsUpdateAgentVersion,
    sys.Client_Type0                            AS ClientType,
    sys.ResourceID                              AS ResourceID
FROM v_R_System AS sys
INNER JOIN v_R_System_Valid AS valid
    ON valid.ResourceID = sys.ResourceID
LEFT JOIN v_GS_WORKSTATION_STATUS AS ws
    ON ws.ResourceID = sys.ResourceID
OUTER APPLY (
    SELECT TOP (1) u.LastScanTime, u.LastScanState, u.LastWUAVersion
    FROM v_UpdateScanStatus AS u
    WHERE u.ResourceID = sys.ResourceID
    ORDER BY u.LastScanTime DESC
) AS uss
LEFT JOIN v_StateNames AS sn
    ON sn.TopicType = 501
   AND sn.StateID = uss.LastScanState
WHERE sys.Client0 = 1
ORDER BY ISNULL(sys.Active0, 0) ASC, ws.LastHWScan ASC, sys.Netbios_Name0 ASC;
