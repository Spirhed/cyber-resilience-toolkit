-- TITLE       : Software update scan age and last scan state per device in a collection
-- ID          : PAT-CM-02
-- CATEGORY    : 03-patching-and-vulnerabilities
-- QUESTION    : Which devices in a collection have not completed a software update scan recently, or have
--               never reported one, so that their compliance data cannot be trusted?
-- DATA SOURCE : Configuration Manager SQL
-- TABLES      : v_FullCollectionMembership, v_R_System_Valid, v_UpdateScanStatus, v_StateNames
-- PREREQS     : Configuration Manager with software updates (software update point) in use. A login with
--               read access to the site database views (db_datareader or a reporting role).
-- AUTHOR      : Spirhed
-- VERSION     : 1.0.0 (2026-12-07)
-- WHY         : Every compliance number in Configuration Manager rests on the device's last scan. A device
--               that stopped scanning keeps its old state and can look compliant for months. NSM ICT Security
--               Principles 3.1.1 asks for regular vulnerability assessments with automated tools, and NIST CSF
--               2.0 DE.CM-09 asks that computing hardware and software are monitored. This query shows which
--               devices the patch reports are silently wrong about.
-- HOW TO RUN  : SQL Server Management Studio against the site database (CM_<site code>), or run
--               tools/Invoke-CmSqlQuery.ps1 -Path ./03-patching-and-vulnerabilities/cm-update-scan-age.sql -ServerInstance <sql server> -Database CM_<site code>
-- PARAMETERS  : @CollectionID   - the collection to report on. Default SMS00001 (All Systems).
--               @MaxScanAgeDays - a scan older than this many days is a finding. Default 7.
-- HOW TO READ : One row per device in the collection, excluding obsolete and decommissioned records, and more
--               than one if the device reports several update sources. Finding is one of: No scan record (the device has
--               never reported a scan, for example because it has no working client), No scan time, Scan too old,
--               Last scan not complete (the last scan state is not 3, Scan completed), or OK.
--               LastScanStateName is the state name for topic type 501. LastWUAVersion is the Windows Update
--               Agent version the device reported. Every row that is not OK is a finding.
-- NEXT STEP   : Devices without a scan record need a working client or a decision that another tool covers
--               them; compare with ../01-inventory-and-agent-coverage/. Devices with failed or old scans
--               need a client or update source fix (owner and date) before any compliance number is used for
--               them. Count these devices in the denominator of the Mitigation latency indicator as "not
--               measured". Evidence for the plan tasks reduce-exposure and validate-security.
-- MAPS TO     : Plan: reduce-exposure, validate-security | Scorecard: Mitigation latency |
--               NIST CSF 2.0: ID.RA-01, DE.CM-09 | NSM: 2.3.1, 3.1.1
-- LIMITATIONS : Lists only devices that are members of the collection, so devices Configuration Manager has
--               never discovered are not shown. A device can report several update sources; the query then
--               returns one row per source. Whether LastScanTime is UTC or local time is not stated on the
--               view page, so DaysSinceScan can be off by one day. State 0 means the scan state is unknown.
-- SOURCES     :
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/sample-queries-discovery-configuration-manager (retrieved 2026-12-06) - v_UpdateScanStatus LastScanTime, LastWUAVersion, LastScanState joined to v_StateNames with TopicType 501; v_FullCollectionMembership
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/status-alert-views-configuration-manager (retrieved 2026-12-06) - LastScanState is a topic 501 state ID; join columns
--   - https://learn.microsoft.com/intune/configmgr/core/plan-design/hierarchy/state-messages (retrieved 2026-12-06) - topic 501 states: 1 waiting for content, 2 running, 3 completed, 4 pending retry, 5 failed, 6 completed with errors
--   - https://learn.microsoft.com/troubleshoot/mem/configmgr/setup-migrate-backup-recovery/state-messaging-description (retrieved 2026-12-06) - state 0, scan state unknown
--   - https://learn.microsoft.com/intune/configmgr/develop/core/understand/sqlviews/discovery-views-configuration-manager (retrieved 2026-12-07) - v_R_System_Valid lists system resources that are not obsolete or decommissioned
-- VALIDATION  : schema-checked 2026-12-07

SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED;

DECLARE @CollectionID nvarchar(8) = N'SMS00001';  -- collection to report on; SMS00001 is All Systems
DECLARE @MaxScanAgeDays int = 7;                  -- a scan older than this many days is a finding

SELECT
    CASE
        WHEN uss.ResourceID IS NULL THEN N'No scan record'
        WHEN uss.LastScanTime IS NULL THEN N'No scan time'
        WHEN DATEDIFF(day, uss.LastScanTime, GETDATE()) > @MaxScanAgeDays THEN N'Scan too old'
        WHEN uss.LastScanState <> 3 THEN N'Last scan not complete'
        ELSE N'OK'
    END AS Finding,
    fcm.Name AS DeviceName,
    fcm.ResourceID,
    uss.LastScanTime,
    DATEDIFF(day, uss.LastScanTime, GETDATE()) AS DaysSinceScan,
    uss.LastScanState,
    sn.StateName AS LastScanStateName,
    uss.LastWUAVersion
FROM v_FullCollectionMembership AS fcm
INNER JOIN v_R_System_Valid AS valid ON valid.ResourceID = fcm.ResourceID
LEFT JOIN v_UpdateScanStatus AS uss ON uss.ResourceID = fcm.ResourceID
LEFT JOIN v_StateNames AS sn ON sn.TopicType = 501 AND sn.StateID = uss.LastScanState
WHERE fcm.CollectionID = @CollectionID
ORDER BY
    CASE
        WHEN uss.ResourceID IS NULL THEN 0
        WHEN uss.LastScanTime IS NULL THEN 1
        WHEN DATEDIFF(day, uss.LastScanTime, GETDATE()) > @MaxScanAgeDays THEN 2
        WHEN uss.LastScanState <> 3 THEN 3
        ELSE 4
    END,
    DaysSinceScan DESC,
    DeviceName;
