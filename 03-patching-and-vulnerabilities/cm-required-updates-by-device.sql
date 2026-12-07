-- TITLE       : Required software updates per device in a collection, with the security and critical share
-- ID          : PAT-CM-01
-- CATEGORY    : 03-patching-and-vulnerabilities
-- QUESTION    : How many updates does each device in a collection still need, how many of them are security
--               or critical updates, and when did the device last scan?
-- DATA SOURCE : Configuration Manager SQL
-- TABLES      : v_FullCollectionMembership, v_R_System_Valid, v_UpdateComplianceStatus,
--               v_CICategories_All, v_LocalizedCategories, v_UpdateScanStatus
-- PREREQS     : Configuration Manager with software updates (software update point) in use. A login with
--               read access to the site database views (db_datareader or a reporting role).
-- AUTHOR      : Spirhed
-- VERSION     : 1.0.0 (2026-12-07)
-- WHY         : Configuration Manager knows, per device, which updates the device itself reported as
--               required at its last scan. That is the most direct list of open work for the devices it
--               manages. NSM ICT Security Principles 2.3.1 asks for centrally managed practices for security
--               updates, and NIST CSF 2.0 ID.RA-01 asks that vulnerabilities are identified and recorded.
--               Splitting out security and critical updates shows where the risk is.
-- HOW TO RUN  : SQL Server Management Studio against the site database (CM_<site code>), or run
--               tools/Invoke-CmSqlQuery.ps1 -Path ./03-patching-and-vulnerabilities/cm-required-updates-by-device.sql -ServerInstance <sql server> -Database CM_<site code>
-- PARAMETERS  : @CollectionID - the collection to report on. Default SMS00001 (All Systems). Use a smaller
--               collection, for example servers only, to keep the result readable.
-- HOW TO READ : One row per device in the collection, excluding obsolete and decommissioned records.
--               RequiredUpdates is the number of updates in state
--               "required" (state message topic 500, state 2). RequiredSecurityOrCritical counts those in the
--               Security Updates or Critical Updates classification. LastScanTime and DaysSinceScan show how
--               fresh the data is. A device with no LastScanTime has never reported a scan and its zero is
--               not a real zero. Findings: RequiredSecurityOrCritical above zero, and old or missing scans.
-- NEXT STEP   : Check that every device with required security or critical updates is in a deployment that
--               will install them, and give the device an owner and a date. Devices with old or missing scans
--               go to PAT-CM-02 first: their numbers cannot be trusted. Record exceptions with an interim
--               control and a date. Evidence for the plan task reduce-exposure.
-- MAPS TO     : Plan: reduce-exposure | Scorecard: Mitigation latency | NIST CSF 2.0: ID.RA-01, PR.PS-02 |
--               NSM: 2.3.1
-- LIMITATIONS : Counts only updates in the classifications and products that the site synchronises; a
--               product that is not synchronised is never reported as required. Devices on an unsupported
--               operating system show as compliant because no updates apply to them: check them in
--               ../04-os-versions-and-end-of-support/. Release dates, superseded and expired flags are not
--               documented columns of these views, so the query cannot age the updates or leave out
--               superseded ones. Classification names are matched in English (Security Updates, Critical
--               Updates). Whether LastScanTime is UTC or local time is not stated on the view page, so
--               DaysSinceScan can be off by one day.
-- SOURCES     :
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/status-alert-views-configuration-manager (retrieved 2026-12-06) - v_UpdateComplianceStatus columns, Status is a topic 500 state ID
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/sample-queries-software-updates-configuration-manager (retrieved 2026-12-06) - sample queries on v_UpdateComplianceStatus
--   - https://learn.microsoft.com/intune/configmgr/core/plan-design/hierarchy/state-messages (retrieved 2026-12-06) - topic 500 states: 1 not required, 2 required, 3 installed
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/compliance-settings-views-configuration-manager (retrieved 2026-12-06) - v_CICategories_All and v_LocalizedCategories
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/sample-queries-discovery-configuration-manager (retrieved 2026-12-06) - v_FullCollectionMembership and v_UpdateScanStatus columns in samples
--   - https://learn.microsoft.com/intune/configmgr/develop/core/understand/sqlviews/discovery-views-configuration-manager (retrieved 2026-12-07) - v_R_System_Valid lists system resources that are not obsolete or decommissioned
--   - https://learn.microsoft.com/intune/configmgr/sum/get-started/configure-classifications-and-products (retrieved 2026-12-06) - classification names
--   - https://learn.microsoft.com/intune/configmgr/sum/deploy-use/monitor-software-updates (retrieved 2026-12-06) - unsupported operating systems display as compliant
-- VALIDATION  : schema-checked 2026-12-07

SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED;

DECLARE @CollectionID nvarchar(8) = N'SMS00001';  -- collection to report on; SMS00001 is All Systems

SELECT
    fcm.Name AS DeviceName,
    fcm.ResourceID,
    ISNULL(req.RequiredUpdates, 0) AS RequiredUpdates,
    ISNULL(req.RequiredSecurityOrCritical, 0) AS RequiredSecurityOrCritical,
    scan.LastScanTime,
    DATEDIFF(day, scan.LastScanTime, GETDATE()) AS DaysSinceScan
FROM v_FullCollectionMembership AS fcm
INNER JOIN v_R_System_Valid AS valid ON valid.ResourceID = fcm.ResourceID
LEFT JOIN (
    SELECT
        r.ResourceID,
        COUNT(*) AS RequiredUpdates,
        SUM(r.IsSecurityOrCritical) AS RequiredSecurityOrCritical
    FROM (
        SELECT
            ucs.ResourceID,
            CASE WHEN EXISTS (
                SELECT 1
                FROM v_CICategories_All AS cat
                INNER JOIN v_LocalizedCategories AS lc ON lc.CategoryInstanceID = cat.CategoryInstanceID
                WHERE cat.CI_ID = ucs.CI_ID
                  AND lc.CategoryInstanceName IN (N'Security Updates', N'Critical Updates')
            ) THEN 1 ELSE 0 END AS IsSecurityOrCritical
        FROM v_UpdateComplianceStatus AS ucs
        WHERE ucs.Status = 2
    ) AS r
    GROUP BY r.ResourceID
) AS req ON req.ResourceID = fcm.ResourceID
LEFT JOIN (
    SELECT ResourceID, MAX(LastScanTime) AS LastScanTime
    FROM v_UpdateScanStatus
    GROUP BY ResourceID
) AS scan ON scan.ResourceID = fcm.ResourceID
WHERE fcm.CollectionID = @CollectionID
ORDER BY RequiredSecurityOrCritical DESC, RequiredUpdates DESC, DeviceName;
