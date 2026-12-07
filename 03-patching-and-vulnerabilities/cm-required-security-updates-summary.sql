-- TITLE       : Required security and critical updates in a collection, by update, with deployment flag
-- ID          : PAT-CM-03
-- CATEGORY    : 03-patching-and-vulnerabilities
-- QUESTION    : Which security and critical updates are required by the most devices in a collection, and is
--               each of them deployed at all?
-- DATA SOURCE : Configuration Manager SQL
-- TABLES      : v_UpdateComplianceStatus, v_FullCollectionMembership, v_UpdateInfo, v_ConfigurationItems,
--               v_CICategories_All, v_LocalizedCategories
-- PREREQS     : Configuration Manager with software updates (software update point) in use. A login with
--               read access to the site database views (db_datareader or a reporting role).
-- AUTHOR      : Spirhed
-- VERSION     : 1.0.0 (2026-12-07)
-- WHY         : An update that many devices need and that is not deployed is a gap in the process, not on the
--               devices. One deployment closes it everywhere. NSM ICT Security Principles 2.3.1 asks for
--               centrally managed practices for security updates, and NIST CSF 2.0 PR.PS-02 asks that
--               software is maintained commensurate with risk. This query turns per-device results into a
--               short list of update decisions.
-- HOW TO RUN  : SQL Server Management Studio against the site database (CM_<site code>), or run
--               tools/Invoke-CmSqlQuery.ps1 -Path ./03-patching-and-vulnerabilities/cm-required-security-updates-summary.sql -ServerInstance <sql server> -Database CM_<site code>
-- PARAMETERS  : @CollectionID - the collection to report on. Default SMS00001 (All Systems).
-- HOW TO READ : One row per required security or critical update. DevicesRequired is the number of devices in
--               the collection that report the update as required (topic 500, state 2). IsDeployed is 1 when
--               the update has been deployed and 0 when it has not. ArticleID is the KB number and BulletinID
--               the security bulletin, where there is one. Findings: rows with IsDeployed 0 (no deployment),
--               and rows with IsDeployed 1 and a high DevicesRequired (deployed, but not installed).
-- NEXT STEP   : For IsDeployed 0, decide: deploy, or record why not (for example superseded by a newer update
--               that is deployed) with an owner. For deployed updates that many devices still require, check
--               deadlines, maintenance windows and restart behaviour, and the scan age in PAT-CM-02. Evidence
--               for the plan task reduce-exposure.
-- MAPS TO     : Plan: reduce-exposure | Scorecard: Mitigation latency | NIST CSF 2.0: PR.PS-02, ID.RA-06 |
--               NSM: 2.3.1
-- LIMITATIONS : IsDeployed says whether the update is deployed anywhere, not to this collection. Superseded
--               and expired flags are not documented columns of these views, so superseded updates are not
--               filtered out. Classification names are matched in English (Security Updates, Critical
--               Updates). Devices on an unsupported operating system show as compliant and are not counted.
--               The counts are only as fresh as each device's last scan (PAT-CM-02).
-- SOURCES     :
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/software-updates-views-configuration-manager (retrieved 2026-12-06) - v_UpdateInfo and its join columns
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/sample-queries-software-updates-configuration-manager (retrieved 2026-12-06) - v_UpdateInfo ArticleID, BulletinID, Title joined to v_UpdateComplianceStatus on CI_ID
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/status-alert-views-configuration-manager (retrieved 2026-12-06) - v_UpdateComplianceStatus columns, Status is a topic 500 state ID
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/compliance-settings-views-configuration-manager (retrieved 2026-12-06) - v_ConfigurationItems IsDeployed, v_CICategories_All, v_LocalizedCategories
--   - https://learn.microsoft.com/intune/configmgr/develop/core/understand/sqlviews/sample-queries-compliance-settings-configuration-manager (retrieved 2026-12-06) - IsDeployed = 1 in a sample
--   - https://learn.microsoft.com/intune/configmgr/core/plan-design/hierarchy/state-messages (retrieved 2026-12-06) - topic 500 states
--   - https://learn.microsoft.com/intune/configmgr/sum/deploy-use/monitor-software-updates (retrieved 2026-12-06) - unsupported operating systems display as compliant
-- VALIDATION  : schema-checked 2026-12-07

SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED;

DECLARE @CollectionID nvarchar(8) = N'SMS00001';  -- collection to report on; SMS00001 is All Systems

SELECT
    ui.ArticleID,
    ui.BulletinID,
    ui.Title,
    COUNT(DISTINCT ucs.ResourceID) AS DevicesRequired,
    ci.IsDeployed,
    ui.CI_ID
FROM v_UpdateComplianceStatus AS ucs
INNER JOIN v_FullCollectionMembership AS fcm
    ON fcm.ResourceID = ucs.ResourceID
   AND fcm.CollectionID = @CollectionID
INNER JOIN v_UpdateInfo AS ui ON ui.CI_ID = ucs.CI_ID
INNER JOIN v_ConfigurationItems AS ci ON ci.CI_ID = ucs.CI_ID
WHERE ucs.Status = 2
  AND EXISTS (
        SELECT 1
        FROM v_CICategories_All AS cat
        INNER JOIN v_LocalizedCategories AS lc ON lc.CategoryInstanceID = cat.CategoryInstanceID
        WHERE cat.CI_ID = ucs.CI_ID
          AND lc.CategoryInstanceName IN (N'Security Updates', N'Critical Updates')
      )
GROUP BY ui.ArticleID, ui.BulletinID, ui.Title, ci.IsDeployed, ui.CI_ID
ORDER BY ci.IsDeployed ASC, DevicesRequired DESC, ui.ArticleID;
