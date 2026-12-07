-- TITLE       : Configuration baseline compliance state per device, from the Configuration Manager site database
-- ID          : CFG-CM-01
-- CATEGORY    : 07-secure-configuration
-- QUESTION    : Which compliance state does each device report for each deployed configuration baseline?
-- DATA SOURCE : Configuration Manager SQL
-- TABLES      : v_CICurrentComplianceStatus, v_ConfigurationItems, v_CIAssignmentToCI, v_CIAssignment,
--               v_CIAssignmentTargetedMachines, v_LocalizedCIProperties, v_StateNames, v_R_System
-- PREREQS     : Configuration baselines deployed with Configuration Manager compliance settings. A login with
--               read access to the site database views (db_datareader or a reporting role).
-- AUTHOR      : Spirhed
-- VERSION     : 1.0.0 (2026-12-07)
-- WHY         : Many organisations keep their approved client and server hardening as Configuration Manager
--               baselines. A baseline proves nothing until its compliance results are read and acted on. NSM
--               ICT Security Principles 2.3.5 asks to verify that active configurations comply with the
--               approved ones. This query reads that verification out of the site database for every device.
-- HOW TO RUN  : tools/Invoke-CmSqlQuery.ps1 -Path ./07-secure-configuration/cm-configuration-baseline-compliance.sql
--               -ServerInstance cm-sql01.example.com -Database CM_P01, or paste the query into SQL Server
--               Management Studio connected to the site database.
-- PARAMETERS  : @CollectionID - limit the result to baseline deployments that target this collection, for
--                               example 'P0100020'. NULL (default) returns all deployments.
-- HOW TO READ : One row per device, baseline and deployment that targets the device, with the device's
--               compliance state for the baseline. ComplianceStateName is the
--               state name for topic type 401 in v_StateNames, and ComplianceStateId is the number behind it.
--               List the states with: SELECT StateID, StateName FROM v_StateNames WHERE TopicType = 401.
--               Every state other than compliant is a finding to explain.
-- NEXT STEP   : Count the devices that are not compliant per baseline. For each baseline, name the owner and
--               decide whether to remediate the devices or change the baseline. Use the baseline reports in the
--               console for the setting-level detail. Keep the result as evidence for "Establish continuous
--               security validation".
-- MAPS TO     : Plan: validate-security, reduce-exposure | Scorecard: Mitigation latency |
--               NIST CSF 2.0: PR.PS-01 | NSM: 2.3.4, 2.3.5
-- LIMITATIONS : Covers only configuration baselines (configuration item type 2) deployed by Configuration
--               Manager, and only devices that have evaluated them and reported. The result is the current
--               state with no history. It does not show which setting failed: the view that holds setting
--               detail (v_CICurrentSettingsComplianceStatusDetail) has no documented column list, so it is not
--               used. v_LocalizedCIProperties can hold one row per language, so a baseline with names in several
--               languages can appear more than once. The compliance state is kept per device and baseline,
--               not per deployment, so a device that two deployments of the same baseline target appears
--               twice with the same state.
-- SOURCES     :
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/compliance-settings-views-configuration-manager (retrieved 2026-12-07) - views, CIType_ID 2 for baselines, ComplianceState as topic type 401, v_CIAssignmentTargetedMachines lists the devices each deployment targets
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/sample-queries-compliance-settings-configuration-manager (retrieved 2026-12-06) - sample joins and columns
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/advanced-exercise-1-solution-create-new-report-compliance-settings-configuration-manager (retrieved 2026-12-06) - filter on v_ConfigurationItems.CIType_ID
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/status-alert-views-configuration-manager (retrieved 2026-12-06) - v_StateNames
-- VALIDATION  : schema-checked 2026-12-07

SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED;

DECLARE @CollectionID varchar(8) = NULL;   -- limit to deployments that target this collection; NULL = all

SELECT DISTINCT
    sys.Netbios_Name0    AS ComputerName,
    lcp.DisplayName      AS BaselineName,
    sn.StateName         AS ComplianceStateName,
    ccs.ComplianceState  AS ComplianceStateId,
    asg.AssignmentName   AS DeploymentName,
    asg.CollectionID     AS CollectionID
FROM v_CICurrentComplianceStatus AS ccs
    INNER JOIN v_ConfigurationItems AS ci ON ccs.CI_ID = ci.CI_ID
    INNER JOIN v_CIAssignmentToCI AS a2c ON ccs.CI_ID = a2c.CI_ID
    INNER JOIN v_CIAssignment AS asg ON a2c.AssignmentID = asg.AssignmentID
    -- keep only deployments that target the device, not every deployment of the baseline
    INNER JOIN v_CIAssignmentTargetedMachines AS atm ON atm.AssignmentID = asg.AssignmentID
                                                    AND atm.ResourceID = ccs.ResourceID
    INNER JOIN v_LocalizedCIProperties AS lcp ON ccs.CI_ID = lcp.CI_ID
    INNER JOIN v_StateNames AS sn ON ccs.ComplianceState = sn.StateID AND sn.TopicType = 401
    INNER JOIN v_R_System AS sys ON ccs.ResourceID = sys.ResourceID
WHERE ci.CIType_ID = 2
    AND (@CollectionID IS NULL OR asg.CollectionID = @CollectionID)
ORDER BY ComplianceStateName, BaselineName, ComputerName;
