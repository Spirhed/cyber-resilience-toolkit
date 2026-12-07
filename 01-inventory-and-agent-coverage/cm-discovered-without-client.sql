-- TITLE       : Machines that Configuration Manager has discovered but that have no client
-- ID          : INV-CM-02
-- CATEGORY    : 01-inventory-and-agent-coverage
-- QUESTION    : Which machines does Configuration Manager know about but does not manage?
-- DATA SOURCE : Configuration Manager SQL
-- TABLES      : v_R_System, v_R_System_Valid
-- PREREQS     : Read access to the site database views (db_datareader or a reporting role), Windows
--               authentication. At least one discovery method that creates system records.
-- AUTHOR      : Spirhed
-- VERSION     : 1.0.0 (2026-12-07)
-- WHY         : Discovery creates a record for every machine the site learns about, whether or not a client
--               is installed. A record without a client is a machine that Configuration Manager will
--               neither update nor inventory. If it is a real machine, it is a gap in management; if it is
--               an old directory object, it is an error in the register. Both matter for the question
--               "which machines are seen by none": NSM 1.2.3 and NIST CSF 2.0 ID.AM-01 ask for a maintained
--               inventory of the devices in use, and stale records make that inventory wrong.
-- HOW TO RUN  : SQL Server Management Studio connected to the site database (CM_<site code>). Or run
--               tools/Invoke-CmSqlQuery.ps1 -Path ./01-inventory-and-agent-coverage/cm-discovered-without-client.sql
--               -ServerInstance cm-sql01.example.com -Database CM_P01 -OutputFolder ./out
-- PARAMETERS  : None.
-- HOW TO READ : One row per discovered machine without a client, excluding obsolete and decommissioned
--               records. OperatingSystem is what discovery recorded, often from Active Directory, and may be
--               empty. Rows are grouped by operating system so that servers and clients can be handled by
--               their owners. Each row is a finding until someone has decided what it is.
-- NEXT STEP   : Check each name against Active Directory with INV-PS-01: a stale account (old password,
--               old logon) points to a retired machine and goes to the directory owner for clean-up under
--               the normal change process. A live machine goes to the Configuration Manager owner for
--               client installation, or on the exception list with a reason and a date. The result feeds
--               plan task reassess-risk.
-- MAPS TO     : Plan: reassess-risk, validate-security | Scorecard: Ownership and visibility |
--               NIST CSF 2.0: ID.AM-01, ID.AM-08 | NSM: 1.2, 1.2.3
-- LIMITATIONS : The views do not say whether the machine still exists. A machine can lack a client because
--               it runs an operating system the client does not support. Machines that no discovery method
--               has found are not here. MachineName is the NetBIOS name, at most 15 characters.
-- SOURCES     :
--   - https://learn.microsoft.com/intune/configmgr/develop/core/understand/sqlviews/discovery-views-configuration-manager (retrieved 2026-12-06) - v_R_System and v_R_System_Valid columns
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/reference/core/clients/manage/sms_r_system-server-wmi-class (retrieved 2026-12-06) - meaning of Client, Obsolete and Decommissioned
-- VALIDATION  : schema-checked 2026-12-07

SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED;

SELECT
    sys.Netbios_Name0                   AS MachineName,
    sys.Resource_Domain_OR_Workgr0      AS DomainOrWorkgroup,
    sys.Operating_System_Name_and0      AS OperatingSystem,
    sys.Client0                         AS Client,
    sys.ResourceID                      AS ResourceID
FROM v_R_System AS sys
INNER JOIN v_R_System_Valid AS valid
    ON valid.ResourceID = sys.ResourceID
WHERE ISNULL(sys.Client0, 0) = 0
ORDER BY sys.Operating_System_Name_and0 ASC, sys.Netbios_Name0 ASC;
