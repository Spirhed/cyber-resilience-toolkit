-- TITLE       : SQL Server installations on Configuration Manager clients, by end-of-support status
-- ID          : OSV-CM-03
-- CATEGORY    : 04-os-versions-and-end-of-support
-- QUESTION    : Which Configuration Manager clients have a SQL Server version installed that is out of support or will be within 12 or 24 months?
-- DATA SOURCE : Configuration Manager SQL
-- TABLES      : v_Add_Remove_Programs, v_R_System
-- PREREQS     : Read access to the site database views (db_datareader or a reporting role). Hardware
--               inventory enabled with the default Add Remove Programs classes.
-- AUTHOR      : Spirhed
-- VERSION     : 1.0.0 (2026-12-07)
-- WHY         : Databases often outlive the servers they were built on. Extended support for SQL Server 2016
--               ended on 2026-07-14, and the paid Extended Security Updates (ESU) for SQL Server 2014 end on
--               2027-07-12. Microsoft describes ESU as a last-resort bridge, not a long-term solution. This
--               query finds SQL Server installations on every managed client, including those that no
--               database team has registered.
-- HOW TO RUN  : SQL Server Management Studio against the site database (CM_<site code>), or
--               tools/Invoke-CmSqlQuery.ps1 -Path ./04-os-versions-and-end-of-support/cm-sql-server-end-of-support.sql
--               -ServerInstance cm-sql01.example.com -Database CM_P01
-- PARAMETERS  : @ActiveOnly       - 1 includes only clients marked active, 0 includes all. Default 1.
--               @HorizonShortDays - the first planning horizon in days. Default 365.
--               @HorizonLongDays  - the second planning horizon in days. Default 730.
-- HOW TO READ : One row per client and SQL Server entry in Programs and Features. The entry name has the
--               form Microsoft SQL Server <year> (<bits>), for example Microsoft SQL Server 2017 (64-bit).
--               LifecycleProduct is the year in that name. SecurityUpdatesEnd is the last day of security
--               updates without ESU. LastEsuDate is the end of the last ESU year Microsoft lists, empty when
--               there is none. Status is Unsupported, EndsWithin12Months, EndsWithin24Months or Supported
--               from SecurityUpdatesEnd. DaysLeft is negative when the date has passed.
-- NEXT STEP   : For each Unsupported or EndsWithin12Months installation, find the instances and the
--               databases, name the owner and the applications that depend on them, and decide: upgrade,
--               migrate, or ESU as a bridge with an end date. The result is evidence for the tasks "Reassess
--               the organisation's cyber risk" and "Review supply chains, firmware and critical
--               infrastructure".
-- MAPS TO     : Plan: reassess-risk, review-dependencies | Scorecard: Ownership and visibility |
--               NIST CSF 2.0: ID.AM-02, ID.AM-08, PR.PS-02 | NSM: 1.2.4, 2.3.1
-- LIMITATIONS : The entry shows that SQL Server components are installed, not that a database engine
--               instance runs: shared features alone can create it. It does not show the instance names, the
--               edition or the patch level. SQL Server 2008 R2 and older, and entries with other names, are
--               not matched. Covers only clients with a hardware inventory record. The dates are copied from
--               Microsoft lifecycle pages read on 2026-12-06 and kept in reference/sql-server-lifecycle.csv;
--               check them before you act.
-- SOURCES     :
--   - https://learn.microsoft.com/en-us/microsoft-365-apps/best-practices/right-sizing-initial-deployment (retrieved 2026-12-07) - v_Add_Remove_Programs with ResourceID and DisplayName0 in a Configuration Manager query
--   - https://learn.microsoft.com/en-us/sql/sql-server/install/uninstall-an-existing-instance-of-sql-server-setup (retrieved 2026-12-07) - Programs and Features entry name Microsoft SQL Server (Version) (Bit)
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/discovery-views-configuration-manager (retrieved 2026-12-07) - v_R_System discovery view
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/advanced-exercise-2-solution-create-new-report-hardware-inventory-configuration-manager (retrieved 2026-12-07) - Netbios_Name0 and the Client0 = 1 filter
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/sample-queries-hardware-inventory-configuration-manager (retrieved 2026-12-07) - Active0 filter on v_R_System
--   - https://learn.microsoft.com/en-us/lifecycle/faq/extended-security-updates (retrieved 2026-12-06) - ESU as a last-resort bridge
--   - https://learn.microsoft.com/en-us/lifecycle/products/microsoft-sql-server-2012 (retrieved 2026-12-06) - end dates and ESU
--   - https://learn.microsoft.com/en-us/lifecycle/products/sql-server-2014 (retrieved 2026-12-06) - end dates and ESU
--   - https://learn.microsoft.com/en-us/lifecycle/products/sql-server-2016 (retrieved 2026-12-06) - end dates and ESU
--   - https://learn.microsoft.com/en-us/lifecycle/products/sql-server-2017 (retrieved 2026-12-06) - end dates
--   - https://learn.microsoft.com/en-us/lifecycle/products/sql-server-2019 (retrieved 2026-12-06) - end dates
--   - https://learn.microsoft.com/en-us/lifecycle/products/sql-server-2022 (retrieved 2026-12-06) - end dates
--   - https://learn.microsoft.com/en-us/lifecycle/products/sql-server-2025 (retrieved 2026-12-06) - end dates
-- VALIDATION  : schema-checked 2026-12-07

SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED;

DECLARE @ActiveOnly       int = 1;    -- 1 = only clients marked active, 0 = all clients
DECLARE @HorizonShortDays int = 365;  -- the first planning horizon in days
DECLARE @HorizonLongDays  int = 730;  -- the second planning horizon in days

WITH Lifecycle AS (
    -- Copied from reference/sql-server-lifecycle.csv. SecurityUpdatesEnd is the last day of updates without ESU.
    SELECT v.Product,
           CAST(v.SecurityUpdatesEnd AS date) AS SecurityUpdatesEnd,
           CAST(v.LastEsuDate AS date)        AS LastEsuDate
    FROM (VALUES
        ('SQL Server 2012', '2022-07-12', '2025-07-08'),
        ('SQL Server 2014', '2024-07-09', '2027-07-12'),
        ('SQL Server 2016', '2026-07-14', '2029-07-17'),
        ('SQL Server 2017', '2027-10-12', NULL),
        ('SQL Server 2019', '2030-01-08', NULL),
        ('SQL Server 2022', '2033-01-11', NULL),
        ('SQL Server 2025', '2036-01-06', NULL)
    ) AS v (Product, SecurityUpdatesEnd, LastEsuDate)
),
Installs AS (
    SELECT DISTINCT
        ARP.ResourceID,
        ARP.DisplayName0 AS ProgramName,
        'SQL Server ' + SUBSTRING(ARP.DisplayName0, 22, 4) AS LifecycleProduct
    FROM v_Add_Remove_Programs ARP
    WHERE ARP.DisplayName0 LIKE 'Microsoft SQL Server 20[0-9][0-9] ([0-9][0-9]-bit)%'
)
SELECT
    CASE
        WHEN L.SecurityUpdatesEnd IS NULL THEN 4
        WHEN L.SecurityUpdatesEnd < CAST(GETDATE() AS date) THEN 1
        WHEN L.SecurityUpdatesEnd < DATEADD(day, @HorizonShortDays, CAST(GETDATE() AS date)) THEN 2
        WHEN L.SecurityUpdatesEnd < DATEADD(day, @HorizonLongDays, CAST(GETDATE() AS date)) THEN 3
        ELSE 5
    END AS Priority,
    CASE
        WHEN L.SecurityUpdatesEnd IS NULL THEN 'NotInReference'
        WHEN L.SecurityUpdatesEnd < CAST(GETDATE() AS date) THEN 'Unsupported'
        WHEN L.SecurityUpdatesEnd < DATEADD(day, @HorizonShortDays, CAST(GETDATE() AS date)) THEN 'EndsWithin12Months'
        WHEN L.SecurityUpdatesEnd < DATEADD(day, @HorizonLongDays, CAST(GETDATE() AS date)) THEN 'EndsWithin24Months'
        ELSE 'Supported'
    END AS Status,
    SYS.Netbios_Name0 AS ComputerName,
    I.LifecycleProduct,
    I.ProgramName,
    L.SecurityUpdatesEnd,
    L.LastEsuDate,
    DATEDIFF(day, CAST(GETDATE() AS date), L.SecurityUpdatesEnd) AS DaysLeft,
    SYS.ResourceID
FROM Installs I
INNER JOIN v_R_System SYS
    ON SYS.ResourceID = I.ResourceID
LEFT JOIN Lifecycle L
    ON L.Product = I.LifecycleProduct
WHERE SYS.Client0 = 1
  AND (@ActiveOnly = 0 OR SYS.Active0 = 1)
ORDER BY Priority, DaysLeft, ComputerName;
