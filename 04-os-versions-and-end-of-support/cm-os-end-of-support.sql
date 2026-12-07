-- TITLE       : Configuration Manager clients by Windows end-of-support status, from caption, version and build
-- ID          : OSV-CM-02
-- CATEGORY    : 04-os-versions-and-end-of-support
-- QUESTION    : Which Configuration Manager clients run a Windows version that is out of support or will be within 12 or 24 months, and when do security updates end?
-- DATA SOURCE : Configuration Manager SQL
-- TABLES      : v_R_System, v_GS_OPERATING_SYSTEM, v_GS_WORKSTATION_STATUS
-- PREREQS     : Read access to the site database views (db_datareader or a reporting role). Hardware
--               inventory enabled, with Caption, Version and BuildNumber collected for the Operating
--               System class.
-- AUTHOR      : Spirhed
-- VERSION     : 1.0.0 (2026-12-07)
-- WHY         : Under Microsoft's Fixed Lifecycle Policy security updates stop at the end of extended
--               support, and under the Modern Lifecycle Policy each Windows 10 and 11 version has its own
--               end date. Microsoft describes Extended Security Updates (ESU) as a last-resort paid bridge,
--               not a long-term solution. NIST SP 800-82 Rev. 3 notes that OT systems may run unsupported
--               operating systems for years. Each unsupported system needs isolation, compensating controls
--               and a replacement date with a budget owner.
-- HOW TO RUN  : SQL Server Management Studio against the site database (CM_<site code>), or
--               tools/Invoke-CmSqlQuery.ps1 -Path ./04-os-versions-and-end-of-support/cm-os-end-of-support.sql
--               -ServerInstance cm-sql01.example.com -Database CM_P01
-- PARAMETERS  : @ActiveOnly       - 1 includes only clients marked active, 0 includes all. Default 1.
--               @HorizonShortDays - the first planning horizon in days. Default 365.
--               @HorizonLongDays  - the second planning horizon in days. Default 730.
-- HOW TO READ : One row per client. LifecycleProduct and ServicingVersion are derived from the version
--               (6.1, 6.2, 6.3), the build number and words in the caption: the product name (Windows
--               Server with the release year, Windows 7, 8, 8.1, 10 or 11) and the edition (LTSC, LTSB,
--               IoT, Home, Pro, SE, Enterprise, Education). Pro Education and Pro for Workstations belong
--               to Home and Pro. SecurityUpdatesEnd is the last day of security updates without ESU.
--               LastEsuDate is the end of the last ESU year Microsoft lists for the product, empty when there
--               is none. ESU can be limited to some editions or channels: see Notes in the reference file.
--               Status is Unsupported, EndsWithin12Months, EndsWithin24Months or Supported from
--               SecurityUpdatesEnd, and NotInReference when the client does not match the lookup. DaysLeft
--               is negative when the date has passed. LastHWScan shows how fresh the data is.
-- NEXT STEP   : Put Unsupported and EndsWithin12Months clients in the register of unsupported systems with
--               an owner, isolation, compensating controls, a replacement date and a budget owner. Use ESU
--               only as a dated bridge. Check NotInReference rows by hand. The result is evidence for the
--               tasks "Reassess the organisation's cyber risk" and "Review supply chains, firmware and
--               critical infrastructure".
-- MAPS TO     : Plan: reassess-risk, review-dependencies | Scorecard: Ownership and visibility |
--               NIST CSF 2.0: ID.AM-08, PR.PS-02, PR.PS-03 | NSM: 1.2.4, 2.3.1
-- LIMITATIONS : Covers only clients with a hardware inventory record. Caption0 can be localised, and the
--               matching relies on the English words listed above. Windows 10 releases other than
--               21H2, 22H2 and the LTSC/LTSB editions, other Windows 11 builds, IoT editions outside LTSC,
--               Windows Server Annual Channel releases, server products whose caption does not name a
--               Windows Server release, other editions and non-Windows clients show as NotInReference.
--               Version0 and BuildNumber0 follow the documented naming rule (WMI property name followed
--               by 0). The dates are copied from Microsoft lifecycle pages read on 2026-12-06 and
--               2026-12-07 and kept in reference/windows-lifecycle.csv; check them before you act. ESU
--               enrolment is not visible.
-- SOURCES     :
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/sample-queries-hardware-inventory-configuration-manager (retrieved 2026-12-07) - v_GS_OPERATING_SYSTEM joined to v_R_System on ResourceID, Caption0, v_GS_WORKSTATION_STATUS.LastHWScan, Active0
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/discovery-views-configuration-manager (retrieved 2026-12-07) - v_R_System discovery view
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/sqlviews/advanced-exercise-2-solution-create-new-report-hardware-inventory-configuration-manager (retrieved 2026-12-07) - Netbios_Name0 and the Client0 = 1 filter
--   - https://learn.microsoft.com/en-us/intune/configmgr/develop/core/understand/configuration-manager-schema-view-mapping (retrieved 2026-12-07) - view column names are the WMI property names followed by 0
--   - https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-operatingsystem (retrieved 2026-12-07) - Caption, Version and BuildNumber, Caption can be localised
--   - https://learn.microsoft.com/en-us/windows/win32/sysinfo/operating-system-version (retrieved 2026-12-06) - version numbers 6.1, 6.2 and 6.3
--   - https://learn.microsoft.com/en-us/windows/release-health/supported-versions-windows-client (retrieved 2026-12-06) - Windows 10 and 11 builds per version and LTSC edition
--   - https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information (retrieved 2026-12-07) - Windows 11 version 21H2 is OS build 22000
--   - https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info (retrieved 2026-12-06) - Windows Server builds per version
--   - https://learn.microsoft.com/en-us/lifecycle/faq/extended-security-updates (retrieved 2026-12-06) - ESU as a last-resort bridge and ESU end dates
--   - https://doi.org/10.6028/NIST.SP.800-82r3 (retrieved 2026-12-06) - NIST SP 800-82 Rev. 3, unsupported operating systems in OT
--   - https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2008-r2 (retrieved 2026-12-06) - end dates and ESU
--   - https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2012 (retrieved 2026-12-06) - end dates and ESU
--   - https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2012-r2 (retrieved 2026-12-06) - end dates and ESU
--   - https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2016 (retrieved 2026-12-06) - end dates and ESU
--   - https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2019 (retrieved 2026-12-06) - end dates
--   - https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2022 (retrieved 2026-12-06) - end dates
--   - https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2025 (retrieved 2026-12-06) - end dates
--   - https://learn.microsoft.com/en-us/lifecycle/products/windows-7 (retrieved 2026-12-07) - end dates and ESU
--   - https://learn.microsoft.com/en-us/lifecycle/products/windows-8 (retrieved 2026-12-07) - end date
--   - https://learn.microsoft.com/en-us/lifecycle/products/windows-81 (retrieved 2026-12-07) - end dates
--   - https://learn.microsoft.com/en-us/lifecycle/products/windows-11-home-and-pro (retrieved 2026-12-06) - version end dates
--   - https://learn.microsoft.com/en-us/lifecycle/products/windows-11-enterprise-and-education (retrieved 2026-12-06) - version end dates
--   - https://learn.microsoft.com/en-us/lifecycle/products/windows-11-enterprise-ltsc-2024 (retrieved 2026-12-06) - end date
--   - https://learn.microsoft.com/en-us/lifecycle/products/windows-11-iot-enterprise-ltsc-2024 (retrieved 2026-12-06) - end dates
--   - https://learn.microsoft.com/en-us/lifecycle/products/windows-10-home-and-pro (retrieved 2026-12-06) - version end dates
--   - https://learn.microsoft.com/en-us/lifecycle/products/windows-10-enterprise-and-education (retrieved 2026-12-06) - version end dates
--   - https://learn.microsoft.com/en-us/lifecycle/products/windows-10-enterprise-ltsc-2021 (retrieved 2026-12-06) - end date and ESU
--   - https://learn.microsoft.com/en-us/lifecycle/products/windows-10-iot-enterprise-ltsc-2021 (retrieved 2026-12-06) - end dates
--   - https://learn.microsoft.com/en-us/lifecycle/products/windows-10-enterprise-ltsc-2019 (retrieved 2026-12-06) - end dates
--   - https://learn.microsoft.com/en-us/lifecycle/products/windows-10-iot-enterprise-ltsc-2019 (retrieved 2026-12-06) - end dates
--   - https://learn.microsoft.com/en-us/lifecycle/products/windows-10-2016-ltsb (retrieved 2026-12-06) - end dates and ESU
--   - https://learn.microsoft.com/en-us/lifecycle/products/windows-10-iot-enterprise-ltsb-2016 (retrieved 2026-12-06) - end dates
-- VALIDATION  : schema-checked 2026-12-07

SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED;

DECLARE @ActiveOnly       int = 1;    -- 1 = only clients marked active, 0 = all clients
DECLARE @HorizonShortDays int = 365;  -- the first planning horizon in days
DECLARE @HorizonLongDays  int = 730;  -- the second planning horizon in days

WITH Lifecycle AS (
    -- Copied from reference/windows-lifecycle.csv. SecurityUpdatesEnd is the last day of updates without ESU.
    SELECT v.Product, v.ServicingVersion,
           CAST(v.SecurityUpdatesEnd AS date) AS SecurityUpdatesEnd,
           CAST(v.LastEsuDate AS date)        AS LastEsuDate
    FROM (VALUES
        ('Windows Server 2008 R2',              '',     '2020-01-14', '2024-01-09'),
        ('Windows Server 2012',                 '',     '2023-10-10', '2026-10-13'),
        ('Windows Server 2012 R2',              '',     '2023-10-10', '2026-10-13'),
        ('Windows Server 2016',                 '',     '2027-01-12', '2030-01-08'),
        ('Windows Server 2019',                 '',     '2029-01-09', NULL),
        ('Windows Server 2022',                 '',     '2031-10-14', NULL),
        ('Windows Server 2025',                 '',     '2034-11-14', NULL),
        ('Windows 7',                           '',     '2020-01-14', '2023-01-10'),
        ('Windows 8',                           '',     '2016-01-12', NULL),
        ('Windows 8.1',                         '',     '2023-01-10', NULL),
        ('Windows 11 Home and Pro',             '26H2', '2028-10-09', NULL),
        ('Windows 11 Home and Pro',             '26H1', '2028-03-14', NULL),
        ('Windows 11 Home and Pro',             '25H2', '2027-10-12', NULL),
        ('Windows 11 Home and Pro',             '24H2', '2026-10-13', NULL),
        ('Windows 11 Home and Pro',             '23H2', '2025-11-11', NULL),
        ('Windows 11 Home and Pro',             '22H2', '2024-10-08', NULL),
        ('Windows 11 Home and Pro',             '21H2', '2023-10-10', NULL),
        ('Windows 11 Enterprise and Education', '26H2', '2029-10-09', NULL),
        ('Windows 11 Enterprise and Education', '26H1', '2029-03-13', NULL),
        ('Windows 11 Enterprise and Education', '25H2', '2028-10-10', NULL),
        ('Windows 11 Enterprise and Education', '24H2', '2027-10-12', NULL),
        ('Windows 11 Enterprise and Education', '23H2', '2026-11-10', NULL),
        ('Windows 11 Enterprise and Education', '22H2', '2025-10-14', NULL),
        ('Windows 11 Enterprise and Education', '21H2', '2024-10-08', NULL),
        ('Windows 11 Enterprise LTSC 2024',     '',     '2029-10-09', NULL),
        ('Windows 11 IoT Enterprise LTSC 2024', '',     '2034-10-10', NULL),
        ('Windows 10 Home and Pro',             '22H2', '2025-10-14', '2028-10-10'),
        ('Windows 10 Home and Pro',             '21H2', '2023-06-13', NULL),
        ('Windows 10 Enterprise and Education', '22H2', '2025-10-14', '2028-10-10'),
        ('Windows 10 Enterprise and Education', '21H2', '2024-06-11', NULL),
        ('Windows 10 Enterprise LTSC 2021',     '',     '2027-01-12', '2030-01-08'),
        ('Windows 10 IoT Enterprise LTSC 2021', '',     '2032-01-13', NULL),
        ('Windows 10 Enterprise LTSC 2019',     '',     '2029-01-09', NULL),
        ('Windows 10 IoT Enterprise LTSC 2019', '',     '2029-01-09', NULL),
        ('Windows 10 2016 LTSB',                '',     '2026-10-13', '2029-10-09'),
        ('Windows 10 IoT Enterprise LTSB 2016', '',     '2026-10-13', '2029-10-09')
    ) AS v (Product, ServicingVersion, SecurityUpdatesEnd, LastEsuDate)
),
Clients AS (
    SELECT
        SYS.ResourceID,
        SYS.Netbios_Name0 AS ComputerName,
        OS.Caption0       AS OperatingSystem,
        OS.Version0       AS Version,
        OS.BuildNumber0   AS Build,
        WS.LastHWScan,
        CASE
            -- Windows Server: the caption names the release, and the version or the build agrees with it.
            WHEN OS.Caption0 LIKE '%Windows Server%2008 R2%' AND OS.Version0 LIKE '6.1%' THEN 'Windows Server 2008 R2'
            WHEN OS.Caption0 LIKE '%Windows Server%2012 R2%' AND OS.Version0 LIKE '6.3%' THEN 'Windows Server 2012 R2'
            WHEN OS.Caption0 LIKE '%Windows Server%2012%'    AND OS.Version0 LIKE '6.2%' THEN 'Windows Server 2012'
            WHEN OS.Caption0 LIKE '%Windows Server%2016%'    AND OS.BuildNumber0 = '14393' THEN 'Windows Server 2016'
            WHEN OS.Caption0 LIKE '%Windows Server%2019%'    AND OS.BuildNumber0 = '17763' THEN 'Windows Server 2019'
            WHEN OS.Caption0 LIKE '%Windows Server%2022%'    AND OS.BuildNumber0 = '20348' THEN 'Windows Server 2022'
            WHEN OS.Caption0 LIKE '%Windows Server%2025%'    AND OS.BuildNumber0 = '26100' THEN 'Windows Server 2025'
            WHEN OS.Caption0 LIKE '%Server%' THEN NULL
            -- Older Windows clients: the version, and the product name in the caption.
            WHEN OS.Version0 LIKE '6.1%' AND OS.Caption0 LIKE '%Windows 7%' THEN 'Windows 7'
            WHEN OS.Version0 LIKE '6.2%' AND OS.Caption0 LIKE '%Windows 8%' AND OS.Caption0 NOT LIKE '%Windows 8.1%' THEN 'Windows 8'
            WHEN OS.Version0 LIKE '6.3%' AND OS.Caption0 LIKE '%Windows 8.1%' THEN 'Windows 8.1'
            -- LTSC and LTSB releases by build.
            WHEN OS.Caption0 LIKE '%Windows 11%' AND OS.BuildNumber0 = '26100' AND OS.Caption0 LIKE '%IoT%' AND OS.Caption0 LIKE '%LTSC%' THEN 'Windows 11 IoT Enterprise LTSC 2024'
            WHEN OS.Caption0 LIKE '%Windows 11%' AND OS.BuildNumber0 = '26100' AND OS.Caption0 LIKE '%LTSC%' THEN 'Windows 11 Enterprise LTSC 2024'
            WHEN OS.Caption0 LIKE '%Windows 10%' AND OS.BuildNumber0 = '19044' AND OS.Caption0 LIKE '%IoT%' AND OS.Caption0 LIKE '%LTSC%' THEN 'Windows 10 IoT Enterprise LTSC 2021'
            WHEN OS.Caption0 LIKE '%Windows 10%' AND OS.BuildNumber0 = '19044' AND OS.Caption0 LIKE '%LTSC%' THEN 'Windows 10 Enterprise LTSC 2021'
            WHEN OS.Caption0 LIKE '%Windows 10%' AND OS.BuildNumber0 = '17763' AND OS.Caption0 LIKE '%IoT%' AND OS.Caption0 LIKE '%LTSC%' THEN 'Windows 10 IoT Enterprise LTSC 2019'
            WHEN OS.Caption0 LIKE '%Windows 10%' AND OS.BuildNumber0 = '17763' AND OS.Caption0 LIKE '%LTSC%' THEN 'Windows 10 Enterprise LTSC 2019'
            WHEN OS.Caption0 LIKE '%Windows 10%' AND OS.BuildNumber0 = '14393' AND OS.Caption0 LIKE '%IoT%' AND OS.Caption0 LIKE '%LTSB%' THEN 'Windows 10 IoT Enterprise LTSB 2016'
            WHEN OS.Caption0 LIKE '%Windows 10%' AND OS.BuildNumber0 = '14393' AND OS.Caption0 LIKE '%LTSB%' THEN 'Windows 10 2016 LTSB'
            -- Other LTSC, LTSB and IoT releases are not in the reference file.
            WHEN OS.Caption0 LIKE '%LTSC%' OR OS.Caption0 LIKE '%LTSB%' OR OS.Caption0 LIKE '%IoT%' THEN NULL
            -- Home, Pro (with Pro Education and Pro for Workstations) and SE are tested before Enterprise and Education.
            WHEN OS.Caption0 LIKE '%Windows 11%' AND OS.BuildNumber0 IN ('26300', '28000', '26200', '26100', '22631', '22621', '22000')
                 AND (OS.Caption0 LIKE '%Home%' OR OS.Caption0 LIKE '%Pro%' OR RTRIM(OS.Caption0) LIKE '% SE') THEN 'Windows 11 Home and Pro'
            WHEN OS.Caption0 LIKE '%Windows 11%' AND OS.BuildNumber0 IN ('26300', '28000', '26200', '26100', '22631', '22621', '22000')
                 AND (OS.Caption0 LIKE '%Enterprise%' OR OS.Caption0 LIKE '%Education%') THEN 'Windows 11 Enterprise and Education'
            WHEN OS.Caption0 LIKE '%Windows 10%' AND OS.BuildNumber0 IN ('19045', '19044')
                 AND (OS.Caption0 LIKE '%Home%' OR OS.Caption0 LIKE '%Pro%') THEN 'Windows 10 Home and Pro'
            WHEN OS.Caption0 LIKE '%Windows 10%' AND OS.BuildNumber0 IN ('19045', '19044')
                 AND (OS.Caption0 LIKE '%Enterprise%' OR OS.Caption0 LIKE '%Education%') THEN 'Windows 10 Enterprise and Education'
            ELSE NULL
        END AS LifecycleProduct,
        CASE OS.BuildNumber0
            WHEN '26300' THEN '26H2'
            WHEN '28000' THEN '26H1'
            WHEN '26200' THEN '25H2'
            WHEN '26100' THEN '24H2'
            WHEN '22631' THEN '23H2'
            WHEN '22621' THEN '22H2'
            WHEN '22000' THEN '21H2'
            WHEN '19045' THEN '22H2'
            WHEN '19044' THEN '21H2'
            ELSE ''
        END AS BuildVersion
    FROM v_R_System SYS
    INNER JOIN v_GS_OPERATING_SYSTEM OS
        ON OS.ResourceID = SYS.ResourceID
    LEFT JOIN v_GS_WORKSTATION_STATUS WS
        ON WS.ResourceID = SYS.ResourceID
    WHERE SYS.Client0 = 1
      AND (@ActiveOnly = 0 OR SYS.Active0 = 1)
),
Matched AS (
    SELECT C.ResourceID, C.ComputerName, C.OperatingSystem, C.Version, C.Build, C.LastHWScan,
           C.LifecycleProduct,
           CASE WHEN C.LifecycleProduct LIKE '%Home and Pro' OR C.LifecycleProduct LIKE '%Enterprise and Education'
                THEN C.BuildVersion ELSE '' END AS ServicingVersion
    FROM Clients C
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
    M.ComputerName,
    M.LifecycleProduct,
    M.ServicingVersion,
    L.SecurityUpdatesEnd,
    L.LastEsuDate,
    DATEDIFF(day, CAST(GETDATE() AS date), L.SecurityUpdatesEnd) AS DaysLeft,
    M.OperatingSystem,
    M.Version,
    M.Build,
    M.LastHWScan,
    M.ResourceID
FROM Matched M
LEFT JOIN Lifecycle L
    ON L.Product = M.LifecycleProduct
   AND L.ServicingVersion = M.ServicingVersion
ORDER BY Priority, DaysLeft, M.ComputerName;
