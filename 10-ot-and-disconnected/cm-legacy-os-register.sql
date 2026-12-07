-- TITLE       : Computers in Configuration Manager by Windows version family, with last hardware inventory date
-- ID          : OTL-CM-01
-- CATEGORY    : 10-ot-and-disconnected
-- QUESTION    : Which computers that Configuration Manager knows about run Windows versions older than Windows 10 and Windows Server 2016, and how fresh is what we know about them?
-- DATA SOURCE : Configuration Manager SQL
-- TABLES      : v_R_System, v_GS_OPERATING_SYSTEM, v_GS_COMPUTER_SYSTEM, v_GS_WORKSTATION_STATUS
-- PREREQS     : Read access to the Configuration Manager site database. Hardware inventory with the
--               default operating system and computer system classes. Computers without a client appear
--               only if a discovery method has found them.
-- AUTHOR      : Spirhed
-- VERSION     : 1.0.0 (2026-12-07)
-- WHY         : In OT and other long-lived environments the gap is often whole operating system versions,
--               not single patches. NIST SP 800-82 Rev. 3 notes that OT systems may run operating systems
--               the vendor no longer supports, and that patching there needs testing and planned outages.
--               A computer on a Windows version with no security updates left has nothing to install, so
--               patch tempo does not help it. It needs isolation, compensating controls and a dated decision
--               to replace it. This query lists the candidates that Configuration Manager already knows.
-- HOW TO RUN  : SQL Server Management Studio against the site database, or run
--               tools/Invoke-CmSqlQuery.ps1 -Path ./10-ot-and-disconnected/cm-legacy-os-register.sql -ServerInstance <sql server> -Database <site database>
-- PARAMETERS  : @StaleDays            - hardware inventory older than this many days is marked stale.
--                                       Default 30.
--               @IncludeCurrentKernel - 1 also lists version 10.0 (Windows 10 and 11, Windows Server 2016
--                                       and later) for review. Default 0.
-- HOW TO READ : One row per computer. VersionFamily groups the Windows version number: 5.x is Windows 2000,
--               XP and Server 2003; 6.0 Vista and Server 2008; 6.1 Windows 7 and Server 2008 R2; 6.2
--               Windows 8 and Server 2012; 6.3 Windows 8.1 and Server 2012 R2. Every computer below 10.0 is a
--               candidate for the register of systems that cannot be updated. Check the support dates for
--               your exact edition in ../04-os-versions-and-end-of-support/. "No hardware inventory" means
--               the computer is known only from discovery: DiscoveredOS shows what discovery recorded.
--               StaleInventory 1 means the data is older than @StaleDays, so the computer may be switched
--               off, disconnected or gone.
-- NEXT STEP   : Copy the rows into the register of systems that cannot be updated
--               (New-UnsupportedSystemRegister.ps1) and give each computer an owner, a zone, the reason it
--               cannot be upgraded, the compensating controls, a replacement date and a budget owner.
--               Computers with stale inventory need a visit or a snapshot with Get-OfflineHostSnapshot.ps1.
--               This feeds the plan tasks "Review supply chains, firmware and critical infrastructure" and
--               "Reassess the organisation's cyber risk".
-- MAPS TO     : Plan: review-dependencies, reassess-risk | Scorecard: Ownership and visibility |
--               NIST CSF 2.0: ID.AM-08, PR.PS-02 | NSM: 1.2.4, 2.2.4
-- LIMITATIONS : Sees only computers that Configuration Manager has a record for. Isolated hosts with no
--               client and no discovery are missing, and so are controllers, HMIs on embedded systems and
--               appliances. The version family does not tell editions apart: embedded, LTSC and extended
--               security update editions have their own end dates, so look up the exact product before you
--               decide. Version 10.0 is left out by default although some Windows 10 editions are also out
--               of support. Inventory data is only as fresh as the last hardware inventory cycle.
-- SOURCES     :
--   - https://learn.microsoft.com/intune/configmgr/core/servers/manage/creating-custom-report-models-in-sql-server-reporting-services (retrieved 2026-12-06) - v_R_System and v_GS_OPERATING_SYSTEM column names
--   - https://learn.microsoft.com/intune/configmgr/develop/core/understand/sqlviews/sample-queries-hardware-inventory-configuration-manager (retrieved 2026-12-06) - v_GS_WORKSTATION_STATUS.LastHWScan, joins on ResourceID
--   - https://learn.microsoft.com/intune/configmgr/develop/core/understand/sqlviews/evaluation-computer-information-report-configuration-manager (retrieved 2026-12-06) - Resource_Domain_OR_Workgr0 and computer system Model0
--   - https://learn.microsoft.com/intune/configmgr/develop/core/understand/sqlviews/hardware-inventory-views-configuration-manager (retrieved 2026-12-06) - hardware inventory view naming
--   - https://learn.microsoft.com/windows/win32/sysinfo/operating-system-version (retrieved 2026-12-07) - Windows version numbers
--   - https://doi.org/10.6028/NIST.SP.800-82r3 (retrieved 2026-12-06) - NIST SP 800-82 Rev. 3, unsupported operating systems in OT, patching constraints
-- VALIDATION  : schema-checked 2026-12-07

SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED;

DECLARE @StaleDays int = 30;              -- hardware inventory older than this many days is marked stale
DECLARE @IncludeCurrentKernel bit = 0;    -- 1 = also list version 10.0 for review

SELECT
    SYS.Netbios_Name0                       AS ComputerName,
    SYS.Resource_Domain_OR_Workgr0          AS DomainOrWorkgroup,
    SYS.AD_SiteName0                        AS ADSite,
    SYS.Client0                             AS HasClient,
    SYS.Active0                             AS IsActive,
    OS.Caption0                             AS OperatingSystem,
    OS.Version0                             AS OSVersion,
    OS.CSDVersion0                          AS ServicePack,
    CASE
        WHEN OS.Version0 IS NULL        THEN 'No hardware inventory'
        WHEN OS.Version0 LIKE '5.%'     THEN '5.x Windows 2000, XP, Server 2003'
        WHEN OS.Version0 LIKE '6.0.%'   THEN '6.0 Windows Vista, Server 2008'
        WHEN OS.Version0 LIKE '6.1.%'   THEN '6.1 Windows 7, Server 2008 R2'
        WHEN OS.Version0 LIKE '6.2.%'   THEN '6.2 Windows 8, Server 2012'
        WHEN OS.Version0 LIKE '6.3.%'   THEN '6.3 Windows 8.1, Server 2012 R2'
        WHEN OS.Version0 LIKE '10.0.%'  THEN '10.0 Windows 10 and 11, Server 2016 and later'
        ELSE 'Other'
    END                                     AS VersionFamily,
    SYS.Operating_System_Name_and0          AS DiscoveredOS,
    OS.InstallDate0                         AS InstallDate,
    OS.LastBootUpTime0                      AS LastBootUpTime,
    CS.Model0                               AS Model,
    WS.LastHWScan                           AS LastHardwareScan,
    DATEDIFF(day, WS.LastHWScan, GETDATE()) AS DaysSinceHardwareScan,
    CASE
        WHEN WS.LastHWScan IS NULL OR WS.LastHWScan < DATEADD(day, -@StaleDays, GETDATE()) THEN 1
        ELSE 0
    END                                     AS StaleInventory
FROM v_R_System AS SYS
LEFT JOIN v_GS_OPERATING_SYSTEM AS OS ON OS.ResourceID = SYS.ResourceID
LEFT JOIN v_GS_COMPUTER_SYSTEM AS CS ON CS.ResourceID = SYS.ResourceID
LEFT JOIN v_GS_WORKSTATION_STATUS AS WS ON WS.ResourceID = SYS.ResourceID
WHERE OS.Version0 IS NULL
   OR OS.Version0 NOT LIKE '10.0.%'
   OR @IncludeCurrentKernel = 1
ORDER BY
    CASE
        WHEN OS.Version0 IS NULL       THEN 3
        WHEN OS.Version0 LIKE '10.0.%' THEN 2
        ELSE 1
    END,
    OS.Version0,
    SYS.Netbios_Name0;
