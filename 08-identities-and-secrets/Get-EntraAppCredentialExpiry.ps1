#Requires -Version 5.1

<#
.SYNOPSIS
    Lists the client secrets and certificates of Microsoft Entra ID app registrations and service
    principals, with expiry dates and lifetimes. Only names, types, IDs and dates are written, never
    secret values.

.DESCRIPTION
    The script reads all app registrations (Get-MgApplication) and, unless -ApplicationsOnly is used,
    all service principals (Get-MgServicePrincipal) in the tenant of the current Microsoft Graph
    session. For each password credential (client secret) and key credential (certificate) it writes
    one row with names, types, dates and flags. It never writes the secret hint, the secret text, the
    key or the custom key identifier. It does not connect by itself: open the session with
    Connect-MgGraph first. Nothing is changed.

    WHY IT MATTERS
    Anyone who holds a valid client secret, or the private key of a certificate, can sign in as the
    application and use all of its permissions. Secrets that nobody owns and that live for years are a
    way into the tenant that is easy to miss. Microsoft's guidance for app registrations is to use a
    managed identity or a federated credential where possible, otherwise a certificate, and not to use
    secrets. A credential that expires without warning also stops the integration that depends on it.
    NSM ICT Security Principles 1.3 asks organisations to identify users and their access needs, and
    2.6.5 to minimise the privileges of management accounts.

    HOW TO READ THE RESULT
    One row per credential, the soonest expiry first. ObjectType is Application (app registration) or
    ServicePrincipal (enterprise application). CredentialType is Secret or Certificate, and
    CredentialName is its optional friendly name. KeyType and KeyUsage are filled in for certificates.
    DaysLeft is the number of whole days until EndDateTime, negative when expired. LifetimeDays is the
    time from StartDateTime to EndDateTime. For service principals, AppOwnerOrganizationId is the ID of
    the tenant where the application is registered: another tenant's ID means an application from
    another organisation. Finding is empty or holds one or more of these codes:
      EXPIRED        The credential has expired.
      EXPIRES_SOON   The credential expires within -ExpiryWarningDays (default 30).
      LONG_LIFETIME  The credential lives longer than -MaxLifetimeDays (default 365).
      SECRET         The credential is a client secret, which Microsoft's guidance advises against.

    WHAT TO DO NEXT
    1. Give every application with credentials an owner, and remove credentials that nobody can explain.
       A credential added recently to an old application deserves a closer look.
    2. Renew or remove EXPIRES_SOON credentials before they expire, and remove EXPIRED ones.
    3. Replace secrets with a managed identity or a federated credential where possible, otherwise with
       a certificate. Shorten long lifetimes, and consider app management policies that restrict them.
    4. Check what the applications with credentials can do: API permissions, directory roles and Azure
       roles (IDN-ARG-01).
    5. Add the applications to the list for the plan task map-identities (see docs/plan-mapping.md), and
       run the script again on a schedule.

.PARAMETER ExpiryWarningDays
    Credentials that expire within this many days get EXPIRES_SOON. Default 30, a choice of this toolkit.

.PARAMETER MaxLifetimeDays
    Credentials with a longer lifetime get LONG_LIFETIME. Default 365, a choice of this toolkit: set it to
    what your own standard says.

.PARAMETER ApplicationsOnly
    Read app registrations only, not service principals.

.PARAMETER OutputPath
    Optional path to a CSV file. The objects are also written to the pipeline.

.EXAMPLE
    Connect-MgGraph -Scopes Application.Read.All
    .\Get-EntraAppCredentialExpiry.ps1 | Where-Object Finding | Format-Table ObjectType, DisplayName, CredentialType, EndDateTime, DaysLeft, Finding -AutoSize

    Opens a read-only Microsoft Graph session and shows the credentials with findings.

.EXAMPLE
    .\Get-EntraAppCredentialExpiry.ps1 -ExpiryWarningDays 60 -OutputPath .\out\app-credentials.csv

    Saves all credentials as CSV and flags those that expire within 60 days.

.EXAMPLE
    Import-Csv .\out\app-credentials.csv | Where-Object Finding -match 'EXPIRED|EXPIRES_SOON' | Format-Table DisplayName, CredentialType, EndDateTime, DaysLeft -AutoSize

    Shows the credentials that have expired or expire soon in a saved result.

.OUTPUTS
    PSCustomObject with ObjectType, DisplayName, AppId, ObjectId, ServicePrincipalType,
    AppOwnerOrganizationId, CredentialType, CredentialName, KeyType, KeyUsage, KeyId, StartDateTime,
    EndDateTime, DaysLeft, LifetimeDays, Finding.

.NOTES
    ID          : IDN-PS-03
    Category    : 08-identities-and-secrets
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-07)
    Requires    : Windows PowerShell 5.1 (with .NET Framework 4.7.2 or later) or PowerShell 7. The
                  Microsoft Graph PowerShell modules Microsoft.Graph.Authentication and
                  Microsoft.Graph.Applications. A Microsoft Graph session opened beforehand, for example
                  with Connect-MgGraph -Scopes Application.Read.All, the least privileged permission for
                  listing app registrations.
    Changes     : None. Read-only. Only Get-Mg cmdlets are called.
    Network     : Microsoft Graph, through the session that Connect-MgGraph opened.
    Maps to     : Plan: map-identities | Scorecard: Privileged access | NIST CSF 2.0: PR.AA-01, PR.AA-05 |
                  NSM: 2.6.5, 1.3
    Limitations : Shows credentials, not what the applications can do or when they last signed in.
                  Federated credentials and managed identities have no secret and are not listed;
                  IDN-ARG-02 lists managed identities. Microsoft Graph returns the first characters of a
                  secret as a hint with each password credential: the script receives it but never
                  writes it. Microsoft limits requests that select keyCredentials on service principals
                  to 150 per minute per tenant; in a very large tenant, use -ApplicationsOnly or run the
                  script outside busy hours.
    Validation  : static-checked 2026-12-07. Not run against a tenant by the maintainers.

.LINK
    https://learn.microsoft.com/powershell/module/microsoft.graph.applications/get-mgapplication

.LINK
    https://learn.microsoft.com/powershell/module/microsoft.graph.applications/get-mgserviceprincipal

.LINK
    https://learn.microsoft.com/powershell/module/microsoft.graph.authentication/get-mgcontext

.LINK
    https://learn.microsoft.com/graph/api/resources/passwordcredential

.LINK
    https://learn.microsoft.com/graph/api/resources/keycredential

.LINK
    https://learn.microsoft.com/graph/api/serviceprincipal-list

.LINK
    https://learn.microsoft.com/entra/identity-platform/security-best-practices-for-app-registration

.LINK
    https://learn.microsoft.com/entra/identity-platform/how-to-add-credentials

.LINK
    https://learn.microsoft.com/powershell/microsoftgraph/installation
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 365)]
    [int]$ExpiryWarningDays = 30,

    [ValidateRange(1, 3650)]
    [int]$MaxLifetimeDays = 365,

    [switch]$ApplicationsOnly,

    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

foreach ($commandName in @('Get-MgContext', 'Get-MgApplication', 'Get-MgServicePrincipal')) {
    if ($null -eq (Get-Command -Name $commandName -ErrorAction SilentlyContinue)) {
        throw ('{0} was not found. Install the Microsoft Graph PowerShell modules Microsoft.Graph.Authentication and Microsoft.Graph.Applications, then run: Connect-MgGraph -Scopes Application.Read.All' -f $commandName)
    }
}

# The script never connects by itself. It uses the session the operator opened.
if ($null -eq (Get-MgContext)) {
    throw 'There is no Microsoft Graph session. Run: Connect-MgGraph -Scopes Application.Read.All'
}

$now = (Get-Date).ToUniversalTime()
$properties = @('ObjectType', 'DisplayName', 'AppId', 'ObjectId', 'ServicePrincipalType', 'AppOwnerOrganizationId', 'CredentialType', 'CredentialName', 'KeyType', 'KeyUsage', 'KeyId', 'StartDateTime', 'EndDateTime', 'DaysLeft', 'LifetimeDays', 'Finding')
$results = New-Object -TypeName System.Collections.Generic.List[object]
$limits = @{ Now = $now; WarningDays = $ExpiryWarningDays; LifetimeLimit = $MaxLifetimeDays }

# Builds one output row from a credential. Only names, types, IDs and dates are copied; the hint,
# secret text, key and custom key identifier are left out on purpose.
function ConvertTo-CredentialRecord {
    param(
        [string]$ObjectType,
        [object]$Owner,
        [string]$ServicePrincipalType = '',
        [string]$AppOwnerOrganizationId = '',
        [string]$Kind,
        [object]$Entry,
        [datetime]$Now,
        [int]$WarningDays,
        [int]$LifetimeLimit
    )

    $start = $null
    $end = $null
    if ($null -ne $Entry.StartDateTime) { $start = ([datetime]$Entry.StartDateTime).ToUniversalTime() }
    if ($null -ne $Entry.EndDateTime) { $end = ([datetime]$Entry.EndDateTime).ToUniversalTime() }

    $daysLeft = $null
    $lifetimeDays = $null
    $findings = New-Object -TypeName System.Collections.Generic.List[string]
    if ($null -ne $end) {
        $daysLeft = [int][math]::Floor(($end - $Now).TotalDays)
        if ($end -lt $Now) { $findings.Add('EXPIRED') }
        elseif ($daysLeft -le $WarningDays) { $findings.Add('EXPIRES_SOON') }
        if ($null -ne $start) {
            $lifetimeDays = [int][math]::Round(($end - $start).TotalDays)
            if ($lifetimeDays -gt $LifetimeLimit) { $findings.Add('LONG_LIFETIME') }
        }
    }
    if ($Kind -eq 'Secret') { $findings.Add('SECRET') }

    $keyType = ''
    $keyUsage = ''
    if ($Kind -eq 'Certificate') {
        $keyType = [string]$Entry.Type
        $keyUsage = [string]$Entry.Usage
    }

    [pscustomobject]@{
        ObjectType             = $ObjectType
        DisplayName            = [string]$Owner.DisplayName
        AppId                  = [string]$Owner.AppId
        ObjectId               = [string]$Owner.Id
        ServicePrincipalType   = $ServicePrincipalType
        AppOwnerOrganizationId = $AppOwnerOrganizationId
        CredentialType         = $Kind
        CredentialName         = [string]$Entry.DisplayName
        KeyType                = $keyType
        KeyUsage               = $keyUsage
        KeyId                  = [string]$Entry.KeyId
        StartDateTime          = $start
        EndDateTime            = $end
        DaysLeft               = $daysLeft
        LifetimeDays           = $lifetimeDays
        Finding                = ($findings -join ' ')
    }
}

try {
    $applications = @(Get-MgApplication -All -Property 'id', 'appId', 'displayName', 'passwordCredentials', 'keyCredentials')
}
catch {
    throw ('Could not read app registrations. The session needs Application.Read.All. {0}' -f $_.Exception.Message)
}
foreach ($application in $applications) {
    foreach ($secret in @($application.PasswordCredentials)) {
        if ($null -eq $secret) { continue }
        $results.Add((ConvertTo-CredentialRecord -ObjectType 'Application' -Owner $application -Kind 'Secret' -Entry $secret @limits))
    }
    foreach ($certificate in @($application.KeyCredentials)) {
        if ($null -eq $certificate) { continue }
        $results.Add((ConvertTo-CredentialRecord -ObjectType 'Application' -Owner $application -Kind 'Certificate' -Entry $certificate @limits))
    }
}
Write-Verbose ('Read {0} app registrations.' -f $applications.Count)

if (-not $ApplicationsOnly) {
    try {
        $servicePrincipals = @(Get-MgServicePrincipal -All -Property 'id', 'appId', 'displayName', 'servicePrincipalType', 'appOwnerOrganizationId', 'passwordCredentials', 'keyCredentials')
    }
    catch {
        throw ('Could not read service principals. The session needs Application.Read.All. {0}' -f $_.Exception.Message)
    }
    foreach ($servicePrincipal in $servicePrincipals) {
        $spType = [string]$servicePrincipal.ServicePrincipalType
        $ownerTenant = [string]$servicePrincipal.AppOwnerOrganizationId
        foreach ($secret in @($servicePrincipal.PasswordCredentials)) {
            if ($null -eq $secret) { continue }
            $results.Add((ConvertTo-CredentialRecord -ObjectType 'ServicePrincipal' -Owner $servicePrincipal -ServicePrincipalType $spType -AppOwnerOrganizationId $ownerTenant -Kind 'Secret' -Entry $secret @limits))
        }
        foreach ($certificate in @($servicePrincipal.KeyCredentials)) {
            if ($null -eq $certificate) { continue }
            $results.Add((ConvertTo-CredentialRecord -ObjectType 'ServicePrincipal' -Owner $servicePrincipal -ServicePrincipalType $spType -AppOwnerOrganizationId $ownerTenant -Kind 'Certificate' -Entry $certificate @limits))
        }
    }
    Write-Verbose ('Read {0} service principals.' -f $servicePrincipals.Count)
}

# Soonest expiry first; credentials without an end date last.
$sorted = @($results | Sort-Object -Property @{ Expression = { if ($null -eq $_.DaysLeft) { [int]::MaxValue } else { $_.DaysLeft } } }, DisplayName)

if ($OutputPath) {
    $folder = Split-Path -Path $OutputPath -Parent
    if ($folder -and -not (Test-Path -LiteralPath $folder)) {
        $null = New-Item -ItemType Directory -Path $folder
    }
    $sorted | Select-Object -Property $properties | Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8
    Write-Verbose ('Wrote {0} rows to {1}' -f $sorted.Count, $OutputPath)
}

$sorted | Select-Object -Property $properties
