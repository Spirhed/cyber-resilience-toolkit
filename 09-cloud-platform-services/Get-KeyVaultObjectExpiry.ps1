#Requires -Version 5.1
#Requires -Modules Az.Accounts, Az.KeyVault

<#
.SYNOPSIS
    Lists the certificates, keys and secrets in Azure key vaults with their activation and expiry dates,
    without reading any secret value or key material.

.DESCRIPTION
    Finds the key vaults in the subscription of the current Az context, in the subscriptions given with
    -SubscriptionId, or takes the vaults named with -VaultName. For each vault it lists the certificates,
    keys and secrets through the Key Vault data plane in list mode, which returns names, dates and
    attributes only. It reports the name, object type, enabled state, activation date, expiry date and
    days left, and adds findings for expired objects, objects that expire soon, objects without an expiry
    date and objects that are not yet valid. A vault or object type it cannot read becomes a NotRead row
    with the reason, and the run continues with the next one.

    WHY IT MATTERS
    Key vaults hold the keys, secrets and certificates that applications and integrations use to
    authenticate and encrypt. An object that expires without an owner noticing can stop the services
    that depend on it. An object that never expires stays valid for anyone who has copied it; Microsoft
    Defender for Cloud recommends expiry dates on keys and secrets because those valid forever give an
    attacker more time. NSM ICT Security Principles 2.7.1 asks for a crypto strategy, and NIST CSF 2.0
    ID.AM-08 asks that systems, software, services and data are managed through their life cycles.

    HOW TO READ THE RESULT
    One row per certificate, key and secret (current version), and one NotRead row per vault and object
    type that could not be read. Findings is a semicolon-separated list:
      EXPIRED        Expires has passed.
      EXPIRES_SOON   Expires within -ExpiryWarningDays.
      NO_EXPIRY      No expiry date is set.
      NOT_YET_VALID  NotBefore is in the future.
    Dates are in UTC. DaysLeft is empty when there is no expiry date. CertificateBacked is True for the
    key and secret that Key Vault creates with the same name as a certificate; their dates follow the
    certificate, so they get no findings of their own. Enabled shows whether the object can be used;
    findings on disabled objects matter less. Status NotRead means the list call failed, usually
    because the account has no data-plane permission on the vault or the vault firewall blocks the
    client. Message holds the error text.

    WHAT TO DO NEXT
    1. Give every vault and every enabled object an owner.
    2. Renew or replace EXPIRED and EXPIRES_SOON objects that are still in use, and disable the rest.
    3. Set an expiry date and a rotation method on keys and secrets with NO_EXPIRY.
    4. Resolve NotRead rows: grant the data-plane read permission, or run from a network the vault
       firewall allows. A vault that nobody can inventory is a finding in itself.
    5. Keep the CSV as evidence for "Begin a cryptographic inventory and PQC risk assessment" in the
       90-day plan, and as the baseline for the next run.

.PARAMETER SubscriptionId
    One or more subscription IDs to list key vaults in. The current Az context is not changed. When
    omitted, the subscription of the current Az context is used.

.PARAMETER VaultName
    One or more vault names to read instead of listing vaults. Use it when you can read the vaults but
    not list them. SubscriptionId and ResourceGroupName are then empty in the output.

.PARAMETER ExpiryWarningDays
    Objects that expire within this many days get the finding EXPIRES_SOON. Default 30.

.PARAMETER OutputPath
    Optional path to a CSV file. The objects are also written to the pipeline.

.EXAMPLE
    .\Get-KeyVaultObjectExpiry.ps1 | Where-Object Findings | Format-Table VaultName, ObjectType, Name, Expires, Findings

    Reads all key vaults in the subscription of the current Az context and shows the objects with
    findings.

.EXAMPLE
    .\Get-KeyVaultObjectExpiry.ps1 -SubscriptionId 00000000-0000-0000-0000-000000000000, 11111111-1111-1111-1111-111111111111 -OutputPath .\out\keyvault-expiry.csv

    Reads the key vaults in two subscriptions and saves the result as CSV.

.EXAMPLE
    .\Get-KeyVaultObjectExpiry.ps1 -VaultName kv-app-example -ExpiryWarningDays 60 | Where-Object Status -eq 'NotRead'

    Reads one named vault with a 60-day warning window and shows what could not be read.

.OUTPUTS
    PSCustomObject with SubscriptionId, ResourceGroupName, VaultName, ObjectType, Name, Enabled,
    NotBefore, Expires, DaysLeft, KeySize, ContentType, CertificateBacked, Status, Findings, Message.

.NOTES
    ID          : CLD-PS-01
    Category    : 09-cloud-platform-services
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-07)
    Requires    : Windows PowerShell 5.1 (with .NET Framework 4.7.2 or later) or PowerShell 7, and the
                  Az.Accounts and Az.KeyVault modules. Sign in with Connect-AzAccount first. Reader on
                  the subscriptions to list the vaults. On each vault, Key Vault Reader for vaults that
                  use Azure RBAC, or list permission for certificates, keys and secrets in the access
                  policy for vaults that use access policies.
    Changes     : None. Read-only. Uses list calls only and never asks for secret values or key
                  material. With -OutputPath it creates the CSV file and its folder.
    Network     : Azure Resource Manager to list the vaults, and the data-plane endpoint of each vault
                  (<vault>.vault.azure.net in the Azure public cloud) to list its objects. The
                  Get-AzKeyVault documentation states that it may call Microsoft Graph, depending on its
                  parameters.
    Maps to     : Plan: inventory-cryptography | Scorecard: Cryptographic visibility |
                  NIST CSF 2.0: ID.AM-08, PR.AA-01 | NSM: 2.7.1, 2.6
    Limitations : Lists current versions only, not older versions or deleted objects. Managed HSMs are
                  not covered. A vault behind a firewall or private endpoint can only be read from a
                  network it allows. It does not show who or what uses an object, or whether a
                  certificate is bound anywhere. When the certificates of a vault cannot be read, the
                  keys and secrets behind them cannot be marked CertificateBacked and get findings of
                  their own.
    Validation  : static-checked 2026-12-07. The logic was run with mocked Az cmdlets on PowerShell 7 on
                  macOS. Not run against Azure by the maintainers.

.LINK
    https://learn.microsoft.com/en-us/powershell/module/az.keyvault/get-azkeyvault

.LINK
    https://learn.microsoft.com/en-us/powershell/module/az.keyvault/get-azkeyvaultcertificate

.LINK
    https://learn.microsoft.com/en-us/powershell/module/az.keyvault/get-azkeyvaultkey

.LINK
    https://learn.microsoft.com/en-us/powershell/module/az.keyvault/get-azkeyvaultsecret

.LINK
    https://learn.microsoft.com/en-us/azure/key-vault/certificates/about-certificates

.LINK
    https://learn.microsoft.com/en-us/azure/defender-for-cloud/recommendations-reference-keyvault

.LINK
    https://learn.microsoft.com/azure/role-based-access-control/built-in-roles/security#key-vault-reader
#>
[CmdletBinding(DefaultParameterSetName = 'Enumerate')]
param(
    [Parameter(ParameterSetName = 'Enumerate')]
    [string[]]$SubscriptionId,

    [Parameter(ParameterSetName = 'ByName')]
    [string[]]$VaultName,

    [ValidateRange(1, 3650)]
    [int]$ExpiryWarningDays = 30,

    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-PropertyValue {
    # Returns the value of a property, or $null when the object does not have it. Safe under StrictMode.
    param(
        [object]$InputObject,
        [string]$Name
    )
    if ($null -eq $InputObject) { return $null }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

function ConvertTo-UtcDate {
    param(
        [object]$Value
    )
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime }
    $date = [datetime]$Value
    if ($date.Kind -eq [System.DateTimeKind]::Local) { $date = $date.ToUniversalTime() }
    return $date
}

function ConvertTo-ExpiryRecord {
    param(
        [object]$Item,
        [string]$ObjectType,
        [object]$Vault,
        [bool]$CertificateBacked,
        [datetime]$Now,
        [int]$WarningDays
    )
    $expires = ConvertTo-UtcDate -Value (Get-PropertyValue -InputObject $Item -Name 'Expires')
    $notBefore = ConvertTo-UtcDate -Value (Get-PropertyValue -InputObject $Item -Name 'NotBefore')
    $daysLeft = $null
    if ($null -ne $expires) {
        $daysLeft = [int][math]::Floor(($expires - $Now).TotalDays)
    }
    $findings = New-Object -TypeName System.Collections.Generic.List[string]
    if (-not $CertificateBacked) {
        if ($null -eq $expires) { $findings.Add('NO_EXPIRY') }
        elseif ($expires -lt $Now) { $findings.Add('EXPIRED') }
        elseif ($daysLeft -le $WarningDays) { $findings.Add('EXPIRES_SOON') }
        if ($null -ne $notBefore -and $notBefore -gt $Now) { $findings.Add('NOT_YET_VALID') }
    }
    [pscustomobject]@{
        SubscriptionId    = $Vault.SubscriptionId
        ResourceGroupName = $Vault.ResourceGroupName
        VaultName         = $Vault.VaultName
        ObjectType        = $ObjectType
        Name              = (Get-PropertyValue -InputObject $Item -Name 'Name')
        Enabled           = (Get-PropertyValue -InputObject $Item -Name 'Enabled')
        NotBefore         = $notBefore
        Expires           = $expires
        DaysLeft          = $daysLeft
        KeySize           = (Get-PropertyValue -InputObject $Item -Name 'KeySize')
        ContentType       = (Get-PropertyValue -InputObject $Item -Name 'ContentType')
        CertificateBacked = $CertificateBacked
        Status            = 'Read'
        Findings          = ($findings -join ';')
        Message           = ''
    }
}

function ConvertTo-NotReadRecord {
    param(
        [object]$Vault,
        [string]$ObjectType,
        [string]$Message
    )
    [pscustomobject]@{
        SubscriptionId    = $Vault.SubscriptionId
        ResourceGroupName = $Vault.ResourceGroupName
        VaultName         = $Vault.VaultName
        ObjectType        = $ObjectType
        Name              = ''
        Enabled           = $null
        NotBefore         = $null
        Expires           = $null
        DaysLeft          = $null
        KeySize           = $null
        ContentType       = ''
        CertificateBacked = $false
        Status            = 'NotRead'
        Findings          = ''
        Message           = $Message
    }
}

$nowUtc = [datetime]::UtcNow
$results = New-Object -TypeName System.Collections.Generic.List[object]
$vaults = New-Object -TypeName System.Collections.Generic.List[object]

# Step 1: decide which vaults to read.
if ($PSCmdlet.ParameterSetName -eq 'ByName') {
    foreach ($nameOfVault in $VaultName) {
        $vaults.Add([pscustomobject]@{ SubscriptionId = ''; ResourceGroupName = ''; VaultName = $nameOfVault })
    }
}
else {
    if ($SubscriptionId) { $scopes = $SubscriptionId } else { $scopes = @('') }
    foreach ($scope in $scopes) {
        try {
            if ($scope) {
                Write-Verbose -Message ('Listing key vaults in subscription {0}.' -f $scope)
                $found = @(Get-AzKeyVault -SubscriptionId $scope)
            }
            else {
                Write-Verbose -Message 'Listing key vaults in the subscription of the current Az context.'
                $found = @(Get-AzKeyVault)
            }
        }
        catch {
            Write-Warning -Message ('Could not list key vaults in subscription "{0}": {1}' -f $scope, $_.Exception.Message)
            continue
        }
        foreach ($vault in $found) {
            # The resource ID has the form /subscriptions/<id>/resourceGroups/<name>/providers/...
            $idParts = ([string](Get-PropertyValue -InputObject $vault -Name 'ResourceId')) -split '/'
            if ($idParts.Count -gt 2) { $vaultSubscription = $idParts[2] } else { $vaultSubscription = $scope }
            $vaults.Add([pscustomobject]@{
                    SubscriptionId    = $vaultSubscription
                    ResourceGroupName = [string](Get-PropertyValue -InputObject $vault -Name 'ResourceGroupName')
                    VaultName         = [string](Get-PropertyValue -InputObject $vault -Name 'VaultName')
                })
        }
    }
}
Write-Verbose -Message ('{0} vault(s) to read.' -f $vaults.Count)

# Step 2: list the objects in each vault. List mode returns attributes only, never values.
foreach ($vault in $vaults) {
    $certificateNames = @()
    try {
        Write-Verbose -Message ('Listing certificates in {0}.' -f $vault.VaultName)
        $certificates = @(Get-AzKeyVaultCertificate -VaultName $vault.VaultName)
        $certificateNames = @($certificates | ForEach-Object -Process { [string](Get-PropertyValue -InputObject $_ -Name 'Name') })
        foreach ($item in $certificates) {
            $results.Add((ConvertTo-ExpiryRecord -Item $item -ObjectType 'Certificate' -Vault $vault -CertificateBacked $false -Now $nowUtc -WarningDays $ExpiryWarningDays))
        }
    }
    catch {
        Write-Warning -Message ('Could not list certificates in {0}: {1}' -f $vault.VaultName, $_.Exception.Message)
        $results.Add((ConvertTo-NotReadRecord -Vault $vault -ObjectType 'Certificate' -Message $_.Exception.Message))
    }

    foreach ($objectType in @('Key', 'Secret')) {
        try {
            Write-Verbose -Message ('Listing {0}s in {1}.' -f $objectType.ToLowerInvariant(), $vault.VaultName)
            if ($objectType -eq 'Key') {
                $items = @(Get-AzKeyVaultKey -VaultName $vault.VaultName)
            }
            else {
                $items = @(Get-AzKeyVaultSecret -VaultName $vault.VaultName)
            }
            foreach ($item in $items) {
                $itemName = [string](Get-PropertyValue -InputObject $item -Name 'Name')
                $backed = ($certificateNames -contains $itemName)
                $results.Add((ConvertTo-ExpiryRecord -Item $item -ObjectType $objectType -Vault $vault -CertificateBacked $backed -Now $nowUtc -WarningDays $ExpiryWarningDays))
            }
        }
        catch {
            Write-Warning -Message ('Could not list {0}s in {1}: {2}' -f $objectType.ToLowerInvariant(), $vault.VaultName, $_.Exception.Message)
            $results.Add((ConvertTo-NotReadRecord -Vault $vault -ObjectType $objectType -Message $_.Exception.Message))
        }
    }
}

if ($OutputPath) {
    $folder = Split-Path -Path $OutputPath -Parent
    if ($folder -and -not (Test-Path -Path $folder)) {
        $null = New-Item -ItemType Directory -Path $folder -Force
    }
    $results | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8
    Write-Verbose -Message ('Wrote {0} rows to {1}.' -f $results.Count, $OutputPath)
}

$results
