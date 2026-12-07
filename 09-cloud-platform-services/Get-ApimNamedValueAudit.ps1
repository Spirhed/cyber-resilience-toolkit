#Requires -Version 5.1
#Requires -Modules Az.Accounts, Az.ApiManagement

<#
.SYNOPSIS
    Lists the named values in Azure API Management instances and shows where each one is stored, without
    reading or showing any value.

.DESCRIPTION
    Finds the API Management instances in the subscription of the current Az context, or in one resource
    group, or takes one named instance. For each instance it lists the named values and reports for each
    one whether it is a Key Vault reference, a secret stored in API Management, or a plain value. For
    Key Vault references it shows the secret identifier, which managed identity API Management uses to
    read it, and the status of the last fetch. The value itself is never written to the output. An
    instance it cannot read becomes a NotRead row with the reason, and the run continues.

    WHY IT MATTERS
    Named values are name and value pairs that API Management policies use, and they can hold
    credentials, for example for the backends behind the gateway. Microsoft describes three types:
    plain, secret (encrypted by API Management) and Key Vault (a reference to a key vault secret). It
    recommends Key Vault secrets, because access can be controlled per secret and a secret updated in
    the vault rotates into API Management automatically, unless the reference names a fixed version.
    Microsoft also notes that permission to edit policies in effect gives read access to all named
    values in the instance. Microsoft cloud security benchmark IM-8 asks you to restrict the exposure
    of credentials and secrets.

    HOW TO READ THE RESULT
    One row per named value, and one NotRead row per instance that could not be read. StorageType is
    KeyVault, SecretInService or Plain. Findings is a semicolon-separated list:
      SECRET_STORED_IN_SERVICE          A secret stored in API Management, not in Key Vault.
      KEYVAULT_VERSION_PINNED           The Key Vault secret identifier includes a version, so a new
                                        version in the vault does not reach API Management.
      PLAIN_VALUE_NAME_SUGGESTS_SECRET  A plain value whose name contains key, secret, password, pwd,
                                        token, credential, connectionstring or sas. It may be a
                                        credential stored in clear text. This is a hint, not proof.
    KeyVaultIdentity is SystemAssigned, or UserAssigned with the client ID of the identity that reads
    the secret. KeyVaultLastStatus is the status of the last fetch from Key Vault as JSON, as API
    Management reports it; it holds no secret value.

    WHAT TO DO NEXT
    1. Give every instance an owner and record which backends its secrets belong to.
    2. Move SECRET_STORED_IN_SERVICE values to Key Vault and replace them with Key Vault references.
    3. Remove the version from pinned Key Vault references, so that rotation in the vault takes effect.
    4. Check PLAIN_VALUE_NAME_SUGGESTS_SECRET values in the portal. Move real credentials to Key Vault
       and rotate them, since they were readable in clear text.
    5. Review who can edit policies in each instance.
    6. Keep the CSV as evidence for "Map AI services, MCP servers, APIs and integrations".

.PARAMETER ResourceGroupName
    Read only the instances in this resource group. Required together with -Name.

.PARAMETER Name
    Read only this API Management instance. Use it together with -ResourceGroupName.

.PARAMETER OutputPath
    Optional path to a CSV file. The objects are also written to the pipeline.

.EXAMPLE
    .\Get-ApimNamedValueAudit.ps1 | Where-Object Findings | Format-Table ServiceName, NamedValueId, StorageType, Findings

    Reads all API Management instances in the subscription of the current Az context and shows the
    named values with findings.

.EXAMPLE
    .\Get-ApimNamedValueAudit.ps1 -ResourceGroupName rg-apim-example -Name apim-example -OutputPath .\out\apim-named-values.csv

    Reads one instance and saves the result as CSV.

.OUTPUTS
    PSCustomObject with SubscriptionId, ResourceGroupName, ServiceName, NamedValueId, DisplayName,
    StorageType, Secret, KeyVaultSecretIdentifier, KeyVaultIdentity, KeyVaultLastStatus, Tags, Status,
    Findings, Message.

.NOTES
    ID          : CLD-PS-02
    Category    : 09-cloud-platform-services
    Author      : Spirhed
    Version     : 1.0.0 (2026-12-07)
    Requires    : Windows PowerShell 5.1 (with .NET Framework 4.7.2 or later) or PowerShell 7, and the
                  Az.Accounts and Az.ApiManagement modules. Sign in with Connect-AzAccount first and
                  select the subscription with Set-AzContext, because Get-AzApiManagement has no
                  -SubscriptionId parameter. Reader or API Management Service Reader Role on the
                  instances. The permission to list secret values is not needed and not used.
    Changes     : None. Read-only. Never calls Get-AzApiManagementNamedValueSecretValue and never writes
                  the Value property. With -OutputPath it creates the CSV file and its folder.
    Network     : Azure Resource Manager, which serves the API Management management API.
    Maps to     : Plan: map-ai | Scorecard: Agent accountability | NIST CSF 2.0: PR.AA-01, ID.AM-02 |
                  NSM: 2.6
    Limitations : Covers named values only. It does not show where a named value is used in policies,
                  credentials written directly into policies or backend settings, or subscription keys.
                  The name check for plain values is a hint and misses credentials with neutral names.
                  Do not run the script with -Debug: the Az modules then print the raw HTTP responses,
                  and Microsoft's example of the list response contains the values of plain named
                  values.
    Validation  : static-checked 2026-12-07. The logic was run with mocked Az cmdlets on PowerShell 7 on
                  macOS. Not run against Azure by the maintainers.

.LINK
    https://learn.microsoft.com/en-us/azure/api-management/api-management-howto-properties

.LINK
    https://learn.microsoft.com/en-us/powershell/module/az.apimanagement/get-azapimanagement

.LINK
    https://learn.microsoft.com/en-us/powershell/module/az.apimanagement/new-azapimanagementcontext

.LINK
    https://learn.microsoft.com/en-us/powershell/module/az.apimanagement/get-azapimanagementnamedvalue

.LINK
    https://learn.microsoft.com/en-us/dotnet/api/microsoft.azure.commands.apimanagement.servicemanagement.models.psapimanagementnamedvalue

.LINK
    https://learn.microsoft.com/en-us/dotnet/api/microsoft.azure.commands.apimanagement.servicemanagement.models.psapimanagementkeyvaultentity

.LINK
    https://learn.microsoft.com/en-us/rest/api/apimanagement/named-value/list-by-service

.LINK
    https://learn.microsoft.com/azure/role-based-access-control/built-in-roles/integration#api-management-service-reader-role
#>
[CmdletBinding()]
param(
    [string]$ResourceGroupName,

    [string]$Name,

    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-PropertyValue {
    # Returns the value of a property, or $null when the object does not have it. Safe under StrictMode.
    param(
        [object]$InputObject,
        [string]$PropertyName
    )
    if ($null -eq $InputObject) { return $null }
    $property = $InputObject.PSObject.Properties[$PropertyName]
    if ($null -eq $property) { return $null }
    return $property.Value
}

if ($Name -and -not $ResourceGroupName) {
    throw 'Use -ResourceGroupName together with -Name.'
}

# Names that often belong to credentials. Used only as a hint for plain values.
$secretNamePattern = '(?i)(key|secret|password|pwd|token|credential|connectionstring|sas)'
# A Key Vault secret identifier that ends in /secrets/<name>/<version> is pinned to one version.
$pinnedVersionPattern = '/secrets/[^/]+/[^/]+/?$'

$results = New-Object -TypeName System.Collections.Generic.List[object]

try {
    if ($Name) {
        $services = @(Get-AzApiManagement -ResourceGroupName $ResourceGroupName -Name $Name)
    }
    elseif ($ResourceGroupName) {
        $services = @(Get-AzApiManagement -ResourceGroupName $ResourceGroupName)
    }
    else {
        $services = @(Get-AzApiManagement)
    }
}
catch {
    throw ('Could not list API Management instances: {0}' -f $_.Exception.Message)
}
Write-Verbose -Message ('{0} API Management instance(s) to read.' -f $services.Count)

foreach ($service in $services) {
    $serviceName = [string](Get-PropertyValue -InputObject $service -PropertyName 'Name')
    $serviceGroup = [string](Get-PropertyValue -InputObject $service -PropertyName 'ResourceGroupName')
    # The resource ID has the form /subscriptions/<id>/resourceGroups/<name>/providers/...
    $idParts = ([string](Get-PropertyValue -InputObject $service -PropertyName 'Id')) -split '/'
    if ($idParts.Count -gt 2) { $serviceSubscription = $idParts[2] } else { $serviceSubscription = '' }

    try {
        Write-Verbose -Message ('Listing named values in {0}.' -f $serviceName)
        $context = New-AzApiManagementContext -ResourceGroupName $serviceGroup -ServiceName $serviceName
        $namedValues = @(Get-AzApiManagementNamedValue -Context $context)
    }
    catch {
        Write-Warning -Message ('Could not list named values in {0}: {1}' -f $serviceName, $_.Exception.Message)
        $results.Add([pscustomobject]@{
                SubscriptionId           = $serviceSubscription
                ResourceGroupName        = $serviceGroup
                ServiceName              = $serviceName
                NamedValueId             = ''
                DisplayName              = ''
                StorageType              = ''
                Secret                   = $null
                KeyVaultSecretIdentifier = ''
                KeyVaultIdentity         = ''
                KeyVaultLastStatus       = ''
                Tags                     = ''
                Status                   = 'NotRead'
                Findings                 = ''
                Message                  = $_.Exception.Message
            })
        continue
    }

    foreach ($namedValue in $namedValues) {
        # Only metadata is read from the named value. The Value property is never used.
        $namedValueId = [string](Get-PropertyValue -InputObject $namedValue -PropertyName 'NamedValueId')
        $displayName = [string](Get-PropertyValue -InputObject $namedValue -PropertyName 'Name')
        $isSecret = [bool](Get-PropertyValue -InputObject $namedValue -PropertyName 'Secret')
        $keyVault = Get-PropertyValue -InputObject $namedValue -PropertyName 'KeyVault'
        $secretIdentifier = [string](Get-PropertyValue -InputObject $keyVault -PropertyName 'SecretIdentifier')
        $tags = Get-PropertyValue -InputObject $namedValue -PropertyName 'Tags'

        if ($secretIdentifier) { $storageType = 'KeyVault' }
        elseif ($isSecret) { $storageType = 'SecretInService' }
        else { $storageType = 'Plain' }

        $identity = ''
        $lastStatus = ''
        if ($storageType -eq 'KeyVault') {
            $clientId = [string](Get-PropertyValue -InputObject $keyVault -PropertyName 'IdentityClientId')
            if ($clientId) { $identity = 'UserAssigned ({0})' -f $clientId } else { $identity = 'SystemAssigned' }
            $status = Get-PropertyValue -InputObject $keyVault -PropertyName 'LastStatus'
            if ($null -ne $status) { $lastStatus = ConvertTo-Json -InputObject $status -Depth 2 -Compress }
        }

        $findings = New-Object -TypeName System.Collections.Generic.List[string]
        if ($storageType -eq 'SecretInService') { $findings.Add('SECRET_STORED_IN_SERVICE') }
        if ($storageType -eq 'KeyVault' -and $secretIdentifier -match $pinnedVersionPattern) { $findings.Add('KEYVAULT_VERSION_PINNED') }
        if ($storageType -eq 'Plain' -and ($displayName -match $secretNamePattern -or $namedValueId -match $secretNamePattern)) {
            $findings.Add('PLAIN_VALUE_NAME_SUGGESTS_SECRET')
        }

        $results.Add([pscustomobject]@{
                SubscriptionId           = $serviceSubscription
                ResourceGroupName        = $serviceGroup
                ServiceName              = $serviceName
                NamedValueId             = $namedValueId
                DisplayName              = $displayName
                StorageType              = $storageType
                Secret                   = $isSecret
                KeyVaultSecretIdentifier = $secretIdentifier
                KeyVaultIdentity         = $identity
                KeyVaultLastStatus       = $lastStatus
                Tags                     = (@($tags) -join ';')
                Status                   = 'Read'
                Findings                 = ($findings -join ';')
                Message                  = ''
            })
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
