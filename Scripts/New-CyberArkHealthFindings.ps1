[CmdletBinding()]
param(
    [string]$RunId = '',

    [string]$PackageRoot = '',

    [string]$CyberArkVersion = '14.6'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$ScriptDirectory = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if ([string]::IsNullOrWhiteSpace($PackageRoot)) {
    if ([string]::IsNullOrWhiteSpace($env:CYBERARK_HEALTH_OUTPUT_ROOT)) {
        $PackageRoot = 'C:\temp\Cyberark-heath'
    } else {
        $PackageRoot = $env:CYBERARK_HEALTH_OUTPUT_ROOT
    }
}

New-Item -ItemType Directory -Path $PackageRoot -Force | Out-Null
$PackageRoot = (Resolve-Path -Path $PackageRoot).Path

if ([string]::IsNullOrWhiteSpace($RunId)) {
    $latestRun = Get-ChildItem -Path (Join-Path $PackageRoot 'Evidence\Raw') -Directory |
        Where-Object { Test-Path (Join-Path $_.FullName 'run-summary.json') } |
        Sort-Object Name -Descending |
        Select-Object -First 1

    if ($latestRun) {
        $RunId = $latestRun.Name
    }
}

if ([string]::IsNullOrWhiteSpace($RunId)) {
    throw 'No completed run was found. Run Invoke-CyberArkHealthCheck.ps1 successfully first, or pass -RunId for a run that contains Evidence\Raw\<RunId>\run-summary.json.'
}

$RawRoot = Join-Path $PackageRoot "Evidence\Raw\$RunId"
$ParsedRoot = Join-Path $PackageRoot "Evidence\Parsed\$RunId"
$ReportRoot = Join-Path $PackageRoot 'Reports'

if (-not (Test-Path $RawRoot)) {
    throw "Raw evidence folder not found: $RawRoot"
}

New-Item -ItemType Directory -Path $ParsedRoot -Force | Out-Null
New-Item -ItemType Directory -Path $ReportRoot -Force | Out-Null

$Script:Findings = New-Object System.Collections.ArrayList

function Get-Severity {
    param([int]$Score)

    if ($Score -ge 20) { return 'Critical' }
    if ($Score -ge 15) { return 'High' }
    if ($Score -ge 10) { return 'Medium' }
    return 'Low'
}

function Add-Finding {
    param(
        [string]$Component,
        [string]$Description,
        [ValidateRange(1, 5)][int]$Impact,
        [ValidateRange(1, 5)][int]$Likelihood,
        [string]$Evidence,
        [string]$Recommendation,
        [string]$Sox = '',
        [string]$PciDss = '',
        [string]$Iso27001 = ''
    )

    $score = $Impact * $Likelihood
    $id = 'CA-HC-{0:000}' -f ($Script:Findings.Count + 1)
    [void]$Script:Findings.Add([pscustomobject]@{
        ID                    = $id
        Component             = $Component
        'Finding Description' = $Description
        Impact                = $Impact
        Likelihood            = $Likelihood
        'Total Score'         = $score
        Severity              = Get-Severity -Score $score
        Evidence              = $Evidence
        Recommendation        = $Recommendation
        Owner                 = 'TBD'
        Status                = 'Open'
        SOX                   = $Sox
        'PCI-DSS'             = $PciDss
        'ISO 27001'           = $Iso27001
    })
}

function Get-PropertyValue {
    param(
        $InputObject,
        [string]$Name,
        $Default = $null
    )

    if ($null -ne $InputObject -and $InputObject.PSObject.Properties.Name -contains $Name) {
        return $InputObject.$Name
    }

    return $Default
}

function Test-ServiceTokenMatch {
    param(
        [string]$Text,
        [string[]]$Tokens
    )

    foreach ($token in $Tokens) {
        if ($Text -match "(?i)(^|[^A-Za-z0-9])$token([A-Za-z0-9]|[^A-Za-z0-9]|$)") {
            return $true
        }
    }

    return $false
}

function Test-CyberArkProductServiceMatch {
    param($Service)

    $name = [string](Get-PropertyValue -InputObject $Service -Name 'Name' -Default '')
    $displayName = [string](Get-PropertyValue -InputObject $Service -Name 'DisplayName' -Default '')
    $text = "$name $displayName"

    if ($text -match '(?i)CyberArk|PVWA|Password|PrivateArk|Central Policy Manager|Privileged Session Manager') {
        return $true
    }

    return (Test-ServiceTokenMatch -Text $text -Tokens @('CPM', 'PSM'))
}

function Save-Csv {
    param($InputObject, [string]$Path)
    $items = @($InputObject | Where-Object { $null -ne $_ })
    if ($items.Count -eq 0) {
        '' | Out-File -FilePath $Path -Encoding UTF8
        return
    }

    $items | Export-Csv -Path $Path -NoTypeInformation -Encoding UTF8
}

function Read-RawApiItems {
    param([string]$Name)

    $path = Join-Path $RawRoot "pvwa-api-$Name.raw.json"
    if (-not (Test-Path $path)) {
        return @()
    }

    $raw = Get-Content -Raw -LiteralPath $path | ConvertFrom-Json
    $items = New-Object System.Collections.ArrayList

    foreach ($response in @($raw)) {
        $added = $false
        foreach ($propertyName in @('value', 'safes', 'accounts', 'Users', 'users', 'Groups', 'groups', 'Platforms', 'platforms', 'Recordings', 'recordings', 'ComponentsDetails', 'Components', 'PSMServers', 'Connectors', 'LiveSessions', 'Vaults')) {
            if ($response.PSObject.Properties.Name -contains $propertyName) {
                foreach ($item in @($response.$propertyName)) {
                    [void]$items.Add($item)
                }
                $added = $true
                break
            }
        }

        if (-not $added) {
            [void]$items.Add($response)
        }
    }

    return @($items)
}

function Convert-UnixLikeTime {
    param($Value)

    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) {
        return ''
    }

    try {
        $number = [double]$Value
        if ($number -gt 9999999999999) {
            $number = [math]::Floor($number / 1000000)
        } elseif ($number -gt 9999999999) {
            $number = [math]::Floor($number / 1000)
        }

        return ([DateTimeOffset]::FromUnixTimeSeconds([int64]$number)).LocalDateTime
    } catch {
        return ''
    }
}

function Analyze-PvwaApiSummary {
    $path = Join-Path $ParsedRoot 'pvwa-api-summary.csv'
    if (-not (Test-Path $path)) {
        return
    }

    foreach ($row in @(Import-Csv $path)) {
        if ($row.Status -ne 'Failed') {
            continue
        }

        $failureType = Get-PropertyValue -InputObject $row -Name 'FailureType' -Default 'ApiFailed'
        $component = Get-PropertyValue -InputObject $row -Name 'Component' -Default 'PVWA'
        $message = Get-PropertyValue -InputObject $row -Name 'Message' -Default 'PVWA REST API collection failed.'
        $recommendation = Get-PropertyValue -InputObject $row -Name 'Recommendation' -Default 'Review PVWA, Vault, authentication, authorization, TLS, and network health.'
        $impact = Get-PropertyValue -InputObject $row -Name 'Impact' -Default ''

        if ([string]::IsNullOrWhiteSpace([string]$impact)) {
            $impact = if ($failureType -match 'VaultUnavailable|PVWAServiceUnavailable|ApiTimeout|NetworkUnavailable') { 5 } else { 4 }
        }

        Add-Finding -Component $component -Description "${failureType}: $message" -Impact ([int]$impact) -Likelihood 4 -Evidence 'pvwa-api-summary.csv; collection-errors.json' -Recommendation $recommendation
    }
}

function Analyze-SystemHealth {
    $summary = @()
    $path = Join-Path $ParsedRoot 'pvwa-api-SystemHealthSummary.csv'
    if (Test-Path $path) {
        $summary = @(Import-Csv $path)
    }

    foreach ($component in $summary) {
        $connected = [int](Get-PropertyValue -InputObject $component -Name 'ConnectedComponentCount' -Default 0)
        $total = [int](Get-PropertyValue -InputObject $component -Name 'ComponentTotalCount' -Default 0)
        $name = Get-PropertyValue -InputObject $component -Name 'ComponentName' -Default 'Unknown component'

        if ($total -gt 0 -and $connected -lt $total) {
            Add-Finding -Component $name -Description "$name system health shows $connected of $total components connected." -Impact 5 -Likelihood 4 -Evidence 'pvwa-api-SystemHealthSummary.csv' -Recommendation "Restore connectivity for disconnected $name components and verify component users can log on."
        }
    }

    $detailFiles = Get-ChildItem -Path $ParsedRoot -File -Filter 'pvwa-api-SystemHealthDetails-*.csv' -ErrorAction SilentlyContinue
    $componentVersions = New-Object System.Collections.ArrayList

    foreach ($file in $detailFiles) {
        $component = ($file.BaseName -replace '^pvwa-api-SystemHealthDetails-', '')
        foreach ($row in @(Import-Csv -LiteralPath $file.FullName)) {
            $isLoggedOn = Get-PropertyValue -InputObject $row -Name 'IsLoggedOn'
            $ip = Get-PropertyValue -InputObject $row -Name 'ComponentIP' -Default 'unknown IP'
            $user = Get-PropertyValue -InputObject $row -Name 'ComponentUserName' -Default 'unknown user'
            $version = Get-PropertyValue -InputObject $row -Name 'ComponentVersion' -Default ''

            [void]$componentVersions.Add([pscustomobject]@{
                Component = $component
                IP        = $ip
                UserName  = $user
                Version   = $version
                IsLoggedOn = $isLoggedOn
            })

            if ([string]$isLoggedOn -eq 'False') {
                Add-Finding -Component $component -Description "$component component is not logged on: $ip / $user." -Impact 5 -Likelihood 4 -Evidence $file.Name -Recommendation "Investigate component user logon and restore $component connectivity."
            }
        }
    }

    Save-Csv -InputObject $componentVersions -Path (Join-Path $ParsedRoot 'component-version-inventory.csv')

    foreach ($row in @($componentVersions)) {
        if ($row.Version -match '^14\.2' -and $CyberArkVersion -match '^14\.6') {
            Add-Finding -Component $row.Component -Description "$($row.Component) component version $($row.Version) differs from the target environment version $CyberArkVersion." -Impact 3 -Likelihood 3 -Evidence 'component-version-inventory.csv' -Recommendation 'Validate CyberArk support compatibility and include this component in the upgrade/readiness plan.'
        }
    }
}

function Analyze-Accounts {
    $accounts = @(Read-RawApiItems -Name 'Accounts')
    if ($accounts.Count -eq 0) {
        return
    }

    $accountRows = foreach ($account in $accounts) {
        $secretManagement = Get-PropertyValue -InputObject $account -Name 'secretManagement'
        [pscustomobject]@{
            SafeName       = Get-PropertyValue -InputObject $account -Name 'safeName'
            AccountName    = Get-PropertyValue -InputObject $account -Name 'name'
            UserName       = Get-PropertyValue -InputObject $account -Name 'userName'
            Address        = Get-PropertyValue -InputObject $account -Name 'address'
            PlatformId     = Get-PropertyValue -InputObject $account -Name 'platformId'
            AutoManaged    = Get-PropertyValue -InputObject $secretManagement -Name 'automaticManagementEnabled'
            Status         = Get-PropertyValue -InputObject $secretManagement -Name 'status'
            ManualReason   = Get-PropertyValue -InputObject $secretManagement -Name 'manualManagementReason'
            LastModified   = Convert-UnixLikeTime -Value (Get-PropertyValue -InputObject $secretManagement -Name 'lastModifiedTime')
        }
    }

    Save-Csv -InputObject $accountRows -Path (Join-Path $ParsedRoot 'accounts-management-status.csv')

    $failed = @($accountRows | Where-Object {
        [string]$_.AutoManaged -eq 'False' -or
        $_.Status -eq 'failure'
    })

    Save-Csv -InputObject $failed -Path (Join-Path $ParsedRoot 'accounts-failed-or-unmanaged.csv')

    if ($accounts.Count -gt 0 -and $failed.Count -gt 0) {
        $percent = [math]::Round(($failed.Count / $accounts.Count) * 100, 1)
        $impact = if ($percent -ge 25) { 4 } else { 3 }
        $likelihood = if ($percent -ge 25) { 4 } else { 3 }
        Add-Finding -Component 'CPM' -Description "$($failed.Count) of $($accounts.Count) accounts ($percent percent) are failed or unmanaged by CPM." -Impact $impact -Likelihood $likelihood -Evidence 'accounts-failed-or-unmanaged.csv' -Recommendation 'Review failed CPM accounts, remediate root causes, and restore automatic password management.' -Sox 'ITGC Access Control' -PciDss '7.2' -Iso27001 'A.9.2.3'
    }

    $maxRetries = @($failed | Where-Object { $_.ManualReason -eq '(CPM)MaxRetries' })
    if ($maxRetries.Count -gt 0) {
        Add-Finding -Component 'CPM' -Description "$($maxRetries.Count) accounts are disabled from automatic CPM management due to MaxRetries." -Impact 4 -Likelihood 4 -Evidence 'accounts-failed-or-unmanaged.csv' -Recommendation 'Prioritize MaxRetries accounts, validate target connectivity/credentials/platform settings, and resume CPM management.'
    }
}

function Analyze-Services {
    $path = Join-Path $ParsedRoot 'local-services.csv'
    if (-not (Test-Path $path)) {
        return
    }

    foreach ($service in @(Import-Csv $path)) {
        if ((Test-CyberArkProductServiceMatch -Service $service) -and $service.Status -ne 'Running' -and $service.StartType -eq 'Automatic') {
            Add-Finding -Component 'CyberArk' -Description "Automatic CyberArk-related service is not running: $($service.DisplayName)." -Impact 3 -Likelihood 4 -Evidence 'local-services.csv' -Recommendation 'Confirm whether this service is expected to run on this server; start and troubleshoot it if required.'
        }
    }
}

function Analyze-RemoteCollection {
    $path = Join-Path $RawRoot 'collection-errors.json'
    if (-not (Test-Path $path)) {
        return
    }

    $parsedErrors = Get-Content -Raw -LiteralPath $path | ConvertFrom-Json
    $errors = foreach ($errorItem in $parsedErrors) { $errorItem }
    $winrmErrors = @($errors | Where-Object { $_.Area -match '^RemoteWindows:' })

    if ($winrmErrors.Count -gt 0) {
        $messages = ($winrmErrors | ForEach-Object { [string]$_.Message }) -join ' '
        if ($messages -match 'Access is denied') {
            $reason = 'due to access denied'
            $recommendation = 'Rerun with a Windows/WinRM credential that has local administrative rights on the affected CPM/PSM server, or collect that server manually using the runbook.'
        } elseif ($messages -match 'user name or password is incorrect') {
            $reason = 'due to invalid Windows/WinRM credentials'
            $recommendation = 'Rerun with the correct Windows/domain credential for remote PowerShell inventory.'
        } elseif ($messages -match 'TrustedHosts|CannotUseIPAddress|IP address') {
            $reason = 'likely due to WinRM authentication by IP address'
            $recommendation = 'Rerun using DNS names/FQDNs with -RemoteCredential, or configure an approved WinRM TrustedHosts approach for the assessment window.'
        } else {
            $reason = 'due to a WinRM connection or authorization issue'
            $recommendation = 'Review collection-errors.json and rerun remote inventory after resolving the WinRM connection or authorization issue.'
        }

        Add-Finding -Component 'Collection Gap' -Description "Remote Windows inventory failed for $($winrmErrors.Count) server(s), $reason." -Impact 2 -Likelihood 4 -Evidence 'collection-errors.json' -Recommendation $recommendation
    }
}

function Analyze-PsmServers {
    $summaryPath = Join-Path $ParsedRoot 'pvwa-api-SystemHealthSummary.csv'
    $psmPath = Join-Path $ParsedRoot 'pvwa-api-PSMServers.csv'

    if (-not (Test-Path $summaryPath) -or -not (Test-Path $psmPath)) {
        return
    }

    $summary = @(Import-Csv $summaryPath | Where-Object { $_.ComponentID -eq 'SessionManagement' } | Select-Object -First 1)
    $psmServers = @(Import-Csv $psmPath)

    if ($summary.Count -gt 0 -and $psmServers.Count -gt 0) {
        $connected = [int]$summary[0].ConnectedComponentCount
        if ($psmServers.Count -gt $connected) {
            Add-Finding -Component 'PSM' -Description "PVWA lists $($psmServers.Count) PSM server definition(s), while System Health shows $connected active SessionManagement component(s)." -Impact 3 -Likelihood 3 -Evidence 'pvwa-api-PSMServers.csv; pvwa-api-SystemHealthSummary.csv' -Recommendation 'Validate whether duplicate or stale PSM server definitions exist and remove or remediate any inactive entries.'
        }
    }
}

function Analyze-CpmLogs {
    $sampleRoot = Join-Path $RawRoot 'log-samples'
    if (-not (Test-Path $sampleRoot)) {
        return
    }

    $files = @(Get-ChildItem -Path $sampleRoot -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match 'pm_error|pm\.log|Casos\.Error|PMTrace|CACPMScanner' })

    $rows = New-Object System.Collections.ArrayList
    $patterns = @(
        'ITACM062S Communication error',
        'ITACM012S',
        'CACPM673E',
        'CACPM724E',
        'CACPM761E',
        'CACPM081E',
        'CACPM049E',
        'Timeout',
        'Access Denied'
    )

    foreach ($file in $files) {
        foreach ($pattern in $patterns) {
            $count = @(Select-String -LiteralPath $file.FullName -Pattern ([regex]::Escape($pattern)) -ErrorAction SilentlyContinue).Count
            if ($count -gt 0) {
                [void]$rows.Add([pscustomobject]@{
                    File    = $file.Name
                    Pattern = $pattern
                    Count   = $count
                })
            }
        }
    }

    Save-Csv -InputObject $rows -Path (Join-Path $ParsedRoot 'cpm-log-error-summary.csv')

    $communicationCount = @($rows | Where-Object { $_.Pattern -eq 'ITACM062S Communication error' } | Measure-Object -Property Count -Sum).Sum
    $timeoutCount = @($rows | Where-Object { $_.Pattern -eq 'Timeout' } | Measure-Object -Property Count -Sum).Sum

    if ($communicationCount -ge 100) {
        Add-Finding -Component 'CPM' -Description "CPM logs contain $communicationCount Vault communication errors in sampled logs." -Impact 4 -Likelihood 4 -Evidence 'cpm-log-error-summary.csv; log-samples' -Recommendation 'Review CPM-to-Vault communication, Vault service responses, policy service availability, and recurring CPM task failures.'
    }

    if ($timeoutCount -ge 100) {
        Add-Finding -Component 'CPM' -Description "CPM logs contain $timeoutCount timeout errors in sampled logs." -Impact 3 -Likelihood 4 -Evidence 'cpm-log-error-summary.csv; log-samples' -Recommendation 'Review target connectivity, platform settings, domain reachability, and CPM capacity for recurring timeout patterns.'
    }
}

function Test-SafePermission {
    param(
        [string]$PermissionText,
        [string]$PermissionName
    )

    return ($PermissionText -match ([regex]::Escape($PermissionName) + '=True'))
}

function Analyze-SafeMembers {
    $path = Join-Path $ParsedRoot 'pvwa-api-safe-members.csv'
    if (-not (Test-Path $path)) {
        return
    }

    $members = @(Import-Csv -LiteralPath $path)
    if ($members.Count -eq 0) {
        return
    }

    $review = foreach ($member in $members) {
        $permissionText = [string](Get-PropertyValue -InputObject $member -Name 'permissions' -Default '')
        [pscustomobject]@{
            SafeName                  = Get-PropertyValue -InputObject $member -Name 'SafeName'
            MemberName                = Get-PropertyValue -InputObject $member -Name 'memberName'
            MemberType                = Get-PropertyValue -InputObject $member -Name 'memberType'
            IsPredefinedUser          = Get-PropertyValue -InputObject $member -Name 'isPredefinedUser'
            MembershipExpirationDate  = Get-PropertyValue -InputObject $member -Name 'membershipExpirationDate'
            UseAccounts               = Test-SafePermission -PermissionText $permissionText -PermissionName 'useAccounts'
            RetrieveAccounts          = Test-SafePermission -PermissionText $permissionText -PermissionName 'retrieveAccounts'
            ListAccounts              = Test-SafePermission -PermissionText $permissionText -PermissionName 'listAccounts'
            AddAccounts               = Test-SafePermission -PermissionText $permissionText -PermissionName 'addAccounts'
            UpdateAccountContent      = Test-SafePermission -PermissionText $permissionText -PermissionName 'updateAccountContent'
            UpdateAccountProperties   = Test-SafePermission -PermissionText $permissionText -PermissionName 'updateAccountProperties'
            DeleteAccounts            = Test-SafePermission -PermissionText $permissionText -PermissionName 'deleteAccounts'
            ManageSafe                = Test-SafePermission -PermissionText $permissionText -PermissionName 'manageSafe'
            ManageSafeMembers         = Test-SafePermission -PermissionText $permissionText -PermissionName 'manageSafeMembers'
            BackupSafe                = Test-SafePermission -PermissionText $permissionText -PermissionName 'backupSafe'
            ViewAuditLog              = Test-SafePermission -PermissionText $permissionText -PermissionName 'viewAuditLog'
            ViewSafeMembers           = Test-SafePermission -PermissionText $permissionText -PermissionName 'viewSafeMembers'
            AccessWithoutConfirmation = Test-SafePermission -PermissionText $permissionText -PermissionName 'accessWithoutConfirmation'
        }
    }

    $reviewPath = Join-Path $ParsedRoot 'safe-member-permission-review.csv'
    Save-Csv -InputObject $review -Path $reviewPath

    $adminGrants = @($review | Where-Object {
        [string]$_.IsPredefinedUser -ne 'True' -and
        ($_.ManageSafe -or $_.ManageSafeMembers -or $_.BackupSafe)
    })
    Save-Csv -InputObject $adminGrants -Path (Join-Path $ParsedRoot 'safe-member-admin-grants.csv')

    $accessWithoutConfirmation = @($review | Where-Object { $_.AccessWithoutConfirmation })
    Save-Csv -InputObject $accessWithoutConfirmation -Path (Join-Path $ParsedRoot 'safe-member-access-without-confirmation.csv')

    $broadMembers = @($adminGrants |
        Group-Object MemberName |
        Where-Object { $_.Count -ge 5 } |
        Sort-Object Count -Descending |
        ForEach-Object {
            [pscustomobject]@{
                MemberName = $_.Name
                SafeCount  = $_.Count
                Safes      = (($_.Group | Select-Object -ExpandProperty SafeName -Unique) -join '; ')
            }
        })
    Save-Csv -InputObject $broadMembers -Path (Join-Path $ParsedRoot 'safe-member-broad-admins.csv')

    $wildcardMembers = @($review | Where-Object {
        $_.MemberName -eq '*' -or
        $_.MemberName -match '^(Everyone|Authenticated Users|Domain Users)$'
    })
    Save-Csv -InputObject $wildcardMembers -Path (Join-Path $ParsedRoot 'safe-member-wildcards.csv')

    if ($wildcardMembers.Count -gt 0) {
        Add-Finding -Component 'Safe Governance' -Description "$($wildcardMembers.Count) safe member entries use wildcard or broad built-in principals." -Impact 5 -Likelihood 4 -Evidence 'safe-member-wildcards.csv' -Recommendation 'Remove wildcard/broad principals and replace them with approved least-privilege groups.' -Sox 'ITGC Access Control' -PciDss '7.1.2, 7.2' -Iso27001 'A.9.1.2, A.9.2.3'
    }

    if ($adminGrants.Count -ge 20) {
        Add-Finding -Component 'Safe Governance' -Description "$($adminGrants.Count) safe membership entries grant safe administration permissions such as Manage Safe, Manage Safe Members, or Backup Safe." -Impact 4 -Likelihood 4 -Evidence 'safe-member-admin-grants.csv' -Recommendation 'Review safe administration grants, remove unnecessary owners/admins, and use role-based groups with documented ownership.' -Sox 'ITGC Access Control' -PciDss '7.1.2, 7.2' -Iso27001 'A.9.1.2, A.9.2.3'
    } elseif ($adminGrants.Count -gt 0) {
        Add-Finding -Component 'Safe Governance' -Description "$($adminGrants.Count) safe membership entries grant safe administration permissions." -Impact 3 -Likelihood 3 -Evidence 'safe-member-admin-grants.csv' -Recommendation 'Review safe administration grants and remove unnecessary privileges.'
    }

    if ($accessWithoutConfirmation.Count -ge 10) {
        Add-Finding -Component 'Safe Governance' -Description "$($accessWithoutConfirmation.Count) safe membership entries allow access without confirmation." -Impact 4 -Likelihood 4 -Evidence 'safe-member-access-without-confirmation.csv' -Recommendation 'Confirm dual-control requirements and remove Access Without Confirmation where approval workflow should apply.' -Sox 'ITGC Access Control' -PciDss '7.2' -Iso27001 'A.9.4.2'
    } elseif ($accessWithoutConfirmation.Count -gt 0) {
        Add-Finding -Component 'Safe Governance' -Description "$($accessWithoutConfirmation.Count) safe membership entries allow access without confirmation." -Impact 3 -Likelihood 3 -Evidence 'safe-member-access-without-confirmation.csv' -Recommendation 'Validate whether Access Without Confirmation is justified for each safe.'
    }

    foreach ($broadMember in $broadMembers) {
        Add-Finding -Component 'Safe Governance' -Description "$($broadMember.MemberName) has safe administration permissions on $($broadMember.SafeCount) safes." -Impact 3 -Likelihood 4 -Evidence 'safe-member-broad-admins.csv' -Recommendation 'Validate whether this broad administrative scope is required; prefer group-based least privilege and documented safe ownership.'
    }
}

Analyze-PvwaApiSummary
Analyze-SystemHealth
Analyze-Accounts
Analyze-Services
Analyze-RemoteCollection
Analyze-PsmServers
Analyze-CpmLogs
Analyze-SafeMembers

$findingsPath = Join-Path $ParsedRoot 'FindingsRegister.csv'
Save-Csv -InputObject ($Script:Findings | Sort-Object @{Expression = 'Total Score'; Descending = $true}, ID) -Path $findingsPath

$summaryPath = Join-Path $ReportRoot "FindingsSummary-$RunId.md"
$severityCounts = $Script:Findings | Group-Object Severity | Sort-Object Name | ForEach-Object {
    "- $($_.Name): $($_.Count)"
}

$topFindings = $Script:Findings |
    Sort-Object @{Expression = 'Total Score'; Descending = $true}, ID |
    Select-Object -First 10 |
    ForEach-Object { "- $($_.Severity) [$($_.Component)] $($_.'Finding Description')" }

$summaryLines = @(
    '# CyberArk Health Findings Summary',
    '',
    "Run ID: $RunId",
    '',
    '## Severity Counts',
    ''
)
$summaryLines += $severityCounts
$summaryLines += @(
    '',
    '## Top Findings',
    ''
)
$summaryLines += $topFindings
$summaryLines += @(
    '',
    '## Files',
    '',
    "- Findings register: $findingsPath",
    "- Parsed evidence: $ParsedRoot",
    "- Raw evidence: $RawRoot"
)

$summaryLines | Out-File -FilePath $summaryPath -Encoding UTF8

[pscustomobject]@{
    RunId        = $RunId
    Findings    = $Script:Findings.Count
    FindingsCsv = $findingsPath
    Summary     = $summaryPath
}
