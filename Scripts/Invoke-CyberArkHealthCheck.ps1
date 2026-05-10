[CmdletBinding()]
param(
    [ValidateSet('LocalOnly', 'ApiOnly', 'Full', 'Safer')]
    [string]$CollectionMode = 'LocalOnly',

    [string]$PvwaUrl = '',

    [ValidateSet('CyberArk', 'LDAP', 'RADIUS')]
    [string]$AuthType = 'CyberArk',

    [string]$CyberArkVersion = '',

    [string]$EnvironmentName = '',

    [string]$VaultServer = '',

    [string[]]$CPMServers = @(),

    [string[]]$PSMServers = @(),

    [string[]]$PSMPServers = @(),

    [string[]]$PTAServers = @(),

    [string]$OutputRoot = '',

    [switch]$Interactive,

    [System.Management.Automation.PSCredential]$RemoteCredential,

    [System.Management.Automation.PSCredential]$PvwaCredential,

    [switch]$PromptRemoteCredential,

    [switch]$GenerateReport,

    [switch]$CollectSafeMembers,

    [switch]$SkipLogSamples,

    [switch]$SkipPvwaPreflight,

    [int]$LogTailLines = 2000,

    [int]$EventLogDays = 7,

    [int]$MaxEvents = 500,

    [int]$TcpTimeoutMilliseconds = 2500,

    [ValidateRange(5, 600)]
    [int]$ApiTimeoutSeconds = 60
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
} catch {
    # Older hosts may not expose this enum cleanly. Continue with system defaults.
}

$ScriptDirectory = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if ([string]::IsNullOrWhiteSpace($OutputRoot)) {
    if ([string]::IsNullOrWhiteSpace($env:CYBERARK_HEALTH_OUTPUT_ROOT)) {
        $OutputRoot = 'C:\temp\Cyberark-heath'
    } else {
        $OutputRoot = $env:CYBERARK_HEALTH_OUTPUT_ROOT
    }
}

New-Item -ItemType Directory -Path $OutputRoot -Force | Out-Null
$PackageRoot = (Resolve-Path -Path $OutputRoot).Path
$RunId = Get-Date -Format 'yyyyMMdd-HHmmss'
$RawRoot = Join-Path $PackageRoot "Evidence\Raw\$RunId"
$ParsedRoot = Join-Path $PackageRoot "Evidence\Parsed\$RunId"
$ReportRoot = Join-Path $PackageRoot 'Reports'
$LogRoot = Join-Path $PackageRoot 'Logs'
$Script:LogPath = Join-Path $LogRoot "CyberArkHealthCheck-$RunId.log"
$Script:Errors = New-Object System.Collections.ArrayList
$Script:Findings = New-Object System.Collections.ArrayList
$Script:Summary = [ordered]@{}

foreach ($dir in @($RawRoot, $ParsedRoot, $ReportRoot, $LogRoot)) {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
}

function Write-HealthLog {
    param(
        [string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR')]
        [string]$Level = 'INFO'
    )

    $line = '{0} [{1}] {2}' -f (Get-Date -Format 's'), $Level, $Message
    Write-Host $line
    Add-Content -Path $Script:LogPath -Value $line
}

function ConvertTo-SafeFileName {
    param([string]$Name)
    return (($Name -replace '[\\/:*?"<>|]', '_') -replace '\s+', '_')
}

function ConvertTo-StringList {
    param([AllowNull()]$Value)

    if ($null -eq $Value) {
        return
    }

    $text = [string]$Value
    if ([string]::IsNullOrWhiteSpace($text)) {
        return
    }

    foreach ($item in ($text -split ',')) {
        $trimmed = $item.Trim()
        if (-not [string]::IsNullOrWhiteSpace($trimmed)) {
            [string]$trimmed
        }
    }
}

function Test-IsElevated {
    try {
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
        return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Read-OptionalText {
    param(
        [string]$Prompt,
        [string]$CurrentValue = ''
    )

    if (-not [string]::IsNullOrWhiteSpace($CurrentValue)) {
        return $CurrentValue
    }

    return Read-Host $Prompt
}

function Read-RequiredText {
    param(
        [string]$Prompt,
        [string]$CurrentValue = ''
    )

    if (-not [string]::IsNullOrWhiteSpace($CurrentValue)) {
        return $CurrentValue
    }

    do {
        $value = Read-Host $Prompt
    } until (-not [string]::IsNullOrWhiteSpace($value))

    return $value
}

function Read-PvwaCredential {
    if ($script:PvwaCredential) {
        return $script:PvwaCredential
    }

    Write-Host ''
    Write-Host "CyberArk/PVWA REST API credential required for $AuthType authentication to $PvwaUrl"
    Write-Host 'Password requested here: CyberArk/PVWA account password. This is not the Windows/WinRM remote server password.'
    Write-Host 'The password may not display while you type. Press Enter after typing it.'

    $username = Read-RequiredText -Prompt 'CyberArk/PVWA username'
    $password = Read-Host 'CyberArk/PVWA password' -AsSecureString

    if (-not $password -or $password.Length -eq 0) {
        throw 'CyberArk/PVWA password was not supplied.'
    }

    return [System.Management.Automation.PSCredential]::new($username, $password)
}

function Read-RemoteInventoryCredential {
    if ($script:RemoteCredential) {
        return $script:RemoteCredential
    }

    $targets = @($script:CPMServers + $script:PSMServers) |
        Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } |
        Select-Object -Unique
    $targetText = if ($targets) { $targets -join ', ' } else { 'the CPM/PSM servers' }

    Write-Host ''
    Write-Host "Windows/WinRM remote inventory credential required for $targetText"
    Write-Host 'Password requested here: Windows/domain account password for remote PowerShell inventory. This is not the CyberArk/PVWA API password.'
    Write-Host 'The password may not display while you type. Press Enter after typing it.'

    $username = Read-RequiredText -Prompt 'Windows/WinRM username'
    $password = Read-Host 'Windows/WinRM password' -AsSecureString

    if (-not $password -or $password.Length -eq 0) {
        throw 'Windows/WinRM password was not supplied.'
    }

    return [System.Management.Automation.PSCredential]::new($username, $password)
}

function Resolve-InteractiveInputs {
    param(
        [bool]$NeedsApi,
        [bool]$NeedsRemote
    )

    if ($Interactive) {
        $script:EnvironmentName = Read-OptionalText -Prompt 'Environment name, for example Production, DR, UAT, or Lab (blank allowed)' -CurrentValue $script:EnvironmentName
        $script:CyberArkVersion = Read-OptionalText -Prompt 'CyberArk version, for example 14.6 (blank allowed)' -CurrentValue $script:CyberArkVersion
    }

    if ($NeedsApi) {
        $script:PvwaUrl = Read-RequiredText -Prompt 'PVWA URL including /PasswordVault, for example https://pvwa.example.com/PasswordVault' -CurrentValue $script:PvwaUrl
    } elseif ($Interactive) {
        $script:PvwaUrl = Read-OptionalText -Prompt 'PVWA URL including /PasswordVault, for example https://pvwa.example.com/PasswordVault (blank to skip API)' -CurrentValue $script:PvwaUrl
    }

    if ($NeedsRemote -or $Interactive) {
        if ([string]::IsNullOrWhiteSpace($script:VaultServer)) {
            $script:VaultServer = Read-OptionalText -Prompt 'Vault hostname or IP for reachability checks, for example vault01.example.com (blank to skip)' -CurrentValue $script:VaultServer
        }

        if (-not $script:CPMServers -or $script:CPMServers.Count -eq 0) {
            $script:CPMServers = [string[]]@(ConvertTo-StringList -Value (Read-Host 'CPM server hostnames/FQDNs, comma-separated, for example cpm01.example.com,cpm02.example.com (blank to skip)'))
        }

        if (-not $script:PSMServers -or $script:PSMServers.Count -eq 0) {
            $script:PSMServers = [string[]]@(ConvertTo-StringList -Value (Read-Host 'PSM server hostnames/FQDNs, comma-separated, for example psm01.example.com,psm02.example.com (blank to skip)'))
        }

        if ($Interactive -and (-not $script:PSMPServers -or $script:PSMPServers.Count -eq 0)) {
            $script:PSMPServers = [string[]]@(ConvertTo-StringList -Value (Read-Host 'PSMP server hostnames/FQDNs, comma-separated (blank to skip)'))
        }

        if ($Interactive -and (-not $script:PTAServers -or $script:PTAServers.Count -eq 0)) {
            $script:PTAServers = [string[]]@(ConvertTo-StringList -Value (Read-Host 'PTA server hostnames/FQDNs, comma-separated (blank to skip)'))
        }
    }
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

function Save-Json {
    param(
        [Parameter(Mandatory = $true)]$InputObject,
        [Parameter(Mandatory = $true)][string]$Path,
        [int]$Depth = 8
    )

    $parent = Split-Path -Path $Path -Parent
    if ($parent) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }

    $json = ConvertTo-Json -InputObject $InputObject -Depth $Depth
    if ($null -eq $json) {
        $json = 'null'
    }
    $json | Out-File -FilePath $Path -Encoding UTF8
}

function Save-Csv {
    param(
        [AllowNull()]$InputObject,
        [Parameter(Mandatory = $true)][string]$Path
    )

    $parent = Split-Path -Path $Path -Parent
    if ($parent) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }

    if ($null -eq $InputObject -or @($InputObject).Count -eq 0) {
        '' | Out-File -FilePath $Path -Encoding UTF8
        return
    }

    @($InputObject) | Export-Csv -Path $Path -NoTypeInformation -Encoding UTF8
}

function Add-CollectionError {
    param(
        [string]$Area,
        [string]$Message,
        [string]$Detail
    )

    [void]$Script:Errors.Add([pscustomobject]@{
        Time    = Get-Date
        Area    = $Area
        Message = $Message
        Detail  = $Detail
    })
}

function Get-HttpStatusCode {
    param($Exception)

    foreach ($candidate in @($Exception, $(if ($Exception) { $Exception.InnerException } else { $null }))) {
        if ($null -eq $candidate) {
            continue
        }

        $responseProperty = $candidate.PSObject.Properties['Response']
        if (-not $responseProperty -or -not $responseProperty.Value) {
            continue
        }

        $statusProperty = $responseProperty.Value.PSObject.Properties['StatusCode']
        if ($statusProperty -and $null -ne $statusProperty.Value) {
            return [int]$statusProperty.Value
        }

        if ($responseProperty.Value -is [System.Net.HttpWebResponse]) {
            return [int]$responseProperty.Value.StatusCode
        }
    }

    return $null
}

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

function Invoke-HealthStep {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$ScriptBlock
    )

    Write-HealthLog "Starting: $Name"
    try {
        $result = & $ScriptBlock
        Write-HealthLog "Completed: $Name"
        return $result
    } catch {
        Write-HealthLog "Failed: $Name - $($_.Exception.Message)" 'ERROR'
        Add-CollectionError -Area $Name -Message $_.Exception.Message -Detail ($_ | Out-String)
        return $null
    }
}

function Get-InstalledProgramInventory {
    $paths = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )

    foreach ($path in $paths) {
        Get-ItemProperty -Path $path -ErrorAction SilentlyContinue |
            Where-Object { Get-PropertyValue -InputObject $_ -Name 'DisplayName' } |
            Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation
    }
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

function Test-ServiceInventoryMatch {
    param($Service)

    $name = [string](Get-PropertyValue -InputObject $Service -Name 'Name' -Default '')
    $displayName = [string](Get-PropertyValue -InputObject $Service -Name 'DisplayName' -Default '')
    $text = "$name $displayName"

    if ($name -in @('W3SVC', 'WAS', 'IISADMIN')) {
        return $true
    }

    if ($text -match '(?i)CyberArk|PVWA|Password|PrivateArk|AIM|World Wide Web|IIS|Central Policy Manager|Privileged Session Manager') {
        return $true
    }

    return (Test-ServiceTokenMatch -Text $text -Tokens @('CPM', 'PSM'))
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

function Get-ServiceInventory {
    Get-Service |
        Where-Object { Test-ServiceInventoryMatch -Service $_ } |
        Select-Object Name, DisplayName, Status, StartType, ServiceType, CanStop
}

function Get-IisInventory {
    $inventory = [ordered]@{
        ModuleAvailable = $false
        Error           = ''
        Sites           = @()
        Bindings        = @()
        AppPools        = @()
        RequestFiltering = @()
    }

    if (-not (Get-Module -ListAvailable -Name WebAdministration)) {
        return [pscustomobject]$inventory
    }

    try {
        Import-Module WebAdministration -ErrorAction Stop
        $inventory.ModuleAvailable = $true
        $inventory.Sites = @(Get-Website | Select-Object Name, ID, State, PhysicalPath, EnabledProtocols)
        $inventory.Bindings = @(Get-WebBinding | Select-Object protocol, bindingInformation, sslFlags, ItemXPath)
        $inventory.AppPools = @(Get-ChildItem IIS:\AppPools | Select-Object Name, State, managedRuntimeVersion, managedPipelineMode, processModel)
    } catch {
        $inventory.Error = $_.Exception.Message
        return [pscustomobject]$inventory
    }

    try {
        $inventory.RequestFiltering = @(Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/security/requestFiltering' -Name * |
            Select-Object allowDoubleEscaping, allowHighBitCharacters)
    } catch {
        $inventory.RequestFiltering = @()
    }

    return [pscustomobject]$inventory
}

function Get-CertificateInventory {
    Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
        Select-Object Subject, Issuer, Thumbprint, NotBefore, NotAfter, HasPrivateKey,
            @{Name = 'DaysUntilExpiry'; Expression = { [int](New-TimeSpan -Start (Get-Date) -End $_.NotAfter).TotalDays } },
            @{Name = 'DnsNames'; Expression = { ($_.DnsNameList | ForEach-Object { $_.Unicode }) -join '; ' } }
}

function Get-SchannelInventory {
    $root = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
    $sections = @('Protocols', 'Ciphers', 'Hashes', 'KeyExchangeAlgorithms')

    foreach ($section in $sections) {
        $path = Join-Path $root $section
        if (Test-Path $path) {
            Get-ChildItem -Path $path -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
                $props = Get-ItemProperty -Path $_.PSPath -ErrorAction SilentlyContinue
                [pscustomobject]@{
                    Section           = $section
                    Path              = $_.Name
                    Enabled           = Get-PropertyValue -InputObject $props -Name 'Enabled'
                    DisabledByDefault = Get-PropertyValue -InputObject $props -Name 'DisabledByDefault'
                    Functions         = Get-PropertyValue -InputObject $props -Name 'Functions'
                }
            }
        }
    }
}

function Get-LogicalDiskInventory {
    Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" |
        Select-Object DeviceID, VolumeName, FileSystem, Size, FreeSpace,
            @{Name = 'FreePercent'; Expression = {
                if ($_.Size -gt 0) { [math]::Round(($_.FreeSpace / $_.Size) * 100, 2) } else { $null }
            } }
}

function Get-LocalAdminInventory {
    try {
        Get-LocalGroupMember -Group 'Administrators' |
            Select-Object Name,
                @{Name = 'ObjectClass'; Expression = { $_.ObjectClass.ToString() } },
                @{Name = 'PrincipalSource'; Expression = { $_.PrincipalSource.ToString() } }
    } catch {
        [pscustomobject]@{
            Name            = 'Fallback output: net localgroup administrators'
            ObjectClass     = 'Text'
            PrincipalSource = ((net localgroup administrators) -join "`n")
        }
    }
}

function Get-ListeningPortInventory {
    $processCache = @{}

    Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
        $processName = ''
        if ($_.OwningProcess -and -not $processCache.ContainsKey($_.OwningProcess)) {
            try {
                $processCache[$_.OwningProcess] = (Get-Process -Id $_.OwningProcess -ErrorAction Stop).ProcessName
            } catch {
                $processCache[$_.OwningProcess] = ''
            }
        }

        if ($_.OwningProcess) {
            $processName = $processCache[$_.OwningProcess]
        }

        [pscustomobject]@{
            LocalAddress  = $_.LocalAddress
            LocalPort     = $_.LocalPort
            OwningProcess = $_.OwningProcess
            ProcessName   = $processName
        }
    }
}

function Get-EventInventory {
    param(
        [int]$Days = 7,
        [int]$Limit = 500
    )

    $start = (Get-Date).AddDays(-1 * $Days)
    foreach ($logName in @('System', 'Application')) {
        try {
            Get-WinEvent -FilterHashtable @{ LogName = $logName; Level = 1, 2, 3; StartTime = $start } -MaxEvents $Limit |
                Select-Object @{Name = 'LogName'; Expression = { $logName } }, TimeCreated, Id, LevelDisplayName, ProviderName, Message
        } catch {
            Add-CollectionError -Area "EventLog:$logName" -Message $_.Exception.Message -Detail ($_ | Out-String)
        }
    }
}

function Get-CyberArkPathInventory {
    $candidatePaths = @(
        'C:\inetpub\wwwroot\PasswordVault',
        'C:\CyberArk',
        'C:\Program Files\CyberArk',
        'C:\Program Files (x86)\CyberArk',
        'C:\Program Files\CyberArk\Password Vault Web Access',
        'C:\Program Files (x86)\CyberArk\Password Vault Web Access',
        'C:\Program Files\CyberArk\PVWA',
        'C:\Program Files (x86)\CyberArk\PVWA',
        'C:\Program Files\CyberArk\CPM',
        'C:\Program Files (x86)\CyberArk\CPM',
        'C:\Program Files\CyberArk\Password Manager',
        'C:\Program Files (x86)\CyberArk\Password Manager',
        'C:\Program Files\CyberArk\PSM',
        'C:\Program Files (x86)\CyberArk\PSM'
    )

    foreach ($path in $candidatePaths) {
        if (Test-Path $path) {
            $item = Get-Item -LiteralPath $path -ErrorAction SilentlyContinue
            [pscustomobject]@{
                Path          = $path
                Exists        = $true
                ItemType      = $item.PSIsContainer
                LastWriteTime = $item.LastWriteTime
            }
        } else {
            [pscustomobject]@{
                Path          = $path
                Exists        = $false
                ItemType      = $null
                LastWriteTime = $null
            }
        }
    }
}

function Get-CyberArkLogFiles {
    $candidateRoots = @(
        'C:\Program Files\CyberArk',
        'C:\Program Files (x86)\CyberArk',
        'C:\inetpub\wwwroot\PasswordVault'
    )

    foreach ($root in $candidateRoots) {
        if (Test-Path $root) {
            Get-ChildItem -Path $root -Recurse -File -Include *.log, *.txt -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -match '\\Logs?\\|pm_error|pm\.log|PVWA|PSMConsole|PSMServer' } |
                Select-Object FullName, Length, LastWriteTime
        }
    }
}

function Save-LogSamples {
    param(
        [object[]]$LogFiles,
        [int]$TailLines
    )

    $sampleRoot = Join-Path $RawRoot 'log-samples'
    New-Item -ItemType Directory -Path $sampleRoot -Force | Out-Null

    foreach ($log in @($LogFiles | Sort-Object LastWriteTime -Descending | Select-Object -First 25)) {
        try {
            $safeName = ConvertTo-SafeFileName -Name $log.FullName
            $target = Join-Path $sampleRoot "$safeName.tail.txt"
            Get-Content -LiteralPath $log.FullName -Tail $TailLines -ErrorAction Stop |
                Out-File -FilePath $target -Encoding UTF8
        } catch {
            Add-CollectionError -Area 'LogSamples' -Message "Could not sample $($log.FullName): $($_.Exception.Message)" -Detail ($_ | Out-String)
        }
    }
}

function Invoke-LocalCollection {
    param([bool]$EffectiveSkipLogSamples)

    $local = [ordered]@{}

    $local.Computer = Invoke-HealthStep 'Local computer inventory' {
        [ordered]@{
            Hostname       = $env:COMPUTERNAME
            User           = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
            PowerShellElevated = Test-IsElevated
            DateCollected  = Get-Date
            OS             = Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture, LastBootUpTime, InstallDate
            ComputerSystem = Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer, Model, Domain, TotalPhysicalMemory
            Processor      = Get-CimInstance Win32_Processor | Select-Object Name, NumberOfCores, NumberOfLogicalProcessors
            IPConfig       = Get-NetIPConfiguration | Select-Object InterfaceAlias, IPv4Address, IPv6Address, DNSServer, IPv4DefaultGateway
        }
    }

    $local.Disks = Invoke-HealthStep 'Local disk inventory' { @(Get-LogicalDiskInventory) }
    $local.Services = Invoke-HealthStep 'Local CyberArk/IIS service inventory' { @(Get-ServiceInventory) }
    $local.IIS = Invoke-HealthStep 'Local IIS inventory' { Get-IisInventory }
    $local.Certificates = Invoke-HealthStep 'Local certificate inventory' { @(Get-CertificateInventory) }
    $local.Schannel = Invoke-HealthStep 'Local TLS/SChannel inventory' { @(Get-SchannelInventory) }
    $local.LocalAdmins = Invoke-HealthStep 'Local Administrators group inventory' { @(Get-LocalAdminInventory) }
    $local.ListeningPorts = Invoke-HealthStep 'Local listening ports inventory' { @(Get-ListeningPortInventory) }
    $local.InstalledPrograms = Invoke-HealthStep 'Installed program inventory' { @(Get-InstalledProgramInventory) }
    $local.Events = Invoke-HealthStep 'Recent Windows event inventory' { @(Get-EventInventory -Days $EventLogDays -Limit $MaxEvents) }
    $local.CyberArkPaths = Invoke-HealthStep 'CyberArk path inventory' { @(Get-CyberArkPathInventory) }
    $local.CyberArkLogFiles = Invoke-HealthStep 'CyberArk log file inventory' { @(Get-CyberArkLogFiles) }

    Save-Json -InputObject $local -Path (Join-Path $RawRoot 'local-inventory.json') -Depth 10
    Save-Csv -InputObject $local.Disks -Path (Join-Path $ParsedRoot 'local-disks.csv')
    Save-Csv -InputObject $local.Services -Path (Join-Path $ParsedRoot 'local-services.csv')
    Save-Csv -InputObject $local.Certificates -Path (Join-Path $ParsedRoot 'local-certificates.csv')
    Save-Csv -InputObject $local.LocalAdmins -Path (Join-Path $ParsedRoot 'local-administrators.csv')
    Save-Csv -InputObject $local.ListeningPorts -Path (Join-Path $ParsedRoot 'local-listening-ports.csv')
    Save-Csv -InputObject $local.CyberArkPaths -Path (Join-Path $ParsedRoot 'cyberark-paths.csv')
    Save-Csv -InputObject $local.CyberArkLogFiles -Path (Join-Path $ParsedRoot 'cyberark-log-files.csv')

    if (-not $EffectiveSkipLogSamples -and $local.CyberArkLogFiles) {
        Invoke-HealthStep 'CyberArk log tail samples' { Save-LogSamples -LogFiles $local.CyberArkLogFiles -TailLines $LogTailLines } | Out-Null
    }

    return [pscustomobject]$local
}

function Test-TcpPort {
    param(
        [string]$ComputerName,
        [int]$Port,
        [int]$TimeoutMilliseconds
    )

    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $async = $client.BeginConnect($ComputerName, $Port, $null, $null)
        $success = $async.AsyncWaitHandle.WaitOne($TimeoutMilliseconds, $false)
        if ($success) {
            $client.EndConnect($async)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

function Invoke-ReachabilityChecks {
    $targets = New-Object System.Collections.ArrayList

    if ($VaultServer) {
        [void]$targets.Add([pscustomobject]@{ Role = 'Vault'; Host = $VaultServer; Ports = @(1858, 443, 3389) })
    }
    foreach ($server in $CPMServers) {
        [void]$targets.Add([pscustomobject]@{ Role = 'CPM'; Host = $server; Ports = @(1858, 443, 3389, 5985, 5986) })
    }
    foreach ($server in $PSMServers) {
        [void]$targets.Add([pscustomobject]@{ Role = 'PSM'; Host = $server; Ports = @(1858, 443, 3389, 5985, 5986) })
    }
    foreach ($server in $PSMPServers) {
        [void]$targets.Add([pscustomobject]@{ Role = 'PSMP'; Host = $server; Ports = @(22, 1858, 443) })
    }
    foreach ($server in $PTAServers) {
        [void]$targets.Add([pscustomobject]@{ Role = 'PTA'; Host = $server; Ports = @(443, 22) })
    }

    $results = foreach ($target in $targets) {
        foreach ($port in $target.Ports) {
            [pscustomobject]@{
                Role      = $target.Role
                Host      = $target.Host
                Port      = $port
                Reachable = Test-TcpPort -ComputerName $target.Host -Port $port -TimeoutMilliseconds $TcpTimeoutMilliseconds
            }
        }
    }

    Save-Csv -InputObject $results -Path (Join-Path $ParsedRoot 'remote-reachability.csv')
    Save-Json -InputObject $results -Path (Join-Path $RawRoot 'remote-reachability.json')
    return @($results)
}

function Invoke-RemoteWindowsInventory {
    $servers = @($CPMServers + $PSMServers | Where-Object { $_ } | Select-Object -Unique)
    if (-not $servers) {
        return @()
    }

    $remoteScript = {
        param($RemoteEventLogDays, $RemoteMaxEvents)

        $start = (Get-Date).AddDays(-1 * $RemoteEventLogDays)
        $events = @()
        foreach ($logName in @('System', 'Application')) {
            try {
                $events += Get-WinEvent -FilterHashtable @{ LogName = $logName; Level = 1, 2, 3; StartTime = $start } -MaxEvents $RemoteMaxEvents |
                    Select-Object @{Name = 'LogName'; Expression = { $logName } }, TimeCreated, Id, LevelDisplayName, ProviderName, Message
            } catch {
            }
        }

        [pscustomobject]@{
            Hostname       = $env:COMPUTERNAME
            CollectedAt    = (Get-Date).ToString('o')
            OS             = Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture,
                @{Name = 'LastBootUpTime'; Expression = { $_.LastBootUpTime.ToString('o') } }
            ComputerSystem = Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer, Model, Domain, TotalPhysicalMemory
            Disks          = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" |
                Select-Object DeviceID, VolumeName, FileSystem, Size, FreeSpace,
                    @{Name = 'FreePercent'; Expression = {
                        if ($_.Size -gt 0) { [math]::Round(($_.FreeSpace / $_.Size) * 100, 2) } else { $null }
                    } })
            Services       = @(Get-Service |
                Where-Object {
                    $_.Name -match 'CyberArk|PVWA|Password|AIM|IIS|W3SVC|WAS|CPM|PSM|TermService' -or
                    $_.DisplayName -match 'CyberArk|PVWA|Password|AIM|World Wide Web|IIS|CPM|PSM|Remote Desktop'
                } |
                Select-Object Name, DisplayName,
                    @{Name = 'Status'; Expression = { $_.Status.ToString() } },
                    @{Name = 'StartType'; Expression = { $_.StartType.ToString() } })
            LocalAdmins    = @(try {
                Get-LocalGroupMember -Group 'Administrators' |
                    Select-Object Name,
                        @{Name = 'ObjectClass'; Expression = { $_.ObjectClass.ToString() } },
                        @{Name = 'PrincipalSource'; Expression = { $_.PrincipalSource.ToString() } }
            } catch { @() })
            Events         = $events
        }
    }

    $results = foreach ($server in $servers) {
        Write-HealthLog "Attempting remote Windows inventory for $server"
        try {
            $invokeParams = @{
                ComputerName = $server
                ScriptBlock  = $remoteScript
                ArgumentList = @($EventLogDays, $MaxEvents)
                ErrorAction  = 'Stop'
            }
            if ($RemoteCredential) {
                $invokeParams.Credential = $RemoteCredential
            }

            $result = Invoke-Command @invokeParams
            [pscustomobject]@{
                Server = $server
                Status = 'Success'
                Data   = $result
                Error  = ''
            }
        } catch {
            Write-HealthLog "Remote Windows inventory failed for $server - $($_.Exception.Message)" 'WARN'
            Add-CollectionError -Area "RemoteWindows:$server" -Message $_.Exception.Message -Detail ($_ | Out-String)
            [pscustomobject]@{
                Server = $server
                Status = 'Failed'
                Data   = $null
                Error  = $_.Exception.Message
            }
        }
    }

    Save-Json -InputObject $results -Path (Join-Path $RawRoot 'remote-windows-inventory.json') -Depth 10
    return @($results)
}

function Get-PvwaBaseUrl {
    param([string]$Url)
    return $Url.TrimEnd('/')
}

function Get-PvwaUri {
    param([string]$Path)

    $base = Get-PvwaBaseUrl -Url $PvwaUrl
    return '{0}/{1}' -f $base, $Path.TrimStart('/')
}

function Test-PvwaApiPreflight {
    $uri = Get-PvwaUri -Path "/API/Auth/$AuthType/Logon"
    $timeout = [Math]::Min($ApiTimeoutSeconds, 15)

    Write-HealthLog "Testing PVWA API endpoint response at $uri with timeout ${timeout}s"

    try {
        $response = Invoke-WebRequest -Method Get -Uri $uri -UseBasicParsing -TimeoutSec $timeout -ErrorAction Stop
        Write-HealthLog "PVWA API endpoint responded to preflight with HTTP $($response.StatusCode)"
        return $true
    } catch {
        $statusCode = Get-HttpStatusCode -Exception $_.Exception
        if ($statusCode) {
            Write-HealthLog "PVWA API endpoint responded to preflight with HTTP $statusCode"
            return $true
        }

        $message = "PVWA API endpoint did not return an HTTP response within ${timeout}s - $($_.Exception.Message)"
        Write-HealthLog $message 'WARN'
        Add-CollectionError -Area 'PVWA API preflight' -Message $message -Detail ($_ | Out-String)
        return $false
    }
}

function Get-PvwaApiFailureInfo {
    param(
        [string]$Message,
        [Nullable[int]]$StatusCode = $null
    )

    $text = if ($Message) { $Message } else { 'Unknown PVWA API failure.' }

    if ($StatusCode -eq 401 -or $text -match 'unauthorized|invalid.*credential|authentication.*fail|PASWS013E') {
        return [pscustomobject]@{
            FailureType    = 'AuthenticationFailed'
            Summary        = "PVWA API authentication failed: $text"
            Recommendation = 'Confirm the CyberArk/PVWA username, password, authentication type, account status, and allowed authentication method.'
            Component      = 'PVWA'
            Impact         = 4
        }
    }

    if ($StatusCode -eq 403 -or $text -match 'forbidden|not authorized|permission|PASWS011E') {
        return [pscustomobject]@{
            FailureType    = 'AuthorizationFailed'
            Summary        = "PVWA API authorization failed: $text"
            Recommendation = 'Confirm the account has the required CyberArk permissions for health-check exports, including Safes, Accounts, Users, Platforms, and System Health.'
            Component      = 'PVWA'
            Impact         = 4
        }
    }

    if ($StatusCode -eq 503 -or $text -match '503|service unavailable|application pool') {
        return [pscustomobject]@{
            FailureType    = 'PVWAServiceUnavailable'
            Summary        = "PVWA service is unavailable: $text"
            Recommendation = 'Check IIS site/application pool state, PVWA services, Windows event logs, and PVWA logs before rerunning API collection.'
            Component      = 'PVWA'
            Impact         = 5
        }
    }

    if ($StatusCode -ge 500 -or $text -match 'Vault|server error|internal server error|PASWS') {
        return [pscustomobject]@{
            FailureType    = 'VaultOrPvwaBackendError'
            Summary        = "PVWA API returned a backend error: $text"
            Recommendation = 'Validate Vault availability, Vault listener port 1858, PVWA-to-Vault connectivity, PVWA logs, and component health.'
            Component      = 'Vault'
            Impact         = 5
        }
    }

    if ($text -match 'timed out|timeout|operation has timed out') {
        return [pscustomobject]@{
            FailureType    = 'ApiTimeout'
            Summary        = "PVWA API request timed out: $text"
            Recommendation = 'Check Vault availability, PVWA application responsiveness, IIS queues, firewall/session inspection, and rerun with a larger -ApiTimeoutSeconds only after service health is confirmed.'
            Component      = 'PVWA'
            Impact         = 5
        }
    }

    if ($text -match 'trust relationship|certificate|SSL|TLS|secure channel') {
        return [pscustomobject]@{
            FailureType    = 'TlsOrCertificateFailure'
            Summary        = "PVWA API TLS/certificate validation failed: $text"
            Recommendation = 'Validate the PVWA certificate chain, hostname/SAN, local trust store, TLS settings, and proxy inspection.'
            Component      = 'PVWA'
            Impact         = 4
        }
    }

    if ($text -match 'unable to connect|actively refused|no such host|name.*not.*resolved|remote name') {
        return [pscustomobject]@{
            FailureType    = 'NetworkUnavailable'
            Summary        = "PVWA API network connection failed: $text"
            Recommendation = 'Validate DNS, routing, firewall rules, load balancer/VIP state, and TCP 443 reachability from the collector host.'
            Component      = 'PVWA'
            Impact         = 5
        }
    }

    return [pscustomobject]@{
        FailureType    = 'ApiFailed'
        Summary        = "PVWA API collection failed: $text"
        Recommendation = 'Review collection-errors.json and the run log, then validate PVWA, Vault, authentication, and network health.'
        Component      = 'PVWA'
        Impact         = 4
    }
}

function New-PvwaApiFailureResult {
    param(
        [string]$Name = 'PVWA REST API collection',
        [string]$PathUsed = 'PVWA REST API',
        [string]$Message,
        $Exception = $null,
        [string]$FailureType = '',
        [string]$Recommendation = '',
        [string]$Component = '',
        [int]$Impact = 0
    )

    $statusCode = if ($Exception) { Get-HttpStatusCode -Exception $Exception } else { $null }
    $failure = Get-PvwaApiFailureInfo -Message $Message -StatusCode $statusCode
    $useProvidedFailureType = -not [string]::IsNullOrWhiteSpace($FailureType)
    $summary = if ($useProvidedFailureType -and -not [string]::IsNullOrWhiteSpace($Message)) { $Message } else { $failure.Summary }

    if (-not $useProvidedFailureType) {
        $FailureType = $failure.FailureType
    }
    if ([string]::IsNullOrWhiteSpace($Recommendation)) {
        $Recommendation = $failure.Recommendation
    }
    if ([string]::IsNullOrWhiteSpace($Component)) {
        $Component = $failure.Component
    }
    if ($Impact -lt 1) {
        $Impact = [int]$failure.Impact
    }

    [pscustomobject]@{
        Name           = $Name
        Count          = 0
        Status         = 'Failed'
        PathUsed       = $PathUsed
        Message        = $summary
        FailureType    = $FailureType
        HttpStatusCode = $statusCode
        Component      = $Component
        Impact         = $Impact
        Recommendation = $Recommendation
        Items          = @()
    }
}

function Save-PvwaApiSummary {
    param($Results)

    Save-Json -InputObject $Results -Path (Join-Path $RawRoot 'pvwa-api-summary.json') -Depth 8
    Save-Csv -InputObject ($Results | Select-Object Name, Count, Status, PathUsed, Message, FailureType, HttpStatusCode, Component, Impact, Recommendation) -Path (Join-Path $ParsedRoot 'pvwa-api-summary.csv')
}

function Connect-Pvwa {
    Write-HealthLog "Reading CyberArk/PVWA REST API credential using $AuthType authentication"
    $cred = Read-PvwaCredential
    Write-HealthLog 'CyberArk/PVWA REST API credential received; preparing logon request'
    $body = @{
        username          = $cred.UserName
        password          = $cred.GetNetworkCredential().Password
        concurrentSession = $true
    } | ConvertTo-Json

    $uri = Get-PvwaUri -Path "/API/Auth/$AuthType/Logon"
    Write-HealthLog "Submitting PVWA logon request to $uri with timeout ${ApiTimeoutSeconds}s"
    $token = Invoke-RestMethod -Method Post -Uri $uri -ContentType 'application/json' -Body $body -TimeoutSec $ApiTimeoutSeconds -ErrorAction Stop
    Write-HealthLog 'PVWA API logon completed'

    if ($token -is [string]) {
        return $token
    }

    if ($token.CyberArkLogonResult) {
        return $token.CyberArkLogonResult
    }

    return [string]$token
}

function Disconnect-Pvwa {
    param([string]$Token)

    if (-not $Token) {
        return
    }

    try {
        Invoke-RestMethod -Method Post -Uri (Get-PvwaUri -Path '/API/Auth/Logoff') -Headers @{ Authorization = $Token } -TimeoutSec $ApiTimeoutSeconds -ErrorAction Stop | Out-Null
        Write-HealthLog 'PVWA API session logged off'
    } catch {
        Write-HealthLog "PVWA API logoff failed - $($_.Exception.Message)" 'WARN'
    }
}

function Get-CollectionItems {
    param($Response)

    if ($null -eq $Response) {
        return @()
    }

    foreach ($propertyName in @('value', 'safes', 'Users', 'users', 'Groups', 'groups', 'Platforms', 'platforms', 'Accounts', 'accounts', 'Recordings', 'recordings', 'ComponentsDetails', 'componentsDetails', 'Components', 'components', 'PSMServers', 'psmServers', 'Connectors', 'connectors', 'LiveSessions', 'liveSessions', 'Vaults', 'vaults')) {
        if ($Response.PSObject.Properties.Name -contains $propertyName) {
            return @($Response.$propertyName)
        }
    }

    return @($Response)
}

function Get-NextLink {
    param($Response)

    if ($null -eq $Response) {
        return $null
    }

    foreach ($propertyName in @('nextLink', 'NextLink')) {
        if ($Response.PSObject.Properties.Name -contains $propertyName) {
            return $Response.$propertyName
        }
    }

    return $null
}

function Invoke-PvwaPagedGet {
    param(
        [string]$Name,
        [string]$Path,
        [string]$Token
    )

    $items = New-Object System.Collections.ArrayList
    $rawResponses = New-Object System.Collections.ArrayList
    $uri = Get-PvwaUri -Path $Path

    do {
        Write-HealthLog "PVWA API GET $Name -> $uri"
        $response = Invoke-RestMethod -Method Get -Uri $uri -Headers @{ Authorization = $Token } -TimeoutSec $ApiTimeoutSeconds -ErrorAction Stop
        [void]$rawResponses.Add($response)
        foreach ($item in Get-CollectionItems -Response $response) {
            [void]$items.Add($item)
        }

        $nextLink = Get-NextLink -Response $response
        if ($nextLink) {
            if ($nextLink -match '^https?://') {
                $uri = $nextLink
            } else {
                $uri = Get-PvwaUri -Path $nextLink
            }
        } else {
            $uri = $null
        }
    } while ($uri)

    $safeName = ConvertTo-SafeFileName -Name $Name
    Save-Json -InputObject $rawResponses -Path (Join-Path $RawRoot "pvwa-api-$safeName.raw.json") -Depth 12
    Save-Csv -InputObject $items -Path (Join-Path $ParsedRoot "pvwa-api-$safeName.csv")

    return [pscustomobject]@{
        Name     = $Name
        Count    = $items.Count
        Status   = 'Success'
        PathUsed = $Path
        Message  = ''
        Items    = @($items)
    }
}

function Invoke-PvwaEndpointExport {
    param(
        [hashtable]$Endpoint,
        [string]$Token
    )

    $paths = @()
    if ($Endpoint.ContainsKey('Paths')) {
        $paths = @($Endpoint.Paths)
    } else {
        $paths = @($Endpoint.Path)
    }

    $optional = $false
    if ($Endpoint.ContainsKey('Optional')) {
        $optional = [bool]$Endpoint.Optional
    }

    $lastError = $null
    foreach ($path in $paths) {
        try {
            $result = Invoke-PvwaPagedGet -Name $Endpoint.Name -Path $path -Token $token
            $result.PathUsed = $path
            return $result
        } catch {
            $lastError = $_
            $statusCode = Get-HttpStatusCode -Exception $_.Exception
            if ($optional -and $statusCode -eq 404) {
                Write-HealthLog "Optional PVWA API endpoint not available for $($Endpoint.Name): $path returned 404" 'WARN'
                continue
            }

            throw
        }
    }

    if ($optional) {
        $message = if ($lastError) { $lastError.Exception.Message } else { 'Endpoint not available.' }
        $safeName = ConvertTo-SafeFileName -Name $Endpoint.Name
        $result = [pscustomobject]@{
            Name     = $Endpoint.Name
            Count    = 0
            Status   = 'NotAvailable'
            PathUsed = ($paths -join '; ')
            Message  = $message
            Items    = @()
        }

        Save-Json -InputObject $result -Path (Join-Path $RawRoot "pvwa-api-$safeName.status.json") -Depth 8
        return $result
    }

    if ($lastError) {
        throw $lastError
    }
}

function Invoke-PvwaSystemHealthDetails {
    param(
        [string]$Token,
        $SummaryResult
    )

    $componentIds = New-Object System.Collections.ArrayList

    foreach ($item in @($SummaryResult.Items)) {
        $componentId = Get-PropertyValue -InputObject $item -Name 'ComponentID'
        if ($componentId) {
            [void]$componentIds.Add([string]$componentId)
        }
    }

    if ($componentIds.Count -eq 0) {
        foreach ($componentId in @('PVWA', 'CPM', 'SessionManagement', 'AIM')) {
            [void]$componentIds.Add($componentId)
        }
    }

    $detailResults = New-Object System.Collections.ArrayList
    foreach ($componentId in @($componentIds | Select-Object -Unique)) {
        $endpoint = @{
            Name     = "SystemHealthDetails-$componentId"
            Path     = "/api/componentsmonitoringdetails/$([uri]::EscapeDataString($componentId))"
            Optional = $true
        }

        $result = Invoke-HealthStep "PVWA API export: $($endpoint.Name)" {
            Invoke-PvwaEndpointExport -Endpoint $endpoint -Token $token
        }

        if ($result) {
            [void]$detailResults.Add($result)
        }
    }

    return @($detailResults)
}

function Invoke-PvwaApiCollection {
    $token = $null
    $results = New-Object System.Collections.ArrayList

    try {
        if (-not $SkipPvwaPreflight) {
            $preflightOk = Test-PvwaApiPreflight
            if (-not $preflightOk) {
                throw "PVWA API endpoint is reachable at TCP/TLS level but did not return an HTTP response within the preflight timeout. Validate IIS/PVWA health before API collection, or rerun with -SkipPvwaPreflight if you want to force the API logon attempt."
            }
        }

        $token = Connect-Pvwa

        # System Health paths are sourced from CyberArk REST API [PUBLIC].postman_collection.json.
        $endpoints = @(
            @{ Name = 'Safes'; Path = '/api/Safes?limit=1000'; Optional = $false },
            @{ Name = 'Accounts'; Path = '/api/Accounts?limit=1000'; Optional = $false },
            @{ Name = 'Users'; Path = '/api/Users?limit=1000'; Optional = $false },
            @{ Name = 'UserGroups'; Path = '/api/UserGroups?limit=1000'; Optional = $false },
            @{ Name = 'Platforms'; Path = '/api/Platforms?limit=1000'; Optional = $false },
            @{ Name = 'SystemHealthSummary'; Path = '/api/componentsmonitoringsummary'; Optional = $true },
            @{ Name = 'PSMServers'; Path = '/api/psm/servers'; Optional = $true },
            @{ Name = 'PSMConnectors'; Path = '/api/psm/connectors'; Optional = $true },
            @{ Name = 'LiveSessions'; Path = '/api/livesessions?limit=1000'; Optional = $true },
            @{ Name = 'Recordings'; Path = '/api/recordings?limit=1000'; Optional = $true }
        )

        foreach ($endpoint in $endpoints) {
            $result = Invoke-HealthStep "PVWA API export: $($endpoint.Name)" {
                Invoke-PvwaEndpointExport -Endpoint $endpoint -Token $token
            }

            if ($result) {
                [void]$results.Add($result)
                if ($result.Name -eq 'SystemHealthSummary' -and $result.Status -eq 'Success') {
                    foreach ($detailResult in @(Invoke-PvwaSystemHealthDetails -Token $token -SummaryResult $result)) {
                        [void]$results.Add($detailResult)
                    }
                }
            }
        }

        if ($CollectSafeMembers) {
            $safesResult = @($results | Where-Object { $_.Name -eq 'Safes' } | Select-Object -First 1)
            if ($safesResult -and $safesResult.Items) {
                $safeMembers = New-Object System.Collections.ArrayList
                foreach ($safe in $safesResult.Items) {
                    $safeName = $null
                    foreach ($candidate in @('safeName', 'SafeName', 'safeUrlId', 'SafeUrlId', 'name', 'Name')) {
                        if ($safe.PSObject.Properties.Name -contains $candidate -and $safe.$candidate) {
                            $safeName = $safe.$candidate
                            break
                        }
                    }

                    if ($safeName) {
                        Invoke-HealthStep "PVWA API safe members: $safeName" {
                            $encoded = [uri]::EscapeDataString($safeName)
                            $members = Invoke-PvwaPagedGet -Name "SafeMembers-$safeName" -Path "/API/Safes/$encoded/Members?limit=1000" -Token $token
                            foreach ($member in $members.Items) {
                                $member | Add-Member -NotePropertyName SafeName -NotePropertyValue $safeName -Force
                                [void]$safeMembers.Add($member)
                            }
                        } | Out-Null
                    }
                }

                Save-Csv -InputObject $safeMembers -Path (Join-Path $ParsedRoot 'pvwa-api-safe-members.csv')
                Save-Json -InputObject $safeMembers -Path (Join-Path $RawRoot 'pvwa-api-safe-members.json') -Depth 12
            }
        }
    } catch {
        $failureResult = New-PvwaApiFailureResult -Message $_.Exception.Message -Exception $_.Exception
        Write-HealthLog "PVWA REST API collection recorded as failed: $($failureResult.FailureType) - $($failureResult.Message)" 'WARN'
        Add-CollectionError -Area 'PVWA REST API collection' -Message $failureResult.Message -Detail ($_ | Out-String)
        [void]$results.Add($failureResult)
    } finally {
        Disconnect-Pvwa -Token $token
    }

    Save-PvwaApiSummary -Results $results
    return @($results)
}

function Add-AutoFindingsFromLocal {
    param($Local)

    if (-not $Local) {
        return
    }

    foreach ($disk in @($Local.Disks)) {
        if ($null -ne $disk.FreePercent -and $disk.FreePercent -lt 10) {
            Add-Finding -Component 'Windows' -Description "Drive $($disk.DeviceID) has less than 10 percent free space." -Impact 5 -Likelihood 4 -Evidence 'local-disks.csv' -Recommendation 'Free disk space or expand the volume immediately.'
        } elseif ($null -ne $disk.FreePercent -and $disk.FreePercent -lt 15) {
            Add-Finding -Component 'Windows' -Description "Drive $($disk.DeviceID) has less than 15 percent free space." -Impact 4 -Likelihood 4 -Evidence 'local-disks.csv' -Recommendation 'Free disk space or expand the volume.'
        } elseif ($null -ne $disk.FreePercent -and $disk.FreePercent -lt 20) {
            Add-Finding -Component 'Windows' -Description "Drive $($disk.DeviceID) has less than 20 percent free space." -Impact 3 -Likelihood 4 -Evidence 'local-disks.csv' -Recommendation 'Review storage growth and plan capacity remediation.'
        }
    }

    foreach ($cert in @($Local.Certificates)) {
        if ($null -ne $cert.DaysUntilExpiry -and $cert.DaysUntilExpiry -lt 0) {
            Add-Finding -Component 'PVWA' -Description "Certificate has expired: $($cert.Subject)" -Impact 5 -Likelihood 5 -Evidence 'local-certificates.csv' -Recommendation 'Replace the expired certificate and verify IIS bindings.'
        } elseif ($null -ne $cert.DaysUntilExpiry -and $cert.DaysUntilExpiry -le 30) {
            Add-Finding -Component 'PVWA' -Description "Certificate expires within 30 days: $($cert.Subject)" -Impact 4 -Likelihood 5 -Evidence 'local-certificates.csv' -Recommendation 'Renew and bind the certificate before expiration.'
        } elseif ($null -ne $cert.DaysUntilExpiry -and $cert.DaysUntilExpiry -le 90) {
            Add-Finding -Component 'PVWA' -Description "Certificate expires within 90 days: $($cert.Subject)" -Impact 3 -Likelihood 4 -Evidence 'local-certificates.csv' -Recommendation 'Schedule certificate renewal.'
        }
    }

    $w3svc = @($Local.Services | Where-Object { $_.Name -eq 'W3SVC' } | Select-Object -First 1)
    if ($w3svc -and $w3svc.Status -ne 'Running') {
        Add-Finding -Component 'PVWA' -Description 'World Wide Web Publishing Service is not running.' -Impact 5 -Likelihood 4 -Evidence 'local-services.csv' -Recommendation 'Start W3SVC and investigate why IIS is stopped.'
    }

    foreach ($svc in @($Local.Services | Where-Object { (Test-CyberArkProductServiceMatch -Service $_) -and $_.Status -ne 'Running' -and $_.StartType -eq 'Automatic' })) {
        Add-Finding -Component 'CyberArk' -Description "CyberArk-related service is not running: $($svc.DisplayName)" -Impact 4 -Likelihood 4 -Evidence 'local-services.csv' -Recommendation 'Confirm whether the service should be running and remediate if unexpected.'
    }

    foreach ($protocol in @($Local.Schannel | Where-Object {
        (Get-PropertyValue -InputObject $_ -Name 'Path' -Default '') -match 'SSL 2\.0|SSL 3\.0|TLS 1\.0|TLS 1\.1' -and
        (Get-PropertyValue -InputObject $_ -Name 'Path' -Default '') -match '\\Server$'
    })) {
        $enabled = Get-PropertyValue -InputObject $protocol -Name 'Enabled'
        $disabledByDefault = Get-PropertyValue -InputObject $protocol -Name 'DisabledByDefault'
        $protocolPath = Get-PropertyValue -InputObject $protocol -Name 'Path' -Default 'Unknown protocol path'
        if ($enabled -eq 1 -or ($null -eq $enabled -and $disabledByDefault -ne 1)) {
            Add-Finding -Component 'PVWA' -Description "Legacy TLS/SSL protocol may be enabled: $protocolPath" -Impact 4 -Likelihood 4 -Evidence 'local-inventory.json' -Recommendation 'Disable legacy SSL/TLS protocols after validating application compatibility.' -PciDss '8.3.1' -Iso27001 'A.9.4.2'
        }
    }

    $criticalEvents = @($Local.Events | Where-Object { $_.LevelDisplayName -eq 'Critical' -or $_.LevelDisplayName -eq 'Error' })
    if ($criticalEvents.Count -ge 100) {
        Add-Finding -Component 'Windows' -Description "High number of recent critical/error events: $($criticalEvents.Count)." -Impact 3 -Likelihood 4 -Evidence 'local-inventory.json' -Recommendation 'Review repeated event sources and remediate platform instability.'
    }
}

function Add-AutoFindingsFromReachability {
    param($Reachability)

    foreach ($row in @($Reachability)) {
        if ($row.Role -eq 'Vault' -and $row.Port -eq 1858 -and -not $row.Reachable) {
            Add-Finding -Component 'Vault' -Description "PVWA server cannot reach Vault on port 1858 at $($row.Host)." -Impact 5 -Likelihood 4 -Evidence 'remote-reachability.csv' -Recommendation 'Validate network connectivity, firewall policy, and Vault listener availability.'
        }
        if (($row.Role -eq 'CPM' -or $row.Role -eq 'PSM') -and $row.Port -eq 3389 -and -not $row.Reachable) {
            Add-Finding -Component $row.Role -Description "$($row.Role) server $($row.Host) is not reachable on RDP port 3389 from this host." -Impact 2 -Likelihood 3 -Evidence 'remote-reachability.csv' -Recommendation 'Confirm whether RDP administration should be allowed from the PVWA server or from a jump host only.'
        }
    }
}

function Add-AutoFindingsFromApi {
    param($ApiResults)

    foreach ($result in @($ApiResults)) {
        if ($null -eq $result) {
            continue
        }

        if ($result.Status -eq 'Failed') {
            $component = Get-PropertyValue -InputObject $result -Name 'Component' -Default 'PVWA'
            $failureType = Get-PropertyValue -InputObject $result -Name 'FailureType' -Default 'ApiFailed'
            $message = Get-PropertyValue -InputObject $result -Name 'Message' -Default 'PVWA API collection failed.'
            $recommendation = Get-PropertyValue -InputObject $result -Name 'Recommendation' -Default 'Review collection-errors.json and validate PVWA, Vault, authentication, and network health.'
            $impact = Get-PropertyValue -InputObject $result -Name 'Impact' -Default 4
            Add-Finding -Component $component -Description "${failureType}: $message" -Impact ([int]$impact) -Likelihood 4 -Evidence 'pvwa-api-summary.csv; collection-errors.json' -Recommendation $recommendation
            continue
        }

        if ($result.Name -eq 'SystemHealthSummary' -and $result.Status -eq 'Success') {
            foreach ($component in @($result.Items)) {
                $componentId = Get-PropertyValue -InputObject $component -Name 'ComponentID' -Default 'Unknown'
                $componentName = Get-PropertyValue -InputObject $component -Name 'ComponentName' -Default $componentId
                $connected = Get-PropertyValue -InputObject $component -Name 'ConnectedComponentCount'
                $total = Get-PropertyValue -InputObject $component -Name 'ComponentTotalCount'

                if ($null -ne $connected -and $null -ne $total -and [int]$connected -lt [int]$total) {
                    Add-Finding -Component $componentName -Description "$componentName system health shows $connected of $total components connected." -Impact 5 -Likelihood 4 -Evidence 'pvwa-api-SystemHealthSummary.csv' -Recommendation "Review disconnected $componentName components and restore connectivity."
                }
            }
        }

        if ($result.Name -like 'SystemHealthDetails-*' -and $result.Status -eq 'Success') {
            $componentName = $result.Name -replace '^SystemHealthDetails-', ''
            foreach ($component in @($result.Items)) {
                $isLoggedOn = Get-PropertyValue -InputObject $component -Name 'IsLoggedOn'
                $componentIp = Get-PropertyValue -InputObject $component -Name 'ComponentIP' -Default 'unknown IP'
                $componentUser = Get-PropertyValue -InputObject $component -Name 'ComponentUserName' -Default 'unknown component user'

                if ($isLoggedOn -eq $false) {
                    Add-Finding -Component $componentName -Description "$componentName component is not logged on: $componentIp / $componentUser." -Impact 5 -Likelihood 4 -Evidence "pvwa-api-SystemHealthDetails-$componentName.csv" -Recommendation "Investigate the disconnected $componentName component and restore CyberArk component login."
                }
            }
        }
    }
}

function ConvertTo-HtmlEncoded {
    param([string]$Value)

    if ($null -eq $Value) {
        return ''
    }

    return $Value.Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;').Replace('"', '&quot;')
}

function New-HtmlTable {
    param(
        [object[]]$Rows,
        [string[]]$Columns
    )

    if (-not $Rows -or $Rows.Count -eq 0) {
        return '<p>No records.</p>'
    }

    $html = New-Object System.Text.StringBuilder
    [void]$html.AppendLine('<table>')
    [void]$html.AppendLine('<thead><tr>')
    foreach ($column in $Columns) {
        [void]$html.AppendLine(('<th>{0}</th>' -f (ConvertTo-HtmlEncoded $column)))
    }
    [void]$html.AppendLine('</tr></thead><tbody>')

    foreach ($row in $Rows) {
        [void]$html.AppendLine('<tr>')
        foreach ($column in $Columns) {
            $value = ''
            if ($row.PSObject.Properties.Name -contains $column) {
                $value = [string]$row.$column
            }
            [void]$html.AppendLine(('<td>{0}</td>' -f (ConvertTo-HtmlEncoded $value)))
        }
        [void]$html.AppendLine('</tr>')
    }

    [void]$html.AppendLine('</tbody></table>')
    return $html.ToString()
}

function New-HealthHtmlReport {
    $reportPath = Join-Path $ReportRoot "CyberArkHealthReport-$RunId.html"
    $findings = @($Script:Findings)
    $errors = @($Script:Errors)

    $severityCounts = $findings | Group-Object Severity | ForEach-Object {
        [pscustomobject]@{ Severity = $_.Name; Count = $_.Count }
    }

    $html = @"
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>CyberArk Health Check - $RunId</title>
  <style>
    body { font-family: Segoe UI, Arial, sans-serif; margin: 28px; color: #1f2933; }
    h1, h2 { margin-bottom: 8px; }
    .meta { color: #52606d; margin-bottom: 24px; }
    table { border-collapse: collapse; width: 100%; margin: 12px 0 24px; font-size: 13px; }
    th, td { border: 1px solid #d9e2ec; padding: 7px 8px; text-align: left; vertical-align: top; }
    th { background: #f0f4f8; }
    .pill { display: inline-block; padding: 3px 8px; border-radius: 5px; background: #e6f6ff; margin-right: 6px; }
    .critical { color: #b42318; font-weight: 700; }
    .high { color: #b54708; font-weight: 700; }
    .medium { color: #175cd3; font-weight: 700; }
    .low { color: #475467; font-weight: 700; }
    code { background: #f3f4f6; padding: 2px 4px; border-radius: 4px; }
  </style>
</head>
<body>
  <h1>CyberArk Health Check</h1>
  <div class="meta">
    <span class="pill">Run: $RunId</span>
    <span class="pill">Mode: $CollectionMode</span>
    <span class="pill">Environment: $EnvironmentName</span>
    <span class="pill">CyberArk: $CyberArkVersion</span>
  </div>

  <h2>Environment</h2>
  <table>
    <tr><th>PVWA URL</th><td>$(ConvertTo-HtmlEncoded $PvwaUrl)</td></tr>
    <tr><th>Vault</th><td>$(ConvertTo-HtmlEncoded $VaultServer)</td></tr>
    <tr><th>CPM</th><td>$(ConvertTo-HtmlEncoded ($CPMServers -join ', '))</td></tr>
    <tr><th>PSM</th><td>$(ConvertTo-HtmlEncoded ($PSMServers -join ', '))</td></tr>
    <tr><th>Raw Evidence</th><td><code>$(ConvertTo-HtmlEncoded $RawRoot)</code></td></tr>
    <tr><th>Parsed Evidence</th><td><code>$(ConvertTo-HtmlEncoded $ParsedRoot)</code></td></tr>
  </table>

  <h2>Risk Summary</h2>
  $(New-HtmlTable -Rows @($severityCounts) -Columns @('Severity', 'Count'))

  <h2>Auto Findings</h2>
  $(New-HtmlTable -Rows $findings -Columns @('ID', 'Component', 'Finding Description', 'Impact', 'Likelihood', 'Total Score', 'Severity', 'Evidence', 'Recommendation'))

  <h2>Collection Errors or Warnings</h2>
  $(New-HtmlTable -Rows $errors -Columns @('Time', 'Area', 'Message'))

  <h2>Next Manual Review Areas</h2>
  <ul>
    <li>Validate MFA/authentication policy in PVWA.</li>
    <li>Review safe members and excessive permissions.</li>
    <li>Validate DR replication health and last DR test evidence.</li>
    <li>Review CPM failed rotations, queue depth, and duplicate platforms.</li>
    <li>Confirm PSM bypass exceptions and direct RDP/SSH exposure.</li>
    <li>Complete stakeholder interview and break glass review.</li>
  </ul>
</body>
</html>
"@

    $html | Out-File -FilePath $reportPath -Encoding UTF8
    Write-HealthLog "HTML report written to $reportPath"
    return $reportPath
}

$includeLocal = $CollectionMode -in @('LocalOnly', 'Full', 'Safer')
$includeApi = $CollectionMode -in @('ApiOnly', 'Full')
$includeRemote = $CollectionMode -eq 'Full'
$effectiveSkipLogSamples = [bool]$SkipLogSamples -or $CollectionMode -eq 'Safer'
$skipApiReason = $null

Resolve-InteractiveInputs -NeedsApi $includeApi -NeedsRemote $includeRemote

Write-HealthLog "CyberArk health check started. Mode=$CollectionMode RunId=$RunId"

$Script:Summary.RunId = $RunId
$Script:Summary.CollectionMode = $CollectionMode
$Script:Summary.PvwaUrl = $PvwaUrl
$Script:Summary.CyberArkVersion = $CyberArkVersion
$Script:Summary.EnvironmentName = $EnvironmentName
$Script:Summary.VaultServer = $VaultServer
$Script:Summary.CPMServers = $CPMServers
$Script:Summary.PSMServers = $PSMServers
$Script:Summary.RawRoot = $RawRoot
$Script:Summary.ParsedRoot = $ParsedRoot
$Script:Summary.PowerShellElevated = Test-IsElevated

if (-not $Script:Summary.PowerShellElevated) {
    Write-HealthLog 'PowerShell is not running elevated. IIS/AppPool inspection, some event logs, and remote inventory may be incomplete. Open PowerShell as Administrator for the full health check.' 'WARN'
    Add-Finding -Component 'Windows' -Description 'Health check was run from a non-elevated PowerShell session.' -Impact 2 -Likelihood 5 -Evidence 'run-summary.json' -Recommendation 'Rerun from an elevated PowerShell session when collecting final evidence.'
}

if ($CollectionMode -eq 'Safer') {
    Write-HealthLog 'Safer mode selected: local evidence only, no API prompt, no remote Windows inventory, no log tail samples.'
}

if ($includeRemote -and $PromptRemoteCredential -and -not $RemoteCredential) {
    Write-HealthLog 'Reading Windows/WinRM credential for remote CPM/PSM inventory'
    $RemoteCredential = Read-RemoteInventoryCredential
}

if ($includeRemote -and -not $RemoteCredential) {
    Write-HealthLog 'No Windows/WinRM remote credential supplied. Remote Windows inventory will use the current Windows session credential.' 'WARN'
}

if ($includeLocal) {
    $localResult = Invoke-LocalCollection -EffectiveSkipLogSamples $effectiveSkipLogSamples
    $Script:Summary.LocalCollection = $true
    Add-AutoFindingsFromLocal -Local $localResult
} else {
    $Script:Summary.LocalCollection = $false
}

if ($includeRemote) {
    $reachability = Invoke-HealthStep 'Remote TCP reachability checks' { Invoke-ReachabilityChecks }
    $Script:Summary.RemoteReachability = $true
    Add-AutoFindingsFromReachability -Reachability $reachability
    $vaultReachability = @($reachability | Where-Object { $_.Role -eq 'Vault' -and $_.Port -eq 1858 } | Select-Object -First 1)
    if ($includeApi -and $vaultReachability -and -not $vaultReachability.Reachable) {
        $skipApiReason = "Skipped PVWA REST API collection because the configured Vault $($vaultReachability.Host) is not reachable on port 1858 from this server. PVWA API logon depends on Vault availability."
        Write-HealthLog $skipApiReason 'WARN'
    }

    $remoteInventory = Invoke-HealthStep 'Remote Windows inventory checks' { Invoke-RemoteWindowsInventory }
    $Script:Summary.RemoteWindowsInventory = @($remoteInventory | Select-Object Server, Status, Error)
} else {
    $Script:Summary.RemoteReachability = $false
}

if ($includeApi) {
    if ($skipApiReason) {
        $apiResult = @(
            New-PvwaApiFailureResult `
                -Name 'PVWA REST API collection' `
                -PathUsed 'Skipped before PVWA API credential prompt' `
                -Message $skipApiReason `
                -FailureType 'VaultUnavailable' `
                -Component 'Vault' `
                -Impact 5 `
                -Recommendation 'Restore Vault availability and validate PVWA-to-Vault connectivity before rerunning PVWA REST API collection.'
        )
        Save-PvwaApiSummary -Results $apiResult
    } else {
        $apiResult = Invoke-HealthStep 'PVWA REST API collection' { Invoke-PvwaApiCollection }
    }

    if ($null -eq $apiResult) {
        $apiResult = @(
            New-PvwaApiFailureResult `
                -Name 'PVWA REST API collection' `
                -PathUsed 'PVWA REST API' `
                -Message 'PVWA REST API collection failed. Review collection-errors.json and the run log.' `
                -FailureType 'ApiFailed' `
                -Component 'PVWA' `
                -Impact 4 `
                -Recommendation 'Validate PVWA URL, authentication type, account permissions, TLS/certificate trust, and network connectivity from this server.'
        )
        Save-PvwaApiSummary -Results $apiResult
        $Script:Summary.PvwaApiCollection = @($apiResult | Select-Object Name, Count, Status, PathUsed, Message, FailureType, HttpStatusCode, Component)
        Add-AutoFindingsFromApi -ApiResults $apiResult
    } else {
        $Script:Summary.PvwaApiCollection = @($apiResult | Select-Object Name, Count, Status, PathUsed, Message, FailureType, HttpStatusCode, Component)
        Add-AutoFindingsFromApi -ApiResults $apiResult
    }
} else {
    $Script:Summary.PvwaApiCollection = $false
}

Save-Csv -InputObject $Script:Findings -Path (Join-Path $ParsedRoot 'AutoFindings.csv')
Save-Json -InputObject $Script:Findings -Path (Join-Path $RawRoot 'auto-findings.json') -Depth 8
Save-Json -InputObject $Script:Errors -Path (Join-Path $RawRoot 'collection-errors.json') -Depth 8
Save-Json -InputObject $Script:Summary -Path (Join-Path $RawRoot 'run-summary.json') -Depth 8

if ($GenerateReport) {
    $report = New-HealthHtmlReport
    $Script:Summary.ReportPath = $report
    Save-Json -InputObject $Script:Summary -Path (Join-Path $RawRoot 'run-summary.json') -Depth 8
}

Write-HealthLog "CyberArk health check completed. Raw=$RawRoot Parsed=$ParsedRoot"

[pscustomobject]@{
    RunId          = $RunId
    Mode           = $CollectionMode
    RawEvidence    = $RawRoot
    ParsedEvidence = $ParsedRoot
    ReportPath     = if ($GenerateReport) { $report } else { $null }
    FindingsCount  = $Script:Findings.Count
    ErrorCount     = $Script:Errors.Count
}
