# CyberArk Health Check Manual Runbook

Source: `CyberArk-Health.docx`

This runbook mirrors the automated collector. Use it when you want a safer manual review, when an API call is blocked by permissions, or when evidence needs a screenshot.

## 1. Pre-Check Details

Record the following in your notes:

- Environment type: `Production`, `DR`, `UAT`, or `Lab`
- CyberArk version: `14.6`
- PVWA URL: `https://pvwa.example.com/PasswordVault`
- Vault: `vault01.example.com`
- CPM: `cpm01.example.com`
- PSM: `psm01.example.com`
- Date/time of collection
- Account used for review
- Access type: PVWA, RDP, PrivateArk Client, REST API

## 2. PVWA Web Interface Exports

Log in to PVWA with an account that has Auditor, Vault Admin, or equivalent read-only permissions.

Export or capture:

| Area | Manual Path | Evidence Name |
| --- | --- | --- |
| Safes | Administration > Safes | `safes_list.csv` |
| Safe members | Each safe or REST bulk export | `safe_members.csv` |
| Accounts | Accounts > List, export all | `accounts.csv` |
| Platforms | Administration > Platform Management | `platforms.csv` |
| CPM scanner/status | Administration > CPM Management / Scanner | Screenshot |
| CPM queue/history | System Health or REST API | `cpm_queue.csv` |
| PSM sessions | Monitoring > Sessions, last 30 days | `psm_sessions.csv` |
| Users | Administration > Users | `users.csv` |
| Groups | Administration > Groups | `groups.csv` |

Place exports and screenshots in `Evidence\ManualUploads`.

## 3. PVWA Local Server Checks

Run these from an elevated PowerShell prompt when possible.

Computer and OS:

```powershell
Get-ComputerInfo
Get-CimInstance Win32_OperatingSystem
Get-CimInstance Win32_ComputerSystem
Get-CimInstance Win32_Processor
```

Disk:

```powershell
Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" |
  Select-Object DeviceID,VolumeName,Size,FreeSpace
```

CyberArk and IIS services:

```powershell
Get-Service | Where-Object {
  $_.Name -match 'CyberArk|PVWA|Password|AIM|IIS|W3SVC|WAS' -or
  $_.DisplayName -match 'CyberArk|PVWA|Password|AIM|World Wide Web|IIS'
}
```

IIS sites, bindings, and application pools:

```powershell
Import-Module WebAdministration
Get-Website
Get-WebBinding
Get-ChildItem IIS:\AppPools
```

Certificates:

```powershell
Get-ChildItem Cert:\LocalMachine\My |
  Select-Object Subject,Issuer,Thumbprint,NotBefore,NotAfter,HasPrivateKey
```

TLS/SChannel:

```powershell
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols' -Recurse
```

Local administrators:

```powershell
Get-LocalGroupMember Administrators
```

Listening ports:

```powershell
Get-NetTCPConnection -State Listen |
  Select-Object LocalAddress,LocalPort,OwningProcess
```

Recent event errors:

```powershell
Get-WinEvent -FilterHashtable @{ LogName='System'; Level=1,2,3; StartTime=(Get-Date).AddDays(-7) } -MaxEvents 500
Get-WinEvent -FilterHashtable @{ LogName='Application'; Level=1,2,3; StartTime=(Get-Date).AddDays(-7) } -MaxEvents 500
```

## 4. PVWA REST API Checks

Use a CyberArk/PVWA REST API credential prompt. This is the CyberArk account password for PVWA API logon, not the Windows/WinRM password used for remote server inventory. Do not store passwords.

Logon endpoint:

```powershell
$pvwaUrl = 'https://pvwa.example.com/PasswordVault'
$cred = [pscredential]::new(
  (Read-Host 'CyberArk/PVWA username'),
  (Read-Host 'CyberArk/PVWA password' -AsSecureString)
)
$body = @{
  username = $cred.UserName
  password = $cred.GetNetworkCredential().Password
  concurrentSession = $true
} | ConvertTo-Json

$token = Invoke-RestMethod -Method Post `
  -Uri "$pvwaUrl/API/Auth/CyberArk/Logon" `
  -ContentType 'application/json' `
  -Body $body

$headers = @{ Authorization = $token }
```

Core exports:

```powershell
Invoke-RestMethod -Uri "$pvwaUrl/API/Safes?limit=1000" -Headers $headers
Invoke-RestMethod -Uri "$pvwaUrl/API/Accounts?limit=1000" -Headers $headers
Invoke-RestMethod -Uri "$pvwaUrl/API/Users?limit=1000" -Headers $headers
Invoke-RestMethod -Uri "$pvwaUrl/API/UserGroups?limit=1000" -Headers $headers
Invoke-RestMethod -Uri "$pvwaUrl/API/Platforms?limit=1000" -Headers $headers
Invoke-RestMethod -Uri "$pvwaUrl/api/componentsmonitoringsummary" -Headers $headers
Invoke-RestMethod -Uri "$pvwaUrl/api/componentsmonitoringdetails/PVWA" -Headers $headers
Invoke-RestMethod -Uri "$pvwaUrl/api/componentsmonitoringdetails/CPM" -Headers $headers
Invoke-RestMethod -Uri "$pvwaUrl/api/componentsmonitoringdetails/SessionManagement" -Headers $headers
Invoke-RestMethod -Uri "$pvwaUrl/api/psm/servers" -Headers $headers
Invoke-RestMethod -Uri "$pvwaUrl/api/psm/connectors" -Headers $headers
Invoke-RestMethod -Uri "$pvwaUrl/api/livesessions?limit=1000" -Headers $headers
```

Logoff:

```powershell
Invoke-RestMethod -Method Post `
  -Uri "$pvwaUrl/API/Auth/Logoff" `
  -Headers $headers
```

## 5. Vault Checks

Use PrivateArk Client or approved Vault admin tooling with read-only access.

Collect:

- Vault version
- License expiry
- Vault database size
- DR replication status and last sync timestamp
- Audit retention
- Last backup date
- Last restore test date
- Debug level settings in `PARAgent.ini` and `DBPAR.ini`
- Master CD location confirmation, without requesting access to the Master CD

Risk flags:

- DR not replicating or never tested: Critical
- No backup restore test in 12 months: Critical
- Debug TRACE left enabled long term: High

## 6. CPM Checks

On each CPM server, for example `cpm01.example.com`, collect:

If collecting remotely with PowerShell, use a Windows/domain credential that is authorized for WinRM and local inventory on the CPM server. This is separate from the CyberArk/PVWA API credential.

```powershell
Get-Service | Where-Object { $_.Name -match 'CyberArk|Password|CPM' -or $_.DisplayName -match 'CyberArk|Password|CPM' }
Get-ChildItem 'C:\Program Files (x86)\CyberArk' -Recurse -ErrorAction SilentlyContinue | Select-Object FullName,Length,LastWriteTime
Get-WinEvent -FilterHashtable @{ LogName='Application'; Level=1,2,3; StartTime=(Get-Date).AddDays(-7) } -MaxEvents 500
```

Collect the last 10,000 lines where present:

- `pm_error.log`
- `pm.log`

Review:

- Queue length over 50 stuck tasks
- Failed accounts over 5 percent
- Duplicate/near-duplicate platforms
- Timeout or Access Denied patterns
- Debug settings left enabled

## 7. PSM Checks

On each PSM server, for example `psm01.example.com`, collect:

If collecting remotely with PowerShell, use a Windows/domain credential that is authorized for WinRM and local inventory on the PSM server. This is separate from the CyberArk/PVWA API credential.

```powershell
Get-Service | Where-Object { $_.Name -match 'CyberArk|PSM|RDS|TermService' -or $_.DisplayName -match 'CyberArk|PSM|Remote Desktop' }
Get-AppLockerPolicy -Effective
Get-LocalGroupMember Administrators
Get-WinEvent -FilterHashtable @{ LogName='Application'; Level=1,2,3; StartTime=(Get-Date).AddDays(-7) } -MaxEvents 500
```

Collect logs where present:

- `PSMConsole.log`
- `PSMServer.log`

Review:

- Direct RDP or SSH bypasses
- AppLocker enforcement
- Recording storage path, encryption, and disk usage
- Session concurrency and license pressure
- Universal keystroke logging

## 8. DR and Break Glass

Request and store:

- DR runbook
- Evidence of last DR test: date, result, issues, remediation
- Break glass procedure
- Evidence break glass was tested
- RTO/RPO targets and actual result

## 9. Risk Scoring

Use:

`Risk Score = Impact x Likelihood`

| Score | Severity | Target |
| --- | --- | --- |
| 20-25 | Critical | 0-14 days |
| 15-19 | High | 30 days |
| 10-14 | Medium | 90 days |
| 1-9 | Low | Backlog |

Findings register columns:

`ID, Component, Finding Description, Impact, Likelihood, Total Score, Severity, Evidence, Recommendation, Owner, Status`

## 10. Compliance Mapping

Map findings where useful:

| Finding | SOX | PCI-DSS | ISO 27001 |
| --- | --- | --- | --- |
| Weak safe permissions or excess admins | ITGC Access Control | 7.1.2, 7.2 | A.9.1.2, A.9.2.3 |
| No break glass process | Contingency/DR | N/A | A.17.1.2 |
| Direct RDP bypassing PSM | ITGC Change/Control | 8.3.1 | A.9.4.2 |
| DR not tested | ITGC DR | 12.10.1 | A.17.1.3 |
| No MFA on PVWA | Logical Access | 8.3.1 | A.9.4.2 |
| Debug logs left enabled | ITGC Monitoring | N/A | A.12.4.1 |
| Unsupported version | ITGC Vendor Support | 6.1 | A.12.6.1 |
