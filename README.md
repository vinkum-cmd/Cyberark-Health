# CyberArk Health Check Package

Main source document: `CyberArk-Health.docx`

This package is reusable across CyberArk environments. It does not store environment-specific defaults; the collector prompts for PVWA URL, version, environment name, and component hostnames when needed.

By default, generated evidence is written outside this toolkit folder to `C:\temp\Cyberark-heath`. You can override that with `-OutputRoot` on `Invoke-CyberArkHealthCheck.ps1`, `-PackageRoot` on `New-CyberArkHealthFindings.ps1`, or the `CYBERARK_HEALTH_OUTPUT_ROOT` environment variable.

## Folder Layout

- `Scripts` - PowerShell health-check collectors and analyzers.
- `Manual` - Manual runbooks and interview checklists.
- `Templates` - Report, findings, and engagement templates.
- `Evidence\Raw` - placeholder only; generated raw evidence defaults to `C:\temp\Cyberark-heath\Evidence\Raw`.
- `Evidence\Parsed` - placeholder only; generated parsed evidence defaults to `C:\temp\Cyberark-heath\Evidence\Parsed`.
- `Evidence\ManualUploads` - Screenshots, exports, and manually collected files.
- `Reports` - placeholder only; generated reports default to `C:\temp\Cyberark-heath\Reports`.
- `Logs` - placeholder only; script logs default to `C:\temp\Cyberark-heath\Logs`.

## First Run

Interactive full collection:

```powershell
.\Scripts\Invoke-CyberArkHealthCheck.ps1 -CollectionMode Full -Interactive -AuthType CyberArk -PromptRemoteCredential -CollectSafeMembers -GenerateReport
```

The script will ask for:

- Environment name, for example `Production`
- CyberArk version, for example `14.6`
- PVWA URL, for example `https://pvwa.example.com/PasswordVault`
- Vault hostname, for example `vault01.example.com`
- CPM hostnames, for example `cpm01.example.com,cpm02.example.com`
- PSM hostnames, for example `psm01.example.com,psm02.example.com`
- CyberArk/PVWA REST API username and password. This logs on to PVWA REST API.
- Windows/WinRM remote inventory username and password, if `-PromptRemoteCredential` is used. This is only for remote PowerShell inventory.

Generate a findings register after collection:

```powershell
.\Scripts\New-CyberArkHealthFindings.ps1
```

## Other Runs

Local server only:

```powershell
.\Scripts\Invoke-CyberArkHealthCheck.ps1 -CollectionMode LocalOnly -GenerateReport
```

PVWA API only:

```powershell
.\Scripts\Invoke-CyberArkHealthCheck.ps1 -CollectionMode ApiOnly -Interactive -AuthType CyberArk -GenerateReport
```

PVWA API troubleshooting with explicit console credentials and a short timeout:

```powershell
$pvwaCredential = [pscredential]::new(
  (Read-Host 'CyberArk/PVWA username'),
  (Read-Host 'CyberArk/PVWA password' -AsSecureString)
)

.\Scripts\Invoke-CyberArkHealthCheck.ps1 `
  -CollectionMode ApiOnly `
  -PvwaUrl 'https://pvwa.example.com/PasswordVault' `
  -AuthType CyberArk `
  -PvwaCredential $pvwaCredential `
  -ApiTimeoutSeconds 20 `
  -GenerateReport
```

Safer/manual-assisted mode:

```powershell
.\Scripts\Invoke-CyberArkHealthCheck.ps1 -CollectionMode Safer -Interactive -GenerateReport
```

Parameterized example with explicit credential objects:

```powershell
$pvwaCredential = [pscredential]::new(
  (Read-Host 'CyberArk/PVWA username'),
  (Read-Host 'CyberArk/PVWA password' -AsSecureString)
)

$remoteCredential = [pscredential]::new(
  (Read-Host 'Windows/WinRM username'),
  (Read-Host 'Windows/WinRM password' -AsSecureString)
)

.\Scripts\Invoke-CyberArkHealthCheck.ps1 `
  -CollectionMode Full `
  -AuthType CyberArk `
  -PvwaUrl 'https://pvwa.example.com/PasswordVault' `
  -CyberArkVersion '14.6' `
  -EnvironmentName 'Production' `
  -VaultServer 'vault01.example.com' `
  -CPMServers 'cpm01.example.com' `
  -PSMServers 'psm01.example.com' `
  -PvwaCredential $pvwaCredential `
  -RemoteCredential $remoteCredential `
  -CollectSafeMembers `
  -GenerateReport
```

## Credential Prompts

The script can ask for two different credentials:

- **CyberArk/PVWA REST API credential** - used to log on to PVWA and export CyberArk data. For `-AuthType CyberArk`, use a CyberArk user such as a Vault/PVWA admin account. For `-AuthType LDAP`, use the LDAP account authorized in CyberArk.
- **Windows/WinRM remote credential** - used only for remote PowerShell inventory against CPM/PSM servers.

Credentials are prompted interactively and are not written to disk.

Run PowerShell as Administrator for the fullest IIS, service, event log, and remote inventory coverage. If the PVWA login call is slow, use `-ApiTimeoutSeconds 20` while troubleshooting; the script also runs a PVWA API preflight before asking for the CyberArk/PVWA password.

## Outage Behavior

The collector treats CyberArk component outages as evidence, not as a reason to abandon the run.

- If `Full` mode detects that the configured Vault is unreachable on port `1858`, it skips PVWA REST API collection before asking for the CyberArk/PVWA password and records a `VaultUnavailable` finding.
- If PVWA cannot answer, times out, returns `503`, has a TLS issue, or rejects authentication/authorization, the script records a typed API failure in `pvwa-api-summary.csv` and still writes `run-summary.json`.
- Local Windows, IIS/service, event, certificate, log-file, reachability, and remote inventory evidence still collect where possible.

## Manual Collection

Use `Manual\CyberArk-HealthCheck-Manual-Runbook.md` for the human-run equivalent of each automated check. Put screenshots, exported CSVs, logs, and notes in `Evidence\ManualUploads`.

## Privacy

Generated `Evidence`, `Reports`, and `Logs` contain environment-specific data and are ignored by git in this toolkit folder. The default output location is `C:\temp\Cyberark-heath`; review or sanitize that folder before sharing results.
