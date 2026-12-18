# cyber-advisory

Security advisories, runbooks and supporting scripts.

## Contents

### [IIS machine key rotation](./iis-machine-key-rotation) — NemesIIS / IIS2Bleed, December 2026

Rotating auto-generated ASP.NET machine keys on standalone Windows IIS servers after
CVE-2026-142748 (NemesIIS), CVE-2026-145705 (IIS2Bleed) and CVE-2026-105519.

| Item | Description |
|---|---|
| [Advisory](./iis-machine-key-rotation/docs/ADVISORY-single-server-machine-keys.md) | Best practices for machine keys on single servers: explicit vs auto-generated keys, identities, rotation, verification, monitoring |
| [Runbook](./iis-machine-key-rotation/docs/RUNBOOK.md) | How to run the three scripts, with commands, outputs and troubleshooting |
| [`1-Get-AutoGenKeyThumbprint.ps1`](./iis-machine-key-rotation/scripts/1-Get-AutoGenKeyThumbprint.ps1) | Read-only. Records the SHA-256 thumbprint of each app pool's current auto-generated key |
| [`2-Invoke-AutoGenKeyRotation.ps1`](./iis-machine-key-rotation/scripts/2-Invoke-AutoGenKeyRotation.ps1) | Rotates the auto-generated key of the named app pools |
| [`3-Test-AutoGenKeyRotation.ps1`](./iis-machine-key-rotation/scripts/3-Test-AutoGenKeyRotation.ps1) | Read-only. Confirms the new key is in place and shows its thumbprint |

Quick start (elevated 64-bit Windows PowerShell on the IIS server):

```powershell
.\1-Get-AutoGenKeyThumbprint.ps1 -AppPool 'PortalPool' -OutCsv C:\KeyRotation\before.csv
.\2-Invoke-AutoGenKeyRotation.ps1 -AppPool 'PortalPool' -WhatIf
.\2-Invoke-AutoGenKeyRotation.ps1 -AppPool 'PortalPool' -WarmUpUrl 'https://localhost/portal/'
.\3-Test-AutoGenKeyRotation.ps1 -BaselineCsv C:\KeyRotation\before.csv -AppPool 'PortalPool'
```

> The scripts were tested against mock IIS and registry data, not on a live server.
> Validate the full procedure on a non-production server first.
