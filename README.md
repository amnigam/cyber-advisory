# cyber-advisory

Security advisories, runbooks and supporting scripts.

## Contents

### [IIS machine key rotation](./iis-machine-key-rotation) — NemesIIS / IIS2Bleed, December 2026

Rotating and hardening ASP.NET machine keys on Windows IIS servers — standalone servers and server
farms — after CVE-2026-142748 (NemesIIS), CVE-2026-145705 (IIS2Bleed) and CVE-2026-105519.

| Item | Description |
|---|---|
| [Advisory](./iis-machine-key-rotation/docs/ADVISORY-machine-keys.md) | Our four configurations ranked (memory-only, single-server explicit key, farm explicit key, persisted auto-generated key), target state, controls, rotation, evidence, monitoring |
| [CI/CD handling](./iis-machine-key-rotation/docs/CI-CD-machine-key-handling.md) | Impact of encrypting `web.config` on Harness/Jenkins builds; RSA container setup and rotation; deploy-time vs build-time encryption; pipeline gates |
| [Runbook](./iis-machine-key-rotation/docs/RUNBOOK.md) | How to run the three scripts, including memory-only pools, with commands, outputs, exit codes and troubleshooting |
| [Word summary](./iis-machine-key-rotation/docs/Machine%20Key%20Rotation%20Advisory%20-%20Standalone%20IIS%20Servers.docx) | Short advisory for standalone servers, for circulation |
| [`1-Get-AutoGenKeyThumbprint.ps1`](./iis-machine-key-rotation/scripts/1-Get-AutoGenKeyThumbprint.ps1) | Read-only. Reports each app pool's key mode and the SHA-256 thumbprint of its stored auto-generated key |
| [`2-Invoke-AutoGenKeyRotation.ps1`](./iis-machine-key-rotation/scripts/2-Invoke-AutoGenKeyRotation.ps1) | Rotates the auto-generated key of the named app pools (for memory-only pools, the restart is the rotation) |
| [`3-Test-AutoGenKeyRotation.ps1`](./iis-machine-key-rotation/scripts/3-Test-AutoGenKeyRotation.ps1) | Read-only. Confirms the new key is in place, or flags memory-only pools that need the replay test |

Quick start (elevated 64-bit Windows PowerShell on the IIS server):

```powershell
.\1-Get-AutoGenKeyThumbprint.ps1 -AppPool 'PortalPool' -OutCsv C:\KeyRotation\before.csv
.\2-Invoke-AutoGenKeyRotation.ps1 -AppPool 'PortalPool' -WhatIf
.\2-Invoke-AutoGenKeyRotation.ps1 -AppPool 'PortalPool' -WarmUpUrl 'https://localhost/portal/'
.\3-Test-AutoGenKeyRotation.ps1 -BaselineCsv C:\KeyRotation\before.csv -AppPool 'PortalPool'
```

Script 3 exit codes: `0` rotated, `2` memory-only pools need the replay test, `1` anything else.

> The scripts were tested against mock IIS and registry data, not on a live server.
> Validate the full procedure on a non-production server first.

## Change log

- **18 Dec 2026 (rev 2):** corrected where auto-generated keys live when Load User Profile is False
  (memory-only unless an HKLM key was set up — not HKLM automatically); scripts now report each
  pool's key mode, handle memory-only pools and stale profile keys, and script 3 has a new exit
  code 2; advisory rewritten to cover all four configurations including farms; CI/CD document and
  Word summary added.
- **18 Dec 2026:** initial scripts, runbook and single-server advisory.
