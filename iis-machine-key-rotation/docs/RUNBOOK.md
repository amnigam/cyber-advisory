# Runbook: Rotating auto-generated ASP.NET machine keys on standalone IIS servers

This runbook explains how to use the three PowerShell scripts in [`../scripts`](../scripts) to:

1. record the thumbprint of the auto-generated machine key each IIS app pool uses today,
2. rotate that key, and
3. prove that a new key is in place and show its thumbprint.

It applies to **standalone (single) IIS servers** whose `<machineKey>` is set to `AutoGenerate`
(the ASP.NET default). Web farms use explicit keys shared across nodes and are out of scope.

> **Status:** the scripts were tested against mock IIS and registry data, not on a live
> server. Run the whole procedure on a non-production server before production use.

---

## Contents

- [1. Background: where auto-generated keys live](#1-background-where-auto-generated-keys-live)
- [2. Before you start](#2-before-you-start)
- [3. Script 1: record the current thumbprint](#3-script-1-record-the-current-thumbprint)
- [4. Script 2: rotate the key](#4-script-2-rotate-the-key)
- [5. Script 3: confirm the new key](#5-script-3-confirm-the-new-key)
- [6. End-to-end procedure](#6-end-to-end-procedure)
  - [6a. Memory-only pools](#6a-memory-only-pools)
- [7. Proving the application uses the new key](#7-proving-the-application-uses-the-new-key)
- [8. Running on remote servers](#8-running-on-remote-servers)
- [9. Troubleshooting](#9-troubleshooting)
- [10. Handling the evidence files](#10-handling-the-evidence-files)

---

## 1. Background: where auto-generated keys live

With `AutoGenerate`, ASP.NET creates one random **master key per app pool identity** and stores it
in the registry. With `IsolateApps` (the default), each application's working key is derived from
that master key, so a new master key changes every derived key.

An **application pool** runs one or more web apps in its own worker process (`w3wp.exe`), under
a Windows account called its **identity** (by default `ApplicationPoolIdentity`, a virtual account
`IIS APPPOOL\<pool name>` unique to each pool). The pool setting **Load User Profile** decides
whether Windows loads that account's registry profile when the worker starts. You can check both in
IIS Manager → *Application Pools* → select the pool → *Advanced Settings* → *Process Model*, or
with PowerShell:

```powershell
Get-ChildItem IIS:\AppPools | Select-Object Name,
    @{ n = 'Identity'; e = { $_.processModel.identityType } },
    @{ n = 'LoadUserProfile'; e = { $_.processModel.loadUserProfile } }
```

Where the master key is stored depends on the identity and on Load User Profile. The scripts
report this as the pool's **KeyMode**:

| App pool | Location of the master key | KeyMode | How to rotate and prove it |
|---|---|---|---|
| Any identity with an `HKLM\...\AutoGenKeys\<SID>` key set up (by `aspnet_regiis -ga` or a script) | `HKLM\SOFTWARE\Microsoft\ASP.NET\<ver>\AutoGenKeys\<SID>` | Persisted (HKLM) | Scripts 1–3, thumbprint + replay test |
| *Load User Profile* = True, or `NetworkService` / `LocalService` | `HKU\<SID>\Software\Microsoft\ASP.NET\<ver>` (value `AutoGenKeyV4`) | Persisted (profile) | Scripts 1–3, thumbprint + replay test |
| *Load User Profile* = False and no HKLM key | **Nowhere — memory only.** A new key every time the application restarts | Memory-only | A recycle *is* the rotation; prove it with the replay test ([section 6a](#6a-memory-only-pools)) |
| `LocalSystem`, or a custom account in the local Administrators group | LSA secret `L$ASP.NETAutoGenKeysV44.0.30319.0` | LSA secret | **Not handled** — move the app to an explicit key |

Microsoft documents the memory-only behaviour in KB2915218: with Load User Profile = False, the
profile registry is unavailable, so a new key is created each time the application restarts. An
HKLM `AutoGenKeys\<SID>` key exists only if someone created it; it is not created automatically.

> **Correction (18 Dec 2026):** the first version of this runbook said `ApplicationPoolIdentity`
> pools without a profile store their key in HKLM automatically. That is only true when the HKLM key
> has been set up. Otherwise the key is memory-only, which was confirmed in testing.

`<ver>` is `4.0.30319.0` for .NET 4.x (value `AutoGenKeyV4`) and `2.0.50727.0` for .NET 2.0/3.5
(value `AutoGenKey`). A 32-bit app pool on 64-bit Windows can use the 32-bit registry view
(`WOW6432Node`). The scripts check both views and both framework versions.

**Pools that run under the same account share one key.** Rotating one of them rotates all of them,
and they must be stopped together.

### What a "thumbprint" is here

The scripts compute a **SHA-256 hash of the stored key value**. They never print or save the key.
The thumbprint lets you compare keys before and after rotation and keep evidence without keeping
the secret. It will not match anything in a config file, because the working keys are derived from
the stored value.

### A known risk with deleting the key

For **persisted** keys, deleting the registry value and letting ASP.NET create a new one is the only
way to rotate while keeping `AutoGenerate`. However, at least one administrator reported that after deleting the value
and rebooting, the **same** key came back. No confirmed explanation has been published. That is why
script 3 exists: never assume the rotation worked — check it, and check again after a reboot.
If a pool shows `NOT ROTATED`, move it to an explicit key (see the
[advisory](./ADVISORY-machine-keys.md)).

---

## 2. Before you start

### Requirements

| Requirement | Why |
|---|---|
| Windows Server with IIS and the **WebAdministration** module | The scripts read app pools from IIS |
| **Windows PowerShell 5.1, 64-bit** (`powershell.exe`, not `powershell (x86)`) | To see both registry views and the IIS provider |
| **Elevated** session (Run as administrator) | The `AutoGenKeys` keys are readable only by SYSTEM, Administrators and the pool account |
| December 2026 .NET Framework update **and** the Windows update installed, **server rebooted** | Rotating on an unpatched server lets an attacker steal the new key |
| A change window | Rotation signs every user out of the affected apps |

Check you are in a 64-bit, elevated session:

```powershell
[Environment]::Is64BitProcess                     # must be True
([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)   # must be True
```

### Copy the scripts to the server

Copy the three `.ps1` files to a folder only administrators can read, for example
`C:\KeyRotation`. Files downloaded from the internet are blocked by Windows; unblock them:

```powershell
Get-ChildItem C:\KeyRotation\*.ps1 | Unblock-File
```

If your execution policy blocks unsigned scripts, allow them for this session only:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

### Find the app pools that use AutoGenerate

An app uses auto-generated keys when no `<machineKey>` with real hex values applies to it. List the
explicit keys on the server; any app **not** covered by one uses `AutoGenerate`:

```powershell
# Machine-level config (64-bit and 32-bit)
Select-String -Path "$env:windir\Microsoft.NET\Framework*\v*\Config\*.config" -Pattern '<machineKey' |
    Select-Object Path, LineNumber, Line

# Site and application config
Get-Website | ForEach-Object {
    $path = [Environment]::ExpandEnvironmentVariables($_.physicalPath)
    Get-ChildItem $path -Filter web.config -Recurse -ErrorAction SilentlyContinue |
        Select-String -Pattern '<machineKey' | Select-Object Path, Line
}

# Which app pool runs which site, and as which identity
Get-ChildItem IIS:\AppPools | Select-Object Name, State, managedRuntimeVersion,
    @{ n = 'Identity'; e = { $_.processModel.identityType } },
    @{ n = 'User';     e = { $_.processModel.userName } },
    @{ n = 'LoadUserProfile'; e = { $_.processModel.loadUserProfile } },
    @{ n = '32-bit';   e = { $_.enable32BitAppOnWin64 } }
```

(`Import-Module WebAdministration` first if `IIS:\` is not available.)

### Getting help on each script

Every script has built-in help:

```powershell
Get-Help .\1-Get-AutoGenKeyThumbprint.ps1 -Full
Get-Help .\2-Invoke-AutoGenKeyRotation.ps1 -Examples
Get-Help .\3-Test-AutoGenKeyRotation.ps1 -Parameter BaselineCsv
```

---

## 3. Script 1: record the current thumbprint

**File:** `1-Get-AutoGenKeyThumbprint.ps1`
**Changes anything?** No. Read-only.

### What it does

For each app pool it works out the identity and SID, looks in every location listed in
[section 1](#1-background-where-auto-generated-keys-live), and reports:

- the pool's **KeyMode** (Persisted (HKLM), Persisted (profile), Memory-only or LSA secret) and its
  Load User Profile setting,
- where the key is stored,
- when the key was created (`AutoGenKeyCreationTime`, UTC),
- the SHA-256 thumbprint of the key.

It also warns when the pool shares its account (and so its key) with any other pool on the server,
including pools you did not name.

### Parameters

| Parameter | Required | Description |
|---|---|---|
| `-AppPool <string[]>` | No | One or more app pool names. Leave out to check every pool. Stops with an error if a name does not exist. |
| `-OutCsv <string>` | No | Path of the CSV to write. This is the **baseline** that script 3 compares against. |

### Commands

```powershell
# All app pools, show on screen only
.\1-Get-AutoGenKeyThumbprint.ps1

# All app pools, save the baseline
.\1-Get-AutoGenKeyThumbprint.ps1 -OutCsv C:\KeyRotation\before.csv

# One app pool
.\1-Get-AutoGenKeyThumbprint.ps1 -AppPool 'PortalPool' -OutCsv C:\KeyRotation\before-PortalPool.csv

# Several app pools
.\1-Get-AutoGenKeyThumbprint.ps1 -AppPool 'PortalPool','ApiPool' -OutCsv C:\KeyRotation\before.csv

# Only the pools that are running
$running = (Get-ChildItem IIS:\AppPools | Where-Object State -eq 'Started').Name
.\1-Get-AutoGenKeyThumbprint.ps1 -AppPool $running -OutCsv C:\KeyRotation\before.csv
```

### Example output

```
Pool            : PortalPool
PoolState       : Started
Account         : IIS APPPOOL\PortalPool
LoadUserProfile : True
KeyMode         : Persisted (profile)
Store           : Profile hive: S-1-5-82-...\Software\Microsoft\ASP.NET\4.0.30319.0
CreatedUtc      : 2024-01-02 03:04:05
Thumbprint      : 5A648D8015900D89664E00E125DF179636301A2D8FA191C1AA2BD9358EA53A69
Note            :

Pool            : LegacyPool
LoadUserProfile : False
KeyMode         : Memory-only
Store           :
Thumbprint      :
Note            : MEMORY-ONLY: key is never stored and changes at every restart (unless an explicit
                  <machineKey> applies). Prove rotation with the replay test after a recycle.

WARNING: These pools share one identity and one key; rotate them together: SvcA, SvcB
```

A pool can appear more than once if a key exists in more than one location (for example an old
key in the profile hive and a newer one in HKLM). Rotate both.

### Notes you may see

| Note | Meaning | What to do |
|---|---|---|
| `MEMORY-ONLY: ...` | Load User Profile = False and no HKLM key. Nothing is stored, so there is no thumbprint | Follow [section 6a](#6a-memory-only-pools) |
| `STALE: not used while LoadUserProfile is False ...` | A memory-only pool still has an old key in its profile from when Load User Profile was True. Not in use now, but it would come back if the setting were changed | Run script 2 on that pool to delete it |
| `Key is an LSA secret ...` | The pool runs as LocalSystem or an administrator account | Move the app to an explicit key, and change the identity |
| `No key found: browse the app first ...` | Key not created yet, or the pool is stopped (profile hive not loaded) | Start the pool, browse the app, run again. If still empty, check whether an explicit `<machineKey>` applies |
| `Account could not be resolved to a SID` | The configured account does not exist or the domain is unreachable | Fix the pool identity |

### CSV columns

`Server, Pool, PoolState, Account, Sid, LoadUserProfile, KeyMode, Store, ValueName, CreatedUtc, Thumbprint, Note`

---

## 4. Script 2: rotate the key

**File:** `2-Invoke-AutoGenKeyRotation.ps1`
**Changes anything?** Yes. Stops and starts app pools and deletes registry values.

### What it does

1. Checks the pools you named exist and **refuses** any that run as `LocalSystem` or as a member of
   the local Administrators group (their key is an LSA secret).
2. Adds every other pool that runs as the same account, because they share the key.
3. Prints the current thumbprints and asks for confirmation.
4. Stops the pools and waits until their worker processes (`w3wp.exe`) have exited, so no process
   keeps the old key in memory.
5. Deletes `AutoGenKeyV4` / `AutoGenKey`, `AutoGenKeyFormat` and `AutoGenKeyCreationTime` from
   every location for that account: HKLM (64-bit and 32-bit views) and the profile hive, which it
   loads temporarily if needed. The `<SID>` registry key itself is kept so its permissions do not
   change.
6. Starts the pools that were running before — **even if a step failed** (it uses `try/finally`).
7. Optionally requests the URLs you give, so ASP.NET creates the new key straight away.

For **memory-only** pools there is nothing stored to delete: the stop and start *is* the rotation.
The script says so, and still deletes any stale key left in the pool's profile so it cannot return
if Load User Profile is later set to True. Prove the rotation with the replay test.

It does **not** back up the old key. A backup would be a copy of a key that may have been stolen,
and restoring it would undo the rotation.

### Parameters

| Parameter | Required | Description |
|---|---|---|
| `-AppPool <string[]>` | Yes | App pools to rotate. Pools sharing their account are added automatically. |
| `-WarmUpUrl <string[]>` | No | URLs served by those pools. Each is requested once after restart. Any response, even an error page, starts the app. |
| `-StopTimeoutSeconds <int>` | No | How long to wait for each pool to stop. Default `90`. |
| `-WhatIf` | No | Show what would happen, change nothing. **Always run this first.** |
| `-Confirm:$false` | No | Skip the confirmation prompt (for automation). |

### Commands

```powershell
# 1. Dry run: shows current thumbprints and the pools that would be affected
.\2-Invoke-AutoGenKeyRotation.ps1 -AppPool 'PortalPool' -WhatIf

# 2. Rotate one pool (asks for confirmation)
.\2-Invoke-AutoGenKeyRotation.ps1 -AppPool 'PortalPool'

# 3. Rotate and create the new key immediately
.\2-Invoke-AutoGenKeyRotation.ps1 -AppPool 'PortalPool' -WarmUpUrl 'https://localhost/portal/'

# 4. Rotate several pools, with a warm-up URL for each
.\2-Invoke-AutoGenKeyRotation.ps1 -AppPool 'PortalPool','ApiPool' `
    -WarmUpUrl 'https://localhost/portal/','https://localhost/api/health'

# 5. Unattended (no prompt), longer stop timeout, transcript for the change record
Start-Transcript C:\KeyRotation\rotation-$(Get-Date -f yyyyMMdd-HHmm).log
.\2-Invoke-AutoGenKeyRotation.ps1 -AppPool 'PortalPool' -StopTimeoutSeconds 180 -Confirm:$false
Stop-Transcript
```

If the warm-up URL uses a host name or certificate that does not match `localhost`, use the site's
real host name, or browse the app manually instead.

### Example output

```
Current keys:
  PortalPool
    HKLM 64-bit: SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\S-1-5-82-...
    Created (UTC): 2024-01-02 03:04:05  Thumbprint: 5A648D80...
Stopping PortalPool
  Deleted 3 value(s) at HKLM 64-bit: SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\S-1-5-82-...
Starting PortalPool
Warm-up https://localhost/portal/ -> 200

Done. Browse each app (if you gave no -WarmUpUrl), then run step 3:
  .\3-Test-AutoGenKeyRotation.ps1 -BaselineCsv <your before.csv> -AppPool PortalPool
```

### Messages you may see

| Message | Meaning |
|---|---|
| `... runs as LocalSystem; its key is an LSA secret` | Refused. Use an explicit key. |
| `... runs as an administrator account; its key is an LSA secret` | Refused. Use an explicit key, and stop running the pool as an admin. |
| `Also included because they share an identity (and key): X` | Pool X shares the key and is rotated too. |
| `Key mode per pool: ...` | Shows how each pool's key is kept, before anything changes. |
| `<pools>: memory-only, nothing stored to delete. The restart rotates the key.` | Expected for memory-only pools. Prove it with the replay test. |
| `Nothing was deleted for <pools> ...` | A persisted pool had no stored key. The key may be an LSA secret (for example through an admin group the script could not see) or an explicit `<machineKey>` applies. Check the app's configuration. |
| `App pool 'X' did not stop within N seconds` | Long requests are still running. Pools that were running are started again. Retry with a larger `-StopTimeoutSeconds`. |
| `Could not unload HKU\<SID>` | The profile hive stays loaded until the next reboot. Harmless. |

---

## 5. Script 3: confirm the new key

**File:** `3-Test-AutoGenKeyRotation.ps1`
**Changes anything?** No. Read-only.

### What it does

Reads the current thumbprint for each pool exactly as script 1 does and compares it with the
baseline CSV. Old thumbprints are compared against **every** location, so an old key that is still
present anywhere is caught.

| Status | Meaning |
|---|---|
| `ROTATED` | A key is in place and its thumbprint is not in the baseline. Shows the new thumbprint. |
| `NOT ROTATED` | The thumbprint matches a baseline key. The old key is still stored. |
| `MEMORY-ONLY (prove with replay test)` | The key is never stored, so there is no thumbprint. The restart rotated it; prove it with the replay test ([section 6a](#6a-memory-only-pools)). |
| `STALE KEY (unused; delete with script 2)` | A memory-only pool still has an old key in its profile. Run script 2 on that pool. |
| `LSA SECRET (not readable; use an explicit key)` | LocalSystem or an administrator account. Move the app to an explicit key. |
| `NO KEY FOUND` | No stored key for a persisted pool. Browse the app and run again. If it stays empty, check whether an explicit `<machineKey>` applies. Shows `(pool is not running)` when the pool is stopped. |
| `NO BASELINE` | A key exists, but the baseline has no key for this pool, so there is nothing to compare. |
| `POOL NOT FOUND` | The pool name does not exist on this server. |

Exit codes:

| Code | Printed | Meaning |
|---|---|---|
| `0` | `PASS` | Every checked pool shows `ROTATED` |
| `2` | `CHECK` | Nothing failed, but some pools are `MEMORY-ONLY` and need the replay test as proof |
| `1` | `FAIL` | Any other status |

### Parameters

| Parameter | Required | Description |
|---|---|---|
| `-BaselineCsv <string>` | Yes | The CSV written by script 1 before rotation. |
| `-AppPool <string[]>` | No | Pools to check. Leave out to check every pool in the baseline. |
| `-OutCsv <string>` | No | Save the results (the "after" evidence). |

### Commands

```powershell
# All pools in the baseline
.\3-Test-AutoGenKeyRotation.ps1 -BaselineCsv C:\KeyRotation\before.csv

# One pool, saving the evidence
.\3-Test-AutoGenKeyRotation.ps1 -BaselineCsv C:\KeyRotation\before-PortalPool.csv `
    -AppPool 'PortalPool' -OutCsv C:\KeyRotation\after-PortalPool.csv

# Several pools
.\3-Test-AutoGenKeyRotation.ps1 -BaselineCsv C:\KeyRotation\before.csv -AppPool 'PortalPool','ApiPool'

# Use the result in automation
.\3-Test-AutoGenKeyRotation.ps1 -BaselineCsv C:\KeyRotation\before.csv
if ($LASTEXITCODE -eq 1) { throw 'Machine key rotation could not be confirmed' }
if ($LASTEXITCODE -eq 2) { Write-Warning 'Memory-only pools: attach replay-test evidence' }
```

### Example output

```
Pool          : PortalPool
Status        : ROTATED
CreatedUtc    : 2026-12-18 07:15:42
NewThumbprint : 666373A5C4CC310A18872CA337735981CD9764DAC596B678394059833397681E
OldThumbprint : 5A648D8015900D89664E00E125DF179636301A2D8FA191C1AA2BD9358EA53A69
Store         : HKLM 64-bit: SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\S-1-5-82-...

PASS: every checked pool has a new key. Now do the cookie/ViewState replay test and recheck after a reboot.
```

If a pool had keys in two locations before rotation, `OldThumbprint` lists both, separated by `/`.

---

## 6. End-to-end procedure

Do this per server. Times are approximate.

| # | Step | Command / action |
|---|---|---|
| 1 | Confirm patches installed and server rebooted | `Get-HotFix`, check OS build |
| 2 | Browse every app on the pools in scope | Browser or `Invoke-WebRequest` |
| 3 | Capture a sign-in cookie and a `__VIEWSTATE` POST per app ([section 7](#7-proving-the-application-uses-the-new-key)) | Browser dev tools |
| 4 | Record the baseline | `.\1-Get-AutoGenKeyThumbprint.ps1 -AppPool <pools> -OutCsv C:\KeyRotation\before.csv` |
| 5 | Dry run | `.\2-Invoke-AutoGenKeyRotation.ps1 -AppPool <pools> -WhatIf` |
| 6 | Rotate | `.\2-Invoke-AutoGenKeyRotation.ps1 -AppPool <pools> -WarmUpUrl <urls>` |
| 7 | Confirm | `.\3-Test-AutoGenKeyRotation.ps1 -BaselineCsv C:\KeyRotation\before.csv -AppPool <pools> -OutCsv C:\KeyRotation\after.csv` |
| 8 | Replay the old cookie and ViewState — both must be rejected | [Section 7](#7-proving-the-application-uses-the-new-key) |
| 9 | Reboot the server, browse the apps | `Restart-Computer` |
| 10 | Confirm again — thumbprint must equal the new value from step 7, not the old one | `.\3-Test-AutoGenKeyRotation.ps1 -BaselineCsv C:\KeyRotation\before.csv -AppPool <pools> -OutCsv C:\KeyRotation\after-reboot.csv` |
| 11 | Compare step 7 and step 10 | `Compare-Object (Import-Csv after.csv) (Import-Csv after-reboot.csv) -Property Pool,NewThumbprint` — no output means identical |
| 12 | Watch for replay attempts for a few days | [Section 7](#watch-for-attempts-to-use-the-old-key) |
| 13 | Store or destroy the evidence | [Section 10](#10-handling-the-evidence-files) |

If step 7, 8 or 10 fails for a pool, give that app an explicit `<machineKey>` instead (see the
advisory) and repeat steps 7–11 using the replay test as the proof.

### 6a. Memory-only pools

A pool is memory-only when Load User Profile = False, no HKLM `AutoGenKeys\<SID>` key exists, and
it does not run as LocalSystem or an administrator. Script 1 reports these as `KeyMode: Memory-only`.

1. **Confirm it really is memory-only.** "No thumbprint" can also mean an explicit key that a
   recycle does not change. Check that no `<machineKey>` with real values applies to the app at any
   level ([section 2](#find-the-app-pools-that-use-autogenerate)).
2. **Capture old tokens:** a sign-in cookie and a `__VIEWSTATE` POST; confirm both work.
3. **Rotate:** run script 2 on the pool (it restarts the pool and deletes any stale profile key),
   or simply `Restart-WebAppPool -Name <pool>`.
4. **Prove it:** replay both tokens ([section 7](#7-proving-the-application-uses-the-new-key)).
   Both must be rejected. Record this as the evidence; script 3 shows `MEMORY-ONLY` and exits
   with code 2 for these pools.
5. **If the old cookie still works**, the key is not memory-only: an explicit key or an LSA secret
   applies. Investigate and move the app to an explicit key.

The post-patch reboot already gave memory-only pools a new key. Every recycle (by default every
29 hours) and every reboot signs users out. If an app owner needs sign-ins to survive restarts,
move the app to an explicit, encrypted key; do **not** set Load User Profile to True or run
`aspnet_regiis -ga`, which would create a persistent key that then needs managing.

---

## 7. Proving the application uses the new key

A changed thumbprint shows the **registry** holds a new key. The replay test shows the
**application** uses it.

### Before rotation

1. Sign in to the app in a browser.
2. Open developer tools → *Application/Storage* → *Cookies* and copy the forms-authentication
   cookie (usually `.ASPXAUTH`, or the name in `<forms name="...">`).
3. Open a page with a form, submit it, and in the *Network* tab copy the request as cURL or save the
   form fields, including `__VIEWSTATE`, `__VIEWSTATEGENERATOR` and `__EVENTVALIDATION`.
4. Replay both now and confirm they **work** — otherwise the later test proves nothing.

### After rotation

```powershell
# Old sign-in cookie: expect a redirect to the login page (302 to /login or similar)
$cookie = '.ASPXAUTH=<old cookie value>'
Invoke-WebRequest 'https://<site>/protected/page.aspx' -Headers @{ Cookie = $cookie } `
    -MaximumRedirection 0 -UseBasicParsing -ErrorAction SilentlyContinue |
    Select-Object StatusCode, @{ n = 'Location'; e = { $_.Headers.Location } }

# Old ViewState post: expect HTTP 500 / "Validation of viewstate MAC failed"
$body = @{ __VIEWSTATE = '<old value>'; __VIEWSTATEGENERATOR = '<old value>'; __EVENTVALIDATION = '<old value>' }
try { Invoke-WebRequest 'https://<site>/page.aspx' -Method Post -Body $body -UseBasicParsing }
catch { $_.Exception.Response.StatusCode }
```

If the old cookie still signs you in, or the old ViewState is accepted, the app is still using the
old key.

### Watch for attempts to use the old key

After rotation, ViewState signed with the old key fails and ASP.NET logs it. Check the Application
log:

```powershell
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1316; StartTime = (Get-Date).AddDays(-1) } |
    Where-Object Message -match '4009|Viewstate verification failed' |
    Select-Object TimeCreated, Message
```

A few events right after rotation are normal (users with open pages). A steady stream later
suggests someone is replaying forged ViewState with the old key: treat that as an incident.

---

## 8. Running on remote servers

The scripts run locally. To run them on a remote server over PowerShell Remoting, copy them first:

```powershell
$s = New-PSSession -ComputerName WEB01
Invoke-Command -Session $s { New-Item C:\KeyRotation -ItemType Directory -Force | Out-Null }
Copy-Item .\*.ps1 -Destination C:\KeyRotation -ToSession $s

# Baseline
Invoke-Command -Session $s { Set-Location C:\KeyRotation; .\1-Get-AutoGenKeyThumbprint.ps1 -AppPool 'PortalPool' -OutCsv .\before.csv }

# Rotate (no interactive prompt over remoting, so pass -Confirm:$false after the -WhatIf check)
Invoke-Command -Session $s { Set-Location C:\KeyRotation; .\2-Invoke-AutoGenKeyRotation.ps1 -AppPool 'PortalPool' -WhatIf }
Invoke-Command -Session $s { Set-Location C:\KeyRotation; .\2-Invoke-AutoGenKeyRotation.ps1 -AppPool 'PortalPool' -Confirm:$false }

# Confirm and fetch the evidence
Invoke-Command -Session $s { Set-Location C:\KeyRotation; .\3-Test-AutoGenKeyRotation.ps1 -BaselineCsv .\before.csv -AppPool 'PortalPool' -OutCsv .\after.csv; $LASTEXITCODE }
Copy-Item C:\KeyRotation\*.csv -Destination .\evidence\WEB01\ -FromSession $s
Remove-PSSession $s
```

Remote sessions run 64-bit and elevated when you connect as an administrator. Run one server at a
time until you trust the results.

---

## 9. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `Cannot find drive. A drive with the name 'IIS' does not exist` | WebAdministration not loaded or IIS management tools missing | Install *IIS Management Scripts and Tools*; run in 64-bit PowerShell |
| Every pool shows `No key found` | Session not elevated, or 32-bit PowerShell | Use 64-bit PowerShell as administrator |
| A pool shows `No key found` even after browsing | An explicit `<machineKey>` applies, or the pool runs as an admin account the script could not detect | Check the config; use an explicit key |
| A pool shows `Memory-only` | Load User Profile = False and no HKLM key | Expected; follow [section 6a](#6a-memory-only-pools) |
| Script 3 exits with code 2 | Some pools are memory-only | Attach replay-test evidence for those pools |
| Script 3 shows `NOT ROTATED` after script 2 reported deletions | ASP.NET restored the same key, or a second location still holds it | Check `Store` in the output; if the key returns after a reboot, use an explicit key |
| Script 3 shows `NOT ROTATED` for a pool you did not rotate | That pool's key is unchanged, as expected | Limit the check with `-AppPool` |
| Script 3 shows `NO BASELINE` | The baseline CSV was taken for different pools | Use the CSV that includes that pool |
| Users report "Validation of viewstate MAC failed" | Pages opened before rotation | Expected; users refresh the page |
| Users are signed out | Expected effect of rotation | Communicate the change window |
| Script 2 says a pool did not stop | Long-running requests | Increase `-StopTimeoutSeconds`; pools are restarted automatically |

---

## 10. Handling the evidence files

The CSV files contain **thumbprints only**, never the keys. They are safe to attach to a change
record. They do reveal server names, pool names and account names, so treat them as internal.

Do **not** export the `AutoGenKeys` registry keys as a backup: a `.reg` export contains the key in
clear form. If one was made, delete it securely after the rotation is confirmed.

The repository's `.gitignore` excludes `*.csv`, `*.reg` and `*.log` so evidence is not committed by
accident.
