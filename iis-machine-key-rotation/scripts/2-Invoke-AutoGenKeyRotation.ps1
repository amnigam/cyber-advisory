<#
.SYNOPSIS
    Step 2 of 3 - Rotates the auto-generated ASP.NET machine key of the named IIS
    app pools by deleting the stored key so ASP.NET creates a new one.

.DESCRIPTION
    For each app pool you name, the script:
      1. Finds the pool's identity and every other pool that runs as the same
         identity (they share one key, so they are rotated together).
      2. Shows the current key thumbprint(s) and asks you to confirm.
      3. Stops those pools and waits until their worker processes (w3wp.exe)
         have exited, so no running process still holds the old key in memory.
      4. Deletes the stored key values (AutoGenKeyV4 / AutoGenKey,
         AutoGenKeyFormat, AutoGenKeyCreationTime) from every location for that
         identity: HKLM AutoGenKeys\<SID> in the 64-bit and 32-bit views, and the
         profile hive, which it loads temporarily if needed. The <SID> registry key
         itself is kept, so its permissions stay as they are.
      5. Starts the pools that were running before, even if a step failed.
      6. Optionally requests the URLs you give, so ASP.NET creates the new key now.

    Memory-only pools (LoadUserProfile False and no HKLM AutoGenKeys key) never
    store their key, so a restart is the rotation. For those pools the script
    restarts them and deletes any old key left in their profile from when
    LoadUserProfile was True, so it cannot come back if the setting is changed.
    Prove the rotation with the replay test; there is no thumbprint to compare.

    It does NOT:
      - rotate pools running as LocalSystem or an account in the local
        Administrators group (the key is an LSA secret); it refuses those.
        Use an explicit <machineKey> for them instead.
      - back up the old key. A backup would be a copy of a possibly stolen key.
      - prove the rotation. Run step 3 for that.

    Effect on users: everyone using these apps is signed out, and forms that are
    open during the change fail with "Validation of viewstate MAC failed".

    Run it in an elevated 64-bit Windows PowerShell 5.1 window, in a change window,
    after the December patches are installed and the server has been rebooted.
    Try it with -WhatIf first.

.PARAMETER AppPool
    Names of the app pools to rotate.

.PARAMETER WarmUpUrl
    URLs served by those pools. Each is requested once after the restart so the
    new key is created right away (any response, even an error page, is fine).

.EXAMPLE
    .\2-Invoke-AutoGenKeyRotation.ps1 -AppPool 'PortalPool' -WhatIf

.EXAMPLE
    .\2-Invoke-AutoGenKeyRotation.ps1 -AppPool 'PortalPool' -WarmUpUrl 'https://localhost/portal/'
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][string[]]$AppPool,
    [string[]]$WarmUpUrl,
    [int]$StopTimeoutSeconds = 90
)

$ErrorActionPreference = 'Stop'
Import-Module WebAdministration

#region shared helpers (identical in all three scripts)
function Open-RegKey([string]$Hive, [string]$View, [string]$Path, [bool]$Writable = $false) {
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($Hive, $View)
    try { $base.OpenSubKey($Path, $Writable) } finally { $base.Close() }
}

function Get-PoolAccount($Pool) {
    $pm = $Pool.processModel
    switch ([string]$pm.identityType) {
        'ApplicationPoolIdentity' { "IIS APPPOOL\$($Pool.Name)" }
        'NetworkService'          { 'NT AUTHORITY\NETWORK SERVICE' }
        'LocalService'            { 'NT AUTHORITY\LOCAL SERVICE' }
        'LocalSystem'             { 'NT AUTHORITY\SYSTEM' }
        default                   { ([string]$pm.userName) -replace '^\.\\', "$env:COMPUTERNAME\" }
    }
}

function ConvertTo-Sid([string]$Account) {
    try {
        ([System.Security.Principal.NTAccount]$Account).Translate(
            [System.Security.Principal.SecurityIdentifier]).Value
    }
    catch { $null }
}

function Get-KeyStores([string]$Sid) {
    foreach ($v in @(@{ Ver = '4.0.30319.0'; Value = 'AutoGenKeyV4' }, @{ Ver = '2.0.50727.0'; Value = 'AutoGenKey' })) {
        [pscustomobject]@{ Hive = 'LocalMachine'; View = 'Registry64'; Label = 'HKLM 64-bit'; Path = "SOFTWARE\Microsoft\ASP.NET\$($v.Ver)\AutoGenKeys\$Sid"; ValueName = $v.Value }
        [pscustomobject]@{ Hive = 'LocalMachine'; View = 'Registry32'; Label = 'HKLM 32-bit'; Path = "SOFTWARE\Microsoft\ASP.NET\$($v.Ver)\AutoGenKeys\$Sid"; ValueName = $v.Value }
        [pscustomobject]@{ Hive = 'Users';        View = 'Default';    Label = 'Profile hive'; Path = "$Sid\Software\Microsoft\ASP.NET\$($v.Ver)"; ValueName = $v.Value }
    }
}

function Read-AutoGenKey($Store) {
    $k = Open-RegKey $Store.Hive $Store.View $Store.Path
    if ($null -eq $k) { return }
    try {
        $bytes = $k.GetValue($Store.ValueName)
        if ($bytes -isnot [byte[]]) { return }
        $created = ''
        $raw = $k.GetValue('AutoGenKeyCreationTime')
        if ($raw -is [byte[]] -and $raw.Length -eq 8) { $raw = [BitConverter]::ToInt64($raw, 0) }
        if (($raw -is [long] -or $raw -is [int]) -and $raw -gt 0) {
            $created = [DateTime]::FromFileTimeUtc([long]$raw).ToString('yyyy-MM-dd HH:mm:ss')
        }
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $tp = ([BitConverter]::ToString($sha.ComputeHash($bytes))) -replace '-', '' }
        finally { $sha.Dispose() }
        [pscustomobject]@{ Thumbprint = $tp; CreatedUtc = $created }
    }
    finally { $k.Close() }
}

function Test-HklmKeyProvisioned([string]$Sid) {
    # True if an HKLM AutoGenKeys\<SID> key exists (set up by aspnet_regiis -ga or a script).
    foreach ($ver in '4.0.30319.0', '2.0.50727.0') {
        foreach ($view in 'Registry64', 'Registry32') {
            $k = Open-RegKey 'LocalMachine' $view "SOFTWARE\Microsoft\ASP.NET\$ver\AutoGenKeys\$Sid"
            if ($k) { $k.Close(); return $true }
        }
    }
    $false
}

function Get-AdminSids {
    try { @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { $_.SID.Value }) }
    catch { Write-Warning 'Could not list the local Administrators group; admin accounts will not be detected.'; @() }
}

function Get-KeyMode($Pool, [string]$Sid, $AdminSids) {
    # Where ASP.NET keeps this pool's auto-generated key:
    #   'LSA secret'          LocalSystem or a local administrator account - these scripts cannot read or rotate it
    #   'Persisted (HKLM)'    an HKLM AutoGenKeys\<SID> key exists
    #   'Persisted (profile)' the account's profile is loaded (LoadUserProfile True, NetworkService, LocalService)
    #   'Memory-only'         LoadUserProfile False and no HKLM key: a new key at every restart
    #   'Unknown'             the account could not be resolved
    $type = [string]$Pool.processModel.identityType
    if ($type -eq 'LocalSystem' -or ($Sid -and $AdminSids -contains $Sid)) { return 'LSA secret' }
    if (-not $Sid) { return 'Unknown' }
    if (Test-HklmKeyProvisioned $Sid) { return 'Persisted (HKLM)' }
    if ($type -in 'NetworkService', 'LocalService') { return 'Persisted (profile)' }
    if ([string]$Pool.processModel.loadUserProfile -eq 'False') { return 'Memory-only' }
    'Persisted (profile)'
}
#endregion

#region rotation helpers
function Remove-AutoGenKey($Store) {
    $k = Open-RegKey $Store.Hive $Store.View $Store.Path $true
    if ($null -eq $k) { return 0 }
    try {
        $n = 0
        foreach ($name in $Store.ValueName, 'AutoGenKeyFormat', 'AutoGenKeyCreationTime') {
            if ($null -ne $k.GetValue($name)) { $k.DeleteValue($name); $n++ }
        }
        $n
    }
    finally { $k.Close() }
}

function Mount-ProfileHive([string]$Sid) {
    # Returns $true only if this script loaded the hive (and so must unload it).
    $loaded = Open-RegKey 'Users' 'Default' $Sid
    if ($loaded) { $loaded.Close(); return $false }
    $p = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$Sid" -ErrorAction SilentlyContinue
    if (-not $p) { return $false }
    $dat = Join-Path ([Environment]::ExpandEnvironmentVariables($p.ProfileImagePath)) 'NTUSER.DAT'
    if (-not (Test-Path -LiteralPath $dat)) { return $false }
    & reg.exe load "HKU\$Sid" $dat | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not load the profile hive for $Sid ($dat)" }
    $true
}

function Dismount-ProfileHive([string]$Sid) {
    [GC]::Collect(); [GC]::WaitForPendingFinalizers()
    & reg.exe unload "HKU\$Sid" | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Warning "Could not unload HKU\$Sid. It unloads at the next reboot." }
}

function Wait-PoolStopped([string]$Name, [int]$Timeout) {
    $deadline = (Get-Date).AddSeconds($Timeout)
    while ((Get-Date) -lt $deadline) {
        $state = (Get-WebAppPoolState -Name $Name).Value
        $workers = @(Get-ChildItem "IIS:\AppPools\$Name\WorkerProcesses" -ErrorAction SilentlyContinue).Count
        if ($state -eq 'Stopped' -and $workers -eq 0) { return }
        Start-Sleep -Seconds 1
    }
    throw "App pool '$Name' did not stop within $Timeout seconds"
}
#endregion

# --- 1. Work out which pools and identities are affected -------------------------
$allPools = @(Get-ChildItem IIS:\AppPools)
$missing = $AppPool | Where-Object { $allPools.Name -notcontains $_ }
if ($missing) { throw "App pool(s) not found: $($missing -join ', ')" }

$adminSids = Get-AdminSids

$poolSid = @{}; $poolMode = @{}
foreach ($p in $allPools) {
    $poolSid[$p.Name] = ConvertTo-Sid (Get-PoolAccount $p)
    $poolMode[$p.Name] = Get-KeyMode $p $poolSid[$p.Name] $adminSids
}

$targetSids = @()
foreach ($name in $AppPool) {
    $p = $allPools | Where-Object Name -eq $name
    $sid = $poolSid[$name]
    if ([string]$p.processModel.identityType -eq 'LocalSystem') {
        throw "'$name' runs as LocalSystem; its key is an LSA secret. Use an explicit <machineKey> instead."
    }
    if (-not $sid) { throw "The identity of '$name' could not be resolved to a SID." }
    if ($poolMode[$name] -eq 'LSA secret') {
        throw "'$name' runs as an administrator account; its key is an LSA secret. Use an explicit <machineKey> instead."
    }
    $targetSids += $sid
}
$targetSids = @($targetSids | Select-Object -Unique)

# Every pool that runs as one of these identities shares the key.
$targetPools = @($allPools | Where-Object { $targetSids -contains $poolSid[$_.Name] })
$extra = $targetPools.Name | Where-Object { $AppPool -notcontains $_ }
if ($extra) { Write-Warning "Also included because they share an identity (and key): $($extra -join ', ')" }

Write-Host "`nKey mode per pool:" -ForegroundColor Cyan
foreach ($p in $targetPools) { Write-Host ("  {0,-30} {1}" -f $p.Name, $poolMode[$p.Name]) }
$memOnly = @($targetPools | Where-Object { $poolMode[$_.Name] -eq 'Memory-only' } | ForEach-Object Name)
if ($memOnly) {
    Write-Host ("  Memory-only pools ({0}) keep no key on disk: the restart itself rotates the key." -f ($memOnly -join ', '))
    Write-Host '  Any old key left in their profile is deleted so it cannot return if LoadUserProfile is set to True.'
}

# --- 2. Show the current keys ------------------------------------------------------
Write-Host "`nCurrent keys:" -ForegroundColor Cyan
$foundAny = @{}
foreach ($sid in $targetSids) {
    $names = ($targetPools | Where-Object { $poolSid[$_.Name] -eq $sid }).Name -join ', '
    foreach ($s in Get-KeyStores $sid) {
        $hit = Read-AutoGenKey $s
        if ($hit) {
            $foundAny[$sid] = $true
            Write-Host ("  {0}`n    {1}: {2}`n    Created (UTC): {3}  Thumbprint: {4}" -f $names, $s.Label, $s.Path, $hit.CreatedUtc, $hit.Thumbprint)
        }
    }
    if (-not $foundAny[$sid]) {
        Write-Warning "No stored key found for $names. If those pools are stopped, their profile hive may not be loaded yet; the script checks it again once the pools are stopped."
    }
}

$desc = "Stop app pools [$($targetPools.Name -join ', ')], delete their auto-generated machine key, and start them again"
if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, $desc)) { return }

# --- 3-5. Stop, delete, start ------------------------------------------------------
$wasRunning = @($targetPools | Where-Object { (Get-WebAppPoolState -Name $_.Name).Value -ne 'Stopped' } | ForEach-Object Name)
$deleted = @{}
try {
    foreach ($name in $wasRunning) { Write-Host "Stopping $name"; Stop-WebAppPool -Name $name }
    foreach ($p in $targetPools) { Wait-PoolStopped $p.Name $StopTimeoutSeconds }

    foreach ($sid in $targetSids) {
        $mounted = Mount-ProfileHive $sid
        try {
            $deleted[$sid] = 0
            foreach ($s in Get-KeyStores $sid) {
                $n = Remove-AutoGenKey $s
                if ($n -gt 0) { Write-Host "  Deleted $n value(s) at $($s.Label): $($s.Path)"; $deleted[$sid] += $n }
            }
        }
        finally { if ($mounted) { Dismount-ProfileHive $sid } }
        $sidPools = @($targetPools | Where-Object { $poolSid[$_.Name] -eq $sid })
        $allMem = @($sidPools | Where-Object { $poolMode[$_.Name] -ne 'Memory-only' }).Count -eq 0
        if ($deleted[$sid] -eq 0 -and $allMem) {
            Write-Host "  $($sidPools.Name -join ', '): memory-only, nothing stored to delete. The restart rotates the key."
        }
        elseif ($deleted[$sid] -eq 0) {
            Write-Warning "Nothing was deleted for $($sidPools.Name -join ', '). The key may be an LSA secret, or an explicit <machineKey> applies; check the app's configuration."
        }
    }
}
finally {
    foreach ($name in $wasRunning) {
        try { Write-Host "Starting $name"; Start-WebAppPool -Name $name }
        catch { Write-Warning "Could not start '$name': $($_.Exception.Message)" }
    }
}

# --- 6. Warm up --------------------------------------------------------------------
foreach ($u in $WarmUpUrl) {
    try { $r = Invoke-WebRequest -Uri $u -UseBasicParsing -TimeoutSec 120; Write-Host "Warm-up $u -> $($r.StatusCode)" }
    catch { Write-Host "Warm-up $u -> $($_.Exception.Message) (an error page still starts the app)" }
}

if ($memOnly) {
    Write-Host "`nMemory-only pools ($($memOnly -join ', ')): prove the rotation with the replay test (old cookie and old ViewState must be rejected)." -ForegroundColor Yellow
}
Write-Host "`nDone. Browse each app (if you gave no -WarmUpUrl), then run step 3:" -ForegroundColor Green
Write-Host "  .\3-Test-AutoGenKeyRotation.ps1 -BaselineCsv <your before.csv> -AppPool $($targetPools.Name -join ',')"
