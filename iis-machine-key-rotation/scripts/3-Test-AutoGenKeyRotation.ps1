<#
.SYNOPSIS
    Step 3 of 3 - Confirms that the auto-generated ASP.NET machine key has been
    replaced and shows the new key's thumbprint. READ-ONLY: changes nothing.

.DESCRIPTION
    Reads each pool's current key thumbprint the same way step 1 does and compares
    it with the baseline CSV from step 1. Results:

      ROTATED        A key is in place and its thumbprint is not in the baseline.
      NOT ROTATED    The thumbprint matches a key from the baseline. The old key
                     is still stored, so rotation failed for this location.
      MEMORY-ONLY    LoadUserProfile is False and no HKLM key exists: the key is
                     never stored and changes at every restart. There is no
                     thumbprint; prove the rotation with the replay test.
      STALE KEY      A memory-only pool still has an old key in its profile. It
                     is not used now, but would come back if LoadUserProfile were
                     set to True. Delete it with script 2.
      LSA SECRET     LocalSystem or an administrator account. Not readable by
                     these scripts; move the app to an explicit <machineKey>.
      NO KEY FOUND   No stored key. Browse the app and run this again. If it stays
                     empty, an explicit <machineKey> may apply; check the config.
      NO BASELINE    A key exists but the pool had no key in the baseline, so
                     there is nothing to compare it with.

    The old thumbprints are compared against every location, not just the one
    they came from, so a key that moved (for example from the profile hive to
    HKLM) is still caught.

    Exit codes, for automation:
      0  every checked pool shows ROTATED
      2  nothing failed, but some pools are MEMORY-ONLY and need the replay test
      1  anything else (NOT ROTATED, STALE KEY, NO KEY FOUND, LSA SECRET, ...)

    A changed thumbprint shows the registry holds a new key. To prove the app
    uses it, also replay an old sign-in cookie and an old __VIEWSTATE post: both
    must be rejected. Then reboot and run this script again: the thumbprint must
    stay the same new value.

    Run it in an elevated 64-bit Windows PowerShell 5.1 window, while the pools
    are running and after browsing each app once.

.PARAMETER BaselineCsv
    The CSV written by step 1 before the rotation.

.PARAMETER AppPool
    Names of the app pools to check. Leave out to check every pool in the baseline.

.PARAMETER OutCsv
    Optional path to save the results (the "after" evidence).

.EXAMPLE
    .\3-Test-AutoGenKeyRotation.ps1 -BaselineCsv C:\KeyRotation\before.csv -OutCsv C:\KeyRotation\after.csv
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BaselineCsv,
    [string[]]$AppPool,
    [string]$OutCsv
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

$baseline = @(Import-Csv -Path $BaselineCsv)
$oldPrints = @($baseline | Where-Object Thumbprint | ForEach-Object Thumbprint | Select-Object -Unique)
if ($oldPrints.Count -eq 0) { Write-Warning 'The baseline contains no thumbprints, so nothing can be compared.' }

$names = if ($AppPool) { $AppPool } else { @($baseline.Pool | Select-Object -Unique) }
$allPools = @(Get-ChildItem IIS:\AppPools)
$adminSids = Get-AdminSids

function New-Result($Pool, $Mode, $Status, $Created, $New, $Old, $Store) {
    [pscustomobject]@{ Pool = $Pool; KeyMode = $Mode; Status = $Status; CreatedUtc = $Created
                       NewThumbprint = $New; OldThumbprint = $Old; Store = $Store }
}

$results = foreach ($name in $names) {
    $pool = $allPools | Where-Object Name -eq $name
    if (-not $pool) { New-Result $name '' 'POOL NOT FOUND' '' '' '' ''; continue }
    $sid = ConvertTo-Sid (Get-PoolAccount $pool)
    $mode = Get-KeyMode $pool $sid $adminSids
    $old = (@($baseline | Where-Object { $_.Pool -eq $name -and $_.Thumbprint }).Thumbprint | Select-Object -Unique) -join ' / '
    $hits = @()
    if ($sid) {
        foreach ($s in Get-KeyStores $sid) {
            $h = Read-AutoGenKey $s
            if ($h) { $hits += [pscustomobject]@{ Store = "$($s.Label): $($s.Path)"; Hive = $s.Hive; Key = $h } }
        }
    }
    if ($hits.Count -eq 0) {
        $status = switch ($mode) {
            'Memory-only' { 'MEMORY-ONLY (prove with replay test)' }
            'LSA secret'  { 'LSA SECRET (not readable; use an explicit key)' }
            default       { if ([string]$pool.state -ne 'Started') { 'NO KEY FOUND (pool is not running)' } else { 'NO KEY FOUND' } }
        }
        New-Result $name $mode $status '' '' $old ''
        continue
    }
    foreach ($h in $hits) {
        $status = if ($mode -eq 'Memory-only' -and $h.Hive -eq 'Users') { 'STALE KEY (unused; delete with script 2)' }
                  elseif ($oldPrints -contains $h.Key.Thumbprint) { 'NOT ROTATED' }
                  elseif (-not $old) { 'NO BASELINE' }
                  else { 'ROTATED' }
        New-Result $name $mode $status $h.Key.CreatedUtc $h.Key.Thumbprint $old $h.Store
    }
}

$results | Format-List Pool, KeyMode, Status, CreatedUtc, NewThumbprint, OldThumbprint, Store
if ($OutCsv) { $results | Export-Csv -Path $OutCsv -NoTypeInformation }

$mem = @($results | Where-Object { $_.Status -like 'MEMORY-ONLY*' })
$bad = @($results | Where-Object { $_.Status -ne 'ROTATED' -and $_.Status -notlike 'MEMORY-ONLY*' })
if ($bad.Count -gt 0) {
    Write-Host "FAIL: $($bad.Count) result(s) need attention: $(@($bad.Pool | Select-Object -Unique) -join ', ')" -ForegroundColor Red
    exit 1
}
if ($mem.Count -gt 0) {
    Write-Host "CHECK: no stored keys failed, but these pools are memory-only and have no thumbprint: $(@($mem.Pool | Select-Object -Unique) -join ', ')." -ForegroundColor Yellow
    Write-Host '       Prove their rotation with the replay test (old cookie and old ViewState rejected after a recycle).' -ForegroundColor Yellow
    exit 2
}
Write-Host 'PASS: every checked pool has a new key. Now do the cookie/ViewState replay test and recheck after a reboot.' -ForegroundColor Green
exit 0
