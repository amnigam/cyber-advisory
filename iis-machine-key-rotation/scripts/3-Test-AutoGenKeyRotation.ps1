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
      NO KEY FOUND   No stored key. Browse the app and run this again. If it stays
                     empty, the key is memory-only or an LSA secret, and the pool
                     needs an explicit <machineKey>.
      NO BASELINE    A key exists but the pool had no key in the baseline, so
                     there is nothing to compare it with.

    The old thumbprints are compared against every location, not just the one
    they came from, so a key that moved (for example from the profile hive to
    HKLM) is still caught.

    The script ends with exit code 0 if every checked pool shows ROTATED, and 1
    otherwise, so it can be used in automation.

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
#endregion

$baseline = @(Import-Csv -Path $BaselineCsv)
$oldPrints = @($baseline | Where-Object Thumbprint | ForEach-Object Thumbprint | Select-Object -Unique)
if ($oldPrints.Count -eq 0) { Write-Warning 'The baseline contains no thumbprints, so nothing can be compared.' }

$names = if ($AppPool) { $AppPool } else { @($baseline.Pool | Select-Object -Unique) }
$allPools = @(Get-ChildItem IIS:\AppPools)

$results = foreach ($name in $names) {
    $pool = $allPools | Where-Object Name -eq $name
    if (-not $pool) {
        [pscustomobject]@{ Pool = $name; Status = 'POOL NOT FOUND'; CreatedUtc = ''; NewThumbprint = ''; OldThumbprint = ''; Store = '' }
        continue
    }
    $sid = ConvertTo-Sid (Get-PoolAccount $pool)
    $old = (@($baseline | Where-Object { $_.Pool -eq $name -and $_.Thumbprint }).Thumbprint | Select-Object -Unique) -join ' / '
    $hits = @()
    if ($sid) {
        foreach ($s in Get-KeyStores $sid) {
            $h = Read-AutoGenKey $s
            if ($h) { $hits += [pscustomobject]@{ Store = "$($s.Label): $($s.Path)"; Key = $h } }
        }
    }
    if ($hits.Count -eq 0) {
        $note = if ([string]$pool.state -ne 'Started') { 'NO KEY FOUND (pool is not running)' } else { 'NO KEY FOUND' }
        [pscustomobject]@{ Pool = $name; Status = $note; CreatedUtc = ''; NewThumbprint = ''; OldThumbprint = $old; Store = '' }
        continue
    }
    foreach ($h in $hits) {
        $status = if ($oldPrints -contains $h.Key.Thumbprint) { 'NOT ROTATED' }
                  elseif (-not $old) { 'NO BASELINE' }
                  else { 'ROTATED' }
        [pscustomobject]@{
            Pool = $name; Status = $status; CreatedUtc = $h.Key.CreatedUtc
            NewThumbprint = $h.Key.Thumbprint; OldThumbprint = $old; Store = $h.Store
        }
    }
}

$results | Format-List Pool, Status, CreatedUtc, NewThumbprint, OldThumbprint, Store
if ($OutCsv) { $results | Export-Csv -Path $OutCsv -NoTypeInformation }

$bad = @($results | Where-Object Status -ne 'ROTATED')
if ($bad.Count -eq 0) {
    Write-Host 'PASS: every checked pool has a new key. Now do the cookie/ViewState replay test and recheck after a reboot.' -ForegroundColor Green
    exit 0
}
Write-Host "FAIL: $($bad.Count) result(s) are not ROTATED: $(@($bad.Pool | Select-Object -Unique) -join ', ')" -ForegroundColor Red
exit 1
