<#
.SYNOPSIS
    Step 1 of 3 - Records the thumbprint of the auto-generated ASP.NET machine key
    that each IIS application pool currently uses. READ-ONLY: changes nothing.

.DESCRIPTION
    When <machineKey> is set to AutoGenerate, ASP.NET keeps one master key per app
    pool identity in the registry. This script finds that key for each pool and
    shows a SHA-256 thumbprint of it, plus the time the key was created. It never
    shows or saves the key itself, so the output is safe to keep as evidence.

    Places it checks for each identity (both .NET 4.x and .NET 2.0/3.5):
      - HKLM\SOFTWARE\Microsoft\ASP.NET\<ver>\AutoGenKeys\<SID>   (64-bit and 32-bit views)
      - HKU\<SID>\Software\Microsoft\ASP.NET\<ver>                (user profile hive)

    It cannot read keys kept as LSA secrets (pools running as LocalSystem or an
    administrator account). Those pools show "No key found".

    The thumbprint is of the stored master key. With IsolateApps, each app's
    working key is derived from it, so it will not match any key in a config file,
    but any change to the master key changes every derived key.

    Run it:
      - in an elevated 64-bit Windows PowerShell 5.1 window on the IIS server
      - while the app pools are running, after browsing each app once
        (a user profile hive is only loaded while its pool is running)

    Save the CSV. Step 3 compares against it.

.PARAMETER AppPool
    Names of the app pools to check. Leave out to check every pool.

.PARAMETER OutCsv
    Path of the CSV file to write (the "before" baseline). Keep it; step 3 needs it.

.EXAMPLE
    .\1-Get-AutoGenKeyThumbprint.ps1 -OutCsv C:\KeyRotation\before.csv

.EXAMPLE
    .\1-Get-AutoGenKeyThumbprint.ps1 -AppPool 'PortalPool','ApiPool' -OutCsv C:\KeyRotation\before.csv
#>
[CmdletBinding()]
param(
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

function Get-PoolKeyReport($Pool) {
    $account = Get-PoolAccount $Pool
    $sid = ConvertTo-Sid $account
    $row = [ordered]@{
        Server = $env:COMPUTERNAME; Pool = $Pool.Name; PoolState = [string]$Pool.state
        Account = $account; Sid = $sid; Store = ''; ValueName = ''; CreatedUtc = ''; Thumbprint = ''; Note = ''
    }
    if (-not $sid) { $row.Note = 'Account could not be resolved to a SID'; return [pscustomobject]$row }

    $found = $false
    foreach ($s in Get-KeyStores $sid) {
        $hit = Read-AutoGenKey $s
        if ($null -eq $hit) { continue }
        $found = $true
        $out = [ordered]@{}
        foreach ($k in $row.Keys) { $out[$k] = $row[$k] }
        $out.Store = "$($s.Label): $($s.Path)"; $out.ValueName = $s.ValueName
        $out.CreatedUtc = $hit.CreatedUtc; $out.Thumbprint = $hit.Thumbprint
        [pscustomobject]$out
    }
    if (-not $found) {
        $row.Note = if ([string]$Pool.processModel.identityType -eq 'LocalSystem') {
            'Key is an LSA secret (LocalSystem); this script cannot read it'
        } else {
            'No key found: browse the app first; or the pool is stopped (profile hive not loaded); or the account is an administrator (LSA secret); or the key is memory-only'
        }
        [pscustomobject]$row
    }
}
#endregion

$pools = @(Get-ChildItem IIS:\AppPools | Where-Object { -not $AppPool -or $AppPool -contains $_.Name })
if ($AppPool) {
    $missing = $AppPool | Where-Object { $pools.Name -notcontains $_ }
    if ($missing) { throw "App pool(s) not found: $($missing -join ', ')" }
}

$report = foreach ($p in $pools) { Get-PoolKeyReport $p }

$report | Format-List Pool, PoolState, Account, Store, CreatedUtc, Thumbprint, Note

if ($OutCsv) {
    $report | Export-Csv -Path $OutCsv -NoTypeInformation
    Write-Host "Baseline saved to $OutCsv. Keep it for step 3." -ForegroundColor Green
}

# Pools that share an identity share one key: they must be rotated together.
# Checked against ALL pools on the server, so a pool you did not name is still flagged.
$allSids = foreach ($p in Get-ChildItem IIS:\AppPools) {
    [pscustomobject]@{ Pool = $p.Name; Sid = ConvertTo-Sid (Get-PoolAccount $p) }
}
foreach ($sid in @($report | Where-Object Sid | ForEach-Object Sid | Select-Object -Unique)) {
    $sharing = @($allSids | Where-Object Sid -eq $sid | ForEach-Object Pool)
    if ($sharing.Count -gt 1) {
        Write-Warning "These pools share one identity and one key; rotate them together: $($sharing -join ', ')"
    }
}
