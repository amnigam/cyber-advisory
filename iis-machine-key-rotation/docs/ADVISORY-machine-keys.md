# Advisory: ASP.NET machine keys on IIS — standalone servers and server farms

| | |
|---|---|
| **Applies to** | Windows IIS servers running classic ASP.NET on .NET Framework: standalone servers and server farms |
| **Triggered by** | NemesIIS (CVE-2026-142748), IIS2Bleed (CVE-2026-145705), CVE-2026-105519 — December 2026 |
| **Audience** | Server owners, application owners, DevOps, AppSec, SOC |
| **Date** | 18 December 2026 (revised) |
| **Status** | Draft for internal review |

Related documents:
- [Runbook for the rotation scripts](./RUNBOOK.md)
- [CI/CD handling of machine keys (Harness, Jenkins, RSA provider)](./CI-CD-machine-key-handling.md)
- [Word summary for standalone servers](./Machine%20Key%20Rotation%20Advisory%20-%20Standalone%20IIS%20Servers.docx)

---

## 1. Summary

The ASP.NET machine key signs and encrypts ViewState, forms-authentication cookies and other
tokens. Anyone who holds it can forge ViewState and, through deserialization, run code on the
server — **without any vulnerability**, and **after the server is patched**.

The December 2026 IIS and ASP.NET vulnerabilities were used to steal machine keys: explicit keys
from `web.config` and auto-generated keys from the registry or from the worker process. Patching
closes the way in; it does not invalidate a key that has already been stolen.

**Key messages**

1. Patch and reboot first, then rotate. A key rotated on an unpatched server can be stolen again.
2. Rotate the machine key on every server that was reachable from untrusted networks while
   unpatched, whether or not you found signs of compromise.
3. Prove every rotation with a replay test: an old sign-in cookie and an old ViewState must be
   rejected.
4. Rotation does not remove an attacker who is already on the server. Hunt first; rebuild where
   compromise is confirmed.
5. Move every app to one of the three target configurations in [section 4](#4-target-configurations).

---

## 2. Background

### 2.1 The vulnerabilities

| CVE | Name | Effect relevant to machine keys |
|---|---|---|
| CVE-2026-142748 | NemesIIS | Unauthenticated code execution in the ASP.NET compilation pipeline. Attackers used it to read `web.config`, `machine.config` and the `AutoGenKeys` registry key. Listed in CISA KEV. |
| CVE-2026-145705 | IIS2Bleed | HTTP.sys out-of-bounds read over HTTP/2 and HTTP/3 range requests. Can leak cached file content, including a `web.config` with a clear-text `<machineKey>`. |
| CVE-2026-105519 | — | Separate exploited IIS flaw, fixed by the 10 December out-of-band Windows update. Microsoft treats machine keys as exposed where exploitation is suspected. |

Fixes: the 8 December 2026 .NET Framework security update **and** the December Windows updates,
followed by a **full reboot**. Restarting IIS or recycling app pools is not enough.

### 2.2 Application pools, identities and the user profile

An **application pool** runs one or more web apps in its own worker process (`w3wp.exe`), isolated
from other pools. Each pool runs as a Windows account, its **identity**:

| Identity | Account | Position |
|---|---|---|
| ApplicationPoolIdentity | `IIS APPPOOL\<pool name>`, a virtual account unique to each pool | Default and required |
| NetworkService / LocalService | Built-in accounts shared by every pool that uses them | Avoid: pools sharing an account share one key |
| LocalSystem | `NT AUTHORITY\SYSTEM` | Not allowed |
| Custom account | Local or domain service account | Only when the app needs a named network account; never an administrator; one account per pool |

**Load User Profile** is a per-pool setting. When True, Windows loads the identity's profile
(registry hive and temp folder) and ASP.NET saves the auto-generated key there, where it persists
across restarts. When False, no profile is loaded and — unless an HKLM key has been set up with
`aspnet_regiis -ga` — the auto-generated key lives **only in memory** and is regenerated every time
the application restarts (Microsoft KB2915218). False also moves the app's temp folder to
`%windir%\Temp`.

Check or change both in IIS Manager → *Application Pools* → pool → *Advanced Settings* →
*Process Model* (*Identity*, *Load User Profile*), or:

```powershell
Import-Module WebAdministration
Get-ChildItem IIS:\AppPools | Select-Object Name,
    @{ n = 'Identity'; e = { $_.processModel.identityType } },
    @{ n = 'User'; e = { $_.processModel.userName } },
    @{ n = 'LoadUserProfile'; e = { $_.processModel.loadUserProfile } }
```

The settings are stored in `%windir%\System32\inetsrv\config\applicationHost.config`. Changing the
identity or Load User Profile recycles the pool, signs users out and changes where the key is kept.

---

## 3. Our four configurations, ranked

Ranked from most to least secure against file disclosure (IIS2Bleed) and code execution as the app
pool (NemesIIS). No configuration protects the key from code running inside the worker process.

| Rank | Configuration | Where the key lives | How long a stolen key works | Rotate and prove | Position |
|---|---|---|---|---|---|
| **1** | Single server, AutoGenerate, Load User Profile **False** | Worker process memory only | Until the next recycle or restart (by default ≤ 29 h) | Every restart rotates it; prove with the replay test | **Target** where the app tolerates sign-outs on restart |
| **2** | Single server, explicit key, RSA-encrypted `web.config` | `web.config`, encrypted with a custom RSA container | Until the next planned rotation | Controlled and provable | **Target** where sign-ins must survive restarts |
| **3** | Server farm, explicit key, RSA-encrypted `web.config` | `web.config` on every node, same RSA container on every node | Until the next planned rotation, **on every node** | Controlled, but all nodes at once | **Target** for farms |
| **4** | Single server, AutoGenerate, Load User Profile **True** | The identity's registry profile, kept across reboots | Indefinitely, unless deliberately rotated | Poor: deleting the key has been reported to bring back the same key | **Not allowed** for new apps; migrate existing ones |

Why this order:

- **Rank 1** is never on disk, so file disclosure and backups cannot reveal it; a key stolen by code
  execution dies at the next restart. The post-patch reboot already rotated it.
- **Rank 2** persists until rotated, but rotation is controlled and provable, and encryption keeps
  it safe from file disclosure.
- **Rank 3** is rank 2 with a larger blast radius: one compromised node yields a key valid on all
  nodes, and more copies exist (nodes, pipeline, RSA container export). Farms cannot use rank 1
  because all nodes must share the key, so this is the best a farm can do.
- **Rank 4** combines the long life of an explicit key with none of its control. A key stolen before
  the patch is probably still valid today.

**Rank 1 applies only if all of these are true** — otherwise the pool is really rank 2 or 4:

- the pool runs as ApplicationPoolIdentity, not LocalSystem or an administrator account (those keys
  are kept as an LSA secret, which persists);
- no HKLM `AutoGenKeys\<SID>` key has been set up for it;
- no explicit `<machineKey>` applies from `machine.config`, the root `web.config` or a parent
  `web.config`.

Script 1 in this repository reports each pool's **KeyMode** and flags these cases.

---

## 4. Target configurations

### 4.1 Policy

| Situation | Required configuration |
|---|---|
| Single server, app tolerates sign-outs on every recycle and reboot | Rank 1 |
| Single server, sign-ins or protected data must survive restarts | Rank 2 |
| Server farm | Rank 3 |
| Rank 4 | Not allowed for new apps; existing apps migrated by an agreed date, with an approved exception until then |

### 4.2 Standard controls

| Control | Rank 1 — memory-only | Rank 2 — single, explicit | Rank 3 — farm, explicit |
|---|---|---|---|
| Identity | ApplicationPoolIdentity, one app per pool | Same | Same |
| Key setting | AutoGenerate, `IsolateApps`, Load User Profile False, no HKLM `AutoGenKeys` key | A unique key per app; never one key for all apps at machine level | One key per app, shared by that farm's nodes only |
| Encryption | Nothing to encrypt | `aspnet_regiis -pef` with a custom RSA provider | Same, with the same RSA container on every node |
| Algorithms | Defaults | `HMACSHA256` or stronger; `AES` | Same |
| Key source | Generated by ASP.NET in memory | Vault, injected by the pipeline | Same |
| Rotation | Every recycle (automatic) | After any suspected exposure, and on a schedule (for example yearly) | Same, all nodes in one window |
| Proof | Replay test after a recycle | New vault version deployed, section encrypted, replay test | Same on every node, plus the same key on every node |
| Where the key may exist | Process memory only | Server `web.config` (encrypted) and the vault | Nodes' `web.config` (encrypted), the vault, the deployment step — never a repository or artifact |

### 4.3 Rules for explicit keys (ranks 2 and 3)

- Generate keys with a cryptographic random generator — IIS Manager *Machine Key* → *Generate
  Keys*, Microsoft's `Generate-MachineKey` script, or:

  ```powershell
  $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
  function New-HexKey([int]$n) { $b = New-Object byte[] $n; $rng.GetBytes($b); [BitConverter]::ToString($b) -replace '-','' }
  '<machineKey validationKey="{0}" decryptionKey="{1}" validation="HMACSHA256" decryption="AES" />' -f (New-HexKey 64), (New-HexKey 32)
  ```

- **Never** use keys from documentation, samples, public repositories, vendor defaults or online
  "machine key generators". Attackers keep lists of published keys.
- Use `HMACSHA256` or stronger and `AES`. Not `MD5`, `SHA1`, `DES` or `3DES` (except .NET 2.0/3.5
  apps, which cannot use HMACSHA256 — plan to retire them).
- For apps on .NET 4.5 or later, use the 4.5 crypto pipeline (`<httpRuntime targetFramework="4.5" />`
  or later, or `compatibilityMode="Framework45"`). Keep any existing `compatibilityMode` when you
  replace keys.
- Leave ViewState MAC validation on; never set `enableViewStateMac="false"` or insecure
  deserialization opt-out switches.
- Encrypt `system.web/machineKey` with a **custom, exportable RSA container**, not the default
  `RsaProtectedConfigurationProvider` container (which differs on every machine). Details in the
  [CI/CD document](./CI-CD-machine-key-handling.md).
- Restrict NTFS permissions on `web.config`: Administrators and SYSTEM full control, the app pool
  identity read only.
- `<machineKey>` can be set in the app's `web.config`, a parent `web.config`, the root `web.config`
  and `machine.config` (both `Framework` and `Framework64`). Replace it wherever it applies.
- Removing an explicit `<machineKey>` does **not** rotate anything: the app falls back to the
  auto-generated key, which may also have been stolen. Once an app uses an explicit key, never switch
  it back to AutoGenerate.

---

## 5. Order of work

1. Install the 8 December .NET Framework update and the December Windows updates; **reboot**.
2. Hunt for compromise: web shells (for example under `aspnet_client` or `Temporary ASP.NET Files`),
   `w3wp.exe` starting `cmd.exe`, `powershell.exe`, `csc.exe` or `vbc.exe`, reads of the
   `AutoGenKeys` registry key, unplanned `aspnet_regiis -pd` runs.
3. If compromise is found: isolate, preserve logs, rebuild from a known-good image. Do not restore old
   configuration from backup — it brings the stolen key back. Rotate the RSA container as well (code
   running as the app pool can read it).
4. Classify every app pool into one of the four configurations (script 1 reports the KeyMode).
5. Capture an old sign-in cookie and `__VIEWSTATE` POST per app; confirm both still work.
6. Rotate as in [section 6](#6-rotating-each-configuration) and verify.
7. Rotate other secrets the app pool could read: connection-string passwords, API keys, service
   account passwords, certificate private keys.

---

## 6. Rotating each configuration

### Rank 1 — memory-only

1. Recycle the pool (or run script 2, which also deletes any stale key left in the pool's profile).
2. Replay the old cookie and ViewState: both must be rejected. That is the evidence — there is no
   thumbprint.
3. If the pool once ran with Load User Profile True, make sure the stale profile key is deleted
   (script 1 shows it as `STALE`), so it cannot return if the setting is changed back.
4. Do not set Load User Profile True or run `aspnet_regiis -ga` to stop sign-outs. Move the app to
   rank 2 instead.

### Rank 2 — single server, explicit key

1. Generate a new key per app and store it in the vault (per app, per environment).
2. Deploy through the pipeline: inject the key and encrypt with the custom RSA provider in one step,
   on the server, then recycle.
3. Replace both `validationKey` and `decryptionKey` at every level that applies.
4. Verify: section encrypted with the custom provider, replay test rejected, still rejected after a
   reboot.

### Rank 3 — farm, explicit key

1. Generate one new key per app and store it in the vault.
2. Deploy to **all nodes in one window**, or drain the farm. Classic `<machineKey>` accepts only one
   key, so while nodes differ, users moving between nodes get errors and are signed out. Sticky
   sessions reduce, but do not remove, the impact.
3. Verify on every node: section encrypted, replay test rejected, and the same key everywhere (a
   sign-in on one node must be accepted on the others).

### Rank 4 — persisted auto-generated key

1. **Preferred:** migrate to rank 1 (set Load User Profile False, run script 2 to delete the stored
   key, test the app) or to rank 2.
2. If the app must stay as it is for now, rotate with scripts 1–3 ([runbook](./RUNBOOK.md)) and
   verify with the thumbprint comparison, the replay test, and again after a reboot.
3. If script 3 shows `NOT ROTATED`, or the old thumbprint returns after a reboot, move the app to
   rank 2.

### Evidence for the change record

| Configuration | Evidence |
|---|---|
| Rank 1 | Script 1 output showing `Memory-only`; replay test rejected after a recycle |
| Rank 2 | Vault version deployed; section encrypted with the custom provider; replay test rejected; still rejected after reboot |
| Rank 3 | As rank 2, for every node |
| Rank 4 | Script 1 and 3 CSVs showing `ROTATED` (thumbprints only, no secrets); replay test rejected; same new thumbprint after reboot |

---

## 7. When to rotate explicit keys

- Now, on every server or farm that was reachable from untrusted networks before the patches.
- Whenever compromise of a server or application is suspected (rotate the RSA container too).
- Whenever the key may have been exposed: config or artifact leaked, backup lost, key seen in a
  ticket, log or repository, server restored from an old backup.
- When someone who had access to the key or the vault entry leaves.
- On a regular schedule — **consider** at least yearly — so the procedure stays practised.

---

## 8. Reduce exposure

- Do not expose management or legacy IIS applications to the internet; put internet-facing apps
  behind a WAF or reverse proxy.
- Remove unused applications, virtual directories, sample content and handlers.
- Alert on new `.aspx`, `.ashx`, `.asmx` and `.config` files in web roots.
- Apply IIS and .NET updates within the timelines for exploited vulnerabilities (CISA KEV).

---

## 9. Detection and monitoring

| What to watch | Why |
|---|---|
| Application log Event ID **1316**, event code **4009** ("Viewstate verification failed") | After rotation, a steady stream means someone is replaying ViewState made with the old key |
| `w3wp.exe` spawning `cmd.exe`, `powershell.exe`, `csc.exe`, `vbc.exe`, `reg.exe`, `aspnet_regiis.exe` | Typical NemesIIS and post-exploitation behaviour |
| Reads of `HKLM\SOFTWARE\Microsoft\ASP.NET\*\AutoGenKeys` or `AutoGenKeyV4` by anything other than the worker at startup | Machine key theft |
| `aspnet_regiis.exe -pd`, `-px` (export) or `-pa` runs outside change windows | Decrypting config or exporting the RSA container |
| Reads of the machine key vault entries outside deploy windows | Key theft through the pipeline |
| HTTP/2 or HTTP/3 requests with many byte ranges to the same file | IIS2Bleed probing |

---

## 10. Limits

- Encryption protects the key from file disclosure (IIS2Bleed, leaked backups, copied configs). It
  does **not** protect against code running as the app pool, which can decrypt the section and
  likely read the RSA private key.
- Rotation invalidates a stolen key. It does not remove web shells or other persistence.
- Exchange and SharePoint manage their own keys. Use the vendor procedure (for SharePoint,
  `Set-SPMachineKey` / `Update-SPMachineKey`).

---

## 11. Checklist

- [ ] December .NET Framework and Windows updates installed, servers rebooted
- [ ] Hunt for compromise completed; compromised servers rebuilt; RSA containers rotated where compromised
- [ ] Every app pool runs as ApplicationPoolIdentity, one app per pool, no LocalSystem or admin accounts
- [ ] Every app classified as rank 1, 2, 3 or 4
- [ ] Machine key rotated on every exposed server and farm, with evidence recorded
- [ ] Rank 4 apps migrated, or an approved exception with a date
- [ ] Explicit keys: generated securely, HMACSHA256+ / AES, unique per app, encrypted with a custom RSA container, kept only in the vault
- [ ] Pipelines updated as in the CI/CD document
- [ ] Monitoring for Event 1316/4009, `w3wp.exe` children and `aspnet_regiis` runs in place

---

## 12. References

- Microsoft Threat Intelligence, *Critical ASP.NET and IIS vulnerabilities: exploitation, mitigation and Microsoft Defender guidance* (11 Dec 2026):
  https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/
- Microsoft Security Update Guide, CVE-2026-142748: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748
- Microsoft Support, *Resolving view state message authentication code (MAC) errors* (KB2915218) — where auto-generated keys are stored, Load User Profile, `aspnet_regiis -ga`:
  https://support.microsoft.com/kb/2915218
- Microsoft .NET Blog, *Cryptographic Improvements in ASP.NET 4.5, pt. 1*:
  https://devblogs.microsoft.com/dotnet/cryptographic-improvements-in-asp-net-4-5-pt-1/
- Unit 42, *NemesIIS: Critical Unauthenticated Vulnerabilities in Microsoft IIS, ASP.NET Actively Exploited*:
  https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/
- Huntress, *Exploitation of NemesIIS (CVE-2026-142748) Targets IIS Servers Running ASP.NET*:
  https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
- Recon InfoSec, *NemesIIS in the Wild*:
  https://www.reconinfosec.com/articles/nemesiis-cve-2026-142748-exploited-in-the-wild/
- Maze, *NemesIIS: why patching isn't enough if your machine key leaked*:
  https://mazehq.com/blog/nemesiis
- LazyAdmin, *NemesIIS and IIS2Bleed — How to Check & Secure Your IIS Servers* (report that deleting the auto-generated key returned the same key):
  https://lazyadmin.nl/it/nemesiis-and-iis2bleed-how-to-check-and-secure-your-iis-servers/
- zeroed.tech, *View State, the unpatchable IIS forever day* (key storage by identity type):
  https://zeroed.tech/blog/viewstate-the-unpatchable-iis-forever-day-being-actively-exploited/
- Microsoft Learn, *Improved ASP.NET view state security and key management* (SharePoint):
  https://learn.microsoft.com/sharepoint/security-for-sharepoint-server/improved-asp-net-view-state-security-key-management
