# Advisory: ASP.NET machine key best practices for standalone IIS servers

| | |
|---|---|
| **Applies to** | Standalone (non-farm) Windows IIS servers running classic ASP.NET on .NET Framework |
| **Triggered by** | NemesIIS (CVE-2026-142748), IIS2Bleed (CVE-2026-145705), CVE-2026-105519 — December 2026 |
| **Audience** | Server owners, application owners, AppSec, SOC |
| **Date** | 18 December 2026 |
| **Status** | Draft for internal review |

Related: [Runbook for the rotation scripts](./RUNBOOK.md)

---

## 1. Summary

The ASP.NET machine key signs and encrypts ViewState, forms-authentication cookies and other
tokens. Anyone who holds it can forge ViewState and, through deserialization, run code on the
server — **without any vulnerability**, and **after the server is patched**.

The December 2026 IIS and ASP.NET vulnerabilities were used to steal machine keys, both explicit
keys from `web.config` and auto-generated keys from the registry. Patching closes the way in; it does
not invalidate a key that has already been stolen.

**Key messages**

1. Patch and reboot first, then rotate. A key rotated on an unpatched server can be stolen again.
2. Rotate the machine key on every standalone server that was reachable from untrusted networks
   while unpatched, whether or not you found signs of compromise.
3. Prove the rotation: compare thumbprints, replay an old cookie and ViewState, and recheck after a
   reboot. Deleting an auto-generated key has been reported to bring the **same** key back.
4. Rotation does not remove an attacker who is already on the server. Hunt first; rebuild where
   compromise is confirmed.

---

## 2. Background

### 2.1 The vulnerabilities

| CVE | Name | Effect relevant to machine keys |
|---|---|---|
| CVE-2026-142748 | NemesIIS | Unauthenticated code execution in the ASP.NET compilation pipeline. Attackers used it to read `web.config`, `machine.config` and the `AutoGenKeys` registry key. Listed in CISA KEV. |
| CVE-2026-145705 | IIS2Bleed | HTTP.sys out-of-bounds read over HTTP/2 and HTTP/3 range requests. Can leak cached file content, including a `web.config` with an explicit `<machineKey>`. |
| CVE-2026-105519 | — | Separate exploited IIS flaw, fixed by the 10 December out-of-band Windows update. Microsoft treats machine keys as exposed where exploitation is suspected. |

Fixes: the 8 December 2026 .NET Framework security update **and** the December Windows updates,
followed by a **full reboot**. Restarting IIS or recycling app pools is not enough.

### 2.2 The two kinds of machine key

| | Explicit key | Auto-generated key (`AutoGenerate`) |
|---|---|---|
| Where it lives | `<machineKey validationKey="..." decryptionKey="...">` in `web.config`, root `web.config` or `machine.config` | Registry (per app pool identity) or LSA secret |
| Exposed by IIS2Bleed (file disclosure) | **Yes**, if the file is in clear text | No |
| Exposed by code execution on the server (NemesIIS, web shell) | Yes | Yes |
| Rotation | Replace the values, recycle — predictable | Delete the stored key and let ASP.NET create a new one — **not reliably confirmed** to work |
| Proof of rotation | Compare config values; replay test | Compare registry thumbprints; replay test |
| Shared between apps | Only if you configure it so | Shared by all apps whose pools run as the same account (then isolated per app by `IsolateApps`) |

Neither kind is safe once an attacker can run code as the app pool. The difference is how exposed
the key is to *file* disclosure and how easy it is to *rotate and prove*.

---

## 3. Best practices

Each practice is marked **Required** (do this now), **Recommended** (standard for all servers) or
**Consider** (depends on the application).

### 3.1 Patching and order of work — Required

1. Install the 8 December .NET Framework update and the December Windows updates, then **reboot**.
2. Check for compromise before rotating: web shells (for example under `aspnet_client` or
   `Temporary ASP.NET Files`), unexpected child processes of `w3wp.exe` (`cmd.exe`, `powershell.exe`,
   `csc.exe`, `vbc.exe`), registry reads of `AutoGenKeys` by `w3wp.exe` or its children, and
   `aspnet_regiis -pd` runs you did not make.
3. If you find signs of compromise: isolate, preserve logs, rebuild from a known-good image, then
   create new keys on the rebuilt server. Do not restore old configuration from backup — it brings
   the stolen key back.
4. Rotate the machine key (section 3.4) and verify it (section 3.5).
5. Rotate the other secrets the app pool could read: connection-string passwords, API keys, service
   account passwords, certificates' private keys.

### 3.2 Choosing between explicit and auto-generated keys

**Recommended default for standalone servers:**

| Situation | Use |
|---|---|
| App pool runs as `ApplicationPoolIdentity`, rotation confirmed by the [scripts](../scripts) (thumbprint changed, replay rejected, stable after reboot) | `AutoGenerate,IsolateApps` is acceptable |
| Rotation of the auto-generated key cannot be confirmed (script 3 shows `NOT ROTATED`, or the old key returns after a reboot) | **Explicit key**, per application |
| App pool runs as `LocalSystem` or an administrator account | **Explicit key** — and change the identity (section 3.3) |
| App pool runs as a low-privilege account without a profile (key changes on every restart) | **Explicit key** |
| App must keep users signed in across restarts, or other servers/apps must read its cookies | **Explicit key** |
| The server may join a farm later | **Explicit key** |

**Once you move an app to an explicit key, do not switch it back to `AutoGenerate`.** The old
auto-generated key may still be stored in the registry and would come back into use.

### 3.3 App pool identity — Required

- Run each application in **its own app pool** under `ApplicationPoolIdentity`. Each pool then has
  its own SID and its own auto-generated key, and a compromise of one pool does not give the
  attacker another pool's key (each pool can read only its own `AutoGenKeys\<SID>` entry).
- Never run app pools as `LocalSystem` or as an administrator. Those keys are stored as LSA secrets,
  and code running there already has full control of the server.
- Do not reuse one custom service account across several pools. Pools sharing an account share one
  key, and must be rotated together.
- Keep `IsolateApps` (the IIS Manager option *Generate a unique key for each application*) enabled,
  so applications in the same pool still get different derived keys.

### 3.4 Explicit keys: how to create and protect them — Required when explicit keys are used

**Generate**

- Generate keys **on the server or a trusted admin workstation** with a cryptographic random
  generator: IIS Manager → *Machine Key* → *Generate Keys*, or Microsoft's `Generate-MachineKey`
  script, or:

  ```powershell
  $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
  function New-HexKey([int]$n) { $b = New-Object byte[] $n; $rng.GetBytes($b); [BitConverter]::ToString($b) -replace '-','' }
  '<machineKey validationKey="{0}" decryptionKey="{1}" validation="HMACSHA256" decryption="AES" />' -f (New-HexKey 64), (New-HexKey 32)
  ```

- **Never** use keys from documentation, sample code, public repositories, vendor defaults or online
  "machine key generator" websites. Attackers keep lists of published keys.
- Use a **different key for each application** on the server. Do not set one key in the root
  `web.config` or `machine.config` for all apps: every app pool could read it, and cookies and
  ViewState would be valid across apps.

**Algorithms**

- Validation: `HMACSHA256` or stronger (`HMACSHA384`, `HMACSHA512`). Not `MD5`, not `SHA1`
  (except .NET 2.0/3.5 apps, which do not support HMACSHA256 — plan to retire them).
- Decryption: `AES`. Not `DES` or `3DES`.
- For apps targeting .NET 4.5 or later, use the 4.5 cryptographic pipeline
  (`<httpRuntime targetFramework="4.5" />` or later, or `compatibilityMode="Framework45"` on
  `<machineKey>`). Keep any existing `compatibilityMode` value when you replace keys, or existing
  integrations that share the key may break.
- Leave ViewState MAC validation on (`enableViewStateMac` must not be set to `false`), and do not
  set the `aspnet:AllowInsecureDeserialization` or similar opt-out switches.

**Protect**

- Encrypt the section so the key is not in clear text in the file (protects against file
  disclosure such as IIS2Bleed and against leaked backups):

  ```
  %windir%\Microsoft.NET\Framework64\v4.0.30319\aspnet_regiis.exe -pef "system.web/machineKey" "D:\Sites\MyApp" -prov "DataProtectionConfigurationProvider"
  ```

  This does **not** protect against code running as the app pool, which can still decrypt it.
- Restrict NTFS permissions on `web.config`: Administrators and SYSTEM full control, the app pool
  identity read only, no access for Users or Everyone.
- Keep real keys **out of source control** and out of build artifacts. Inject them at deployment
  time from a secrets store, and keep only a placeholder in the repository.
- If a key appears in a ticket, chat, email, log or repository, treat it as exposed and rotate it.

### 3.5 Rotating and verifying — Required

Follow the [runbook](./RUNBOOK.md). In short:

| Step | Explicit key | Auto-generated key |
|---|---|---|
| Record "before" | Save a copy of the current values (securely) | `1-Get-AutoGenKeyThumbprint.ps1 -OutCsv before.csv` |
| Capture old tokens | Sign-in cookie and a `__VIEWSTATE` POST per app | Same |
| Rotate | Replace **both** `validationKey` and `decryptionKey`; edit the existing element, do not add a second one; recycle the pool | `2-Invoke-AutoGenKeyRotation.ps1 -AppPool <pool>` |
| Verify registry/config | New values differ from the old ones at **every** config level | `3-Test-AutoGenKeyRotation.ps1` shows `ROTATED` |
| Verify behaviour | Old cookie redirects to login; old ViewState fails MAC validation | Same |
| Verify persistence | Reboot; config still has the new values | Reboot; script 3 shows the **same new** thumbprint |

Points that are easy to miss:

- `<machineKey>` can be set in the app's `web.config`, a parent site's `web.config`, the root
  `web.config` and `machine.config`, under both `Framework` and `Framework64`. Replace it wherever
  it applies to the app.
- Removing an explicit `<machineKey>` does **not** rotate anything: the app falls back to the
  auto-generated key, which may also have been stolen.
- A newer `AutoGenKeyCreationTime` alone is not proof. Use the thumbprint comparison and the replay
  test.
- Plan the change window: every user is signed out, "remember me" cookies stop working, and forms
  open during the change fail once. Data protected with `MachineKey.Protect` before rotation can no
  longer be read — ask application owners whether they store any.
- Exchange and SharePoint manage their own keys. Use the vendor procedure (for SharePoint,
  `Set-SPMachineKey` / `Update-SPMachineKey`), not these scripts.

### 3.6 When to rotate — Recommended

Rotate the machine key:

- now, on every server that was reachable from untrusted networks before the December patches;
- whenever compromise of the server or the application is suspected;
- whenever the key may have been exposed: config file leaked, backup lost, key seen in a ticket or
  repository, server restored from an old backup;
- when someone who had access to the key leaves the team;
- on a regular schedule — **consider** at least yearly — so that the procedure stays practised and
  a silently stolen key has a limited life.

### 3.7 Reduce exposure — Recommended

- Do not expose management or legacy IIS applications to the internet; put internet-facing apps
  behind a WAF or reverse proxy.
- Remove unused applications, virtual directories, sample content and handlers.
- Keep `aspnet_client` and similar folders free of executable content; alert on new `.aspx`,
  `.ashx`, `.asmx` and `.config` files in web roots.
- Apply the IIS and .NET updates within the timelines for exploited vulnerabilities (CISA KEV).

### 3.8 Detection and monitoring — Recommended

| What to watch | Why |
|---|---|
| Application log Event ID **1316**, event code **4009** ("Viewstate verification failed") | After rotation, a steady stream means someone is replaying ViewState made with the old key |
| `w3wp.exe` spawning `cmd.exe`, `powershell.exe`, `csc.exe`, `vbc.exe`, `reg.exe`, `aspnet_regiis.exe` | Typical NemesIIS and post-exploitation behaviour |
| Registry reads of `HKLM\SOFTWARE\Microsoft\ASP.NET\*\AutoGenKeys` or `AutoGenKeyV4` by anything other than the worker itself during startup | Machine key theft |
| `aspnet_regiis.exe -pd system.web/machineKey` | Decrypting the machine key section |
| `findstr`/`Select-String` searches for `machineKey` in `Framework*\Config` or web roots | Key harvesting |
| HTTP/2 or HTTP/3 requests with many byte ranges to the same file | IIS2Bleed probing |
| New or changed files in web roots and `Temporary ASP.NET Files` | Web shells and persistence |

### 3.9 Inventory and ownership — Recommended

Keep a record per server and application of:

- the key mode (explicit or auto-generated) and where an explicit key is set,
- the app pool, its identity and whether it shares the identity with other pools,
- the date of the last rotation and the thumbprint evidence (script 1 and 3 CSVs — these contain no
  secrets),
- the owner who approves rotation and the expected user impact.

---

## 4. Quick checklist

- [ ] December .NET Framework and Windows updates installed, server rebooted
- [ ] Hunt for compromise completed; compromised servers rebuilt
- [ ] Every app pool runs as `ApplicationPoolIdentity`, one app per pool, no `LocalSystem`/admin
- [ ] `IsolateApps` enabled for auto-generated keys
- [ ] Machine key rotated on every exposed server
- [ ] Rotation proved: thumbprint/value changed, old cookie and ViewState rejected, stable after reboot
- [ ] Apps whose auto-generated key could not be rotated moved to an explicit per-app key
- [ ] Explicit keys: generated locally, HMACSHA256+ / AES, unique per app, section encrypted, not in source control
- [ ] Connection strings and other secrets rotated
- [ ] Monitoring for Event 1316/4009 and `w3wp.exe` child processes in place
- [ ] Inventory updated with key mode and rotation date

---

## 5. References

- Microsoft Threat Intelligence, *Critical ASP.NET and IIS vulnerabilities: exploitation, mitigation and Microsoft Defender guidance* (11 Dec 2026):
  https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/
- Microsoft Security Update Guide, CVE-2026-142748: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748
- Microsoft Support, *Resolving view state message authentication code (MAC) errors* (KB2915218) — where auto-generated keys are stored, `aspnet_regiis -ga`, key generation script:
  https://support.microsoft.com/kb/2915218
- Microsoft .NET Blog, *Cryptographic Improvements in ASP.NET 4.5, pt. 1* — auto-generated keys, `IsolateApps`, `IsolateByAppId`:
  https://devblogs.microsoft.com/dotnet/cryptographic-improvements-in-asp-net-4-5-pt-1/
- Unit 42, *NemesIIS: Critical Unauthenticated Vulnerabilities in Microsoft IIS, ASP.NET Actively Exploited*:
  https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/
- Huntress, *Exploitation of NemesIIS (CVE-2026-142748) Targets IIS Servers Running ASP.NET*:
  https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
- Recon InfoSec, *NemesIIS in the Wild* (AutoGenKeys theft and detection rule):
  https://www.reconinfosec.com/articles/nemesiis-cve-2026-142748-exploited-in-the-wild/
- Maze, *NemesIIS: why patching isn't enough if your machine key leaked* (rotation pitfalls):
  https://mazehq.com/blog/nemesiis
- LazyAdmin, *NemesIIS and IIS2Bleed — How to Check & Secure Your IIS Servers* (report that deleting the auto-generated key returned the same key):
  https://lazyadmin.nl/it/nemesiis-and-iis2bleed-how-to-check-and-secure-your-iis-servers/
- zeroed.tech, *View State, the unpatchable IIS forever day* (key storage by identity type):
  https://zeroed.tech/blog/viewstate-the-unpatchable-iis-forever-day-being-actively-exploited/
- Microsoft Learn, *Improved ASP.NET view state security and key management* (SharePoint):
  https://learn.microsoft.com/sharepoint/security-for-sharepoint-server/improved-asp-net-view-state-security-key-management
