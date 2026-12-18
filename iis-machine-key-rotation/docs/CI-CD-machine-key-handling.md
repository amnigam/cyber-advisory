# CI/CD handling of ASP.NET machine keys with an encrypted `web.config`

| | |
|---|---|
| **Applies to** | ASP.NET apps with explicit machine keys (single servers and farms) built and deployed by Harness or Jenkins, keys supplied from the vault, `web.config` encrypted with the RSA provider |
| **Date** | 18 December 2026 |
| **Status** | Draft for internal review |

Related: [Machine key advisory](./ADVISORY-machine-keys.md) · [Runbook](./RUNBOOK.md)

> These recommendations are generic. Check each against how the app actually builds and deploys —
> in particular whether Web Deploy, XDT transforms or token replacement touch `web.config`.

---

## 1. What encrypting `web.config` changes

1. **`aspnet_regiis` needs Windows and .NET Framework.** Linux build runners cannot encrypt.
2. **The provider decides where decryption can happen.** DPAPI output only decrypts on the machine
   that encrypted it. The **default** RSA provider (`RsaProtectedConfigurationProvider`, container
   `NetFrameworkConfigurationKey`) has a different key on every machine too. Only a **custom,
   exportable RSA container** imported on every node lets one machine's output be decrypted on
   another.
3. **Clear-text keys leak through the build.** If the build substitutes the vault value into
   `web.config` (transforms, token replacement, Web Deploy parameters), the key ends up in the
   workspace, the artifact, the artifact store and every copy of it. Encrypting on the server later
   does not fix those copies.
4. **Config tooling cannot edit an encrypted section.** Transforms and parameters cannot change an
   encrypted `<machineKey>`, and any deploy that overwrites `web.config` brings back a clear-text file
   unless it encrypts again.
5. **Rollback can restore an old key.** If the key is in the artifact, redeploying an older build
   restores the key you rotated away from.
6. **File-hash drift checks fire on every deploy.** Encrypting the same key twice gives different
   output.
7. **New high-value secrets.** The RSA container's private key decrypts every config encrypted with
   it, and the pipeline identity that reads the vault can obtain every machine key.

---

## 2. The RSA container

### 2.1 Create and distribute (once, outside the pipeline)

```
:: Create an exportable machine-level container (pick the key size your policy requires)
aspnet_regiis -pc "MyAppKeys-Prod" -size 4096 -exp

:: Export it WITH the private key, for import on the other nodes
aspnet_regiis -px "MyAppKeys-Prod" C:\Temp\MyAppKeys-Prod.xml -pri

:: On every node: import, then let the app pool read it
aspnet_regiis -pi "MyAppKeys-Prod" C:\Temp\MyAppKeys-Prod.xml
aspnet_regiis -pa "MyAppKeys-Prod" "IIS APPPOOL\MyAppPool"
```

- Store the exported XML as a vault secret; **securely delete the file** from every machine after
  import.
- Separate containers for prod and non-prod; ideally one per app or app group, so one leak does not
  unlock everything.
- Name containers with a version or year (`MyAppKeys-Prod-2027`) so nodes can hold old and new during
  a container rotation.

### 2.2 Declare the provider in `web.config`

This section stays unencrypted:

```xml
<configProtectedData>
  <providers>
    <add name="MyAppRsaProd"
         type="System.Configuration.RsaProtectedConfigurationProvider, System.Configuration, Version=2.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a"
         keyContainerName="MyAppKeys-Prod" useMachineContainer="true" useOAEP="true" />
  </providers>
</configProtectedData>
```

Test `useOAEP="true"` on one app before wide rollout.

### 2.3 Compromise means the container is compromised

The app pool can read the container, so code running as the app pool (NemesIIS) can likely obtain
the **private key**, not only the decrypted values. On any server where exploitation is suspected:

- rotate the machine key **and** the RSA container;
- treat everything in artifacts, backups and copies encrypted with the old container as exposed —
  connection strings included.

### 2.4 Rotating the container

1. Create a new container under a new name; import it on all nodes; grant the app pools.
2. Point the provider's `keyContainerName` at the new container.
3. Re-encrypt and redeploy.
4. Delete the old container from every node and build agent (`aspnet_regiis -pz "<old name>"`).

This is a separate change from rotating the machine key.

---

## 3. Where to encrypt

| | Pattern A: deploy time, on each node (**recommended**) | Pattern B: build time, Windows build agent |
|---|---|---|
| Artifact contains | No key | The encrypted key |
| Container needed on | Nodes only | Every node and the build agent |
| Linux build runners | Fine | Not possible |
| Rolling back an artifact | Unaffected — the key comes from the vault | **Restores the old machine key**; fails after a container rotation |
| Changing the machine key | Redeploy | Rebuild |
| Clear text exists | Briefly on the target, before encryption | Briefly on the build agent |

### Pattern A — inject and encrypt at deploy time

1. **Build:** the artifact carries `web.config` with no `<machineKey>`, or a placeholder; the
   `<configProtectedData>` provider declaration is included.
2. **Deploy step on each target** (Harness WinRM/PowerShell step on the target infrastructure,
   or Jenkins over WinRM):
   - read the key from the vault at run time (Harness `<+secrets.getValue("...")>`, Jenkins
     `withCredentials` or the Vault plugin); always the current version, never a pinned one;
   - write it into `web.config`;
   - immediately encrypt:
     ```
     %windir%\Microsoft.NET\Framework64\v4.0.30319\aspnet_regiis.exe -pef "system.web/machineKey" "D:\Sites\MyApp" -prov "MyAppRsaProd"
     ```
   - run the gates in [section 5](#5-pipeline-gates), then recycle the app pool.
3. **Farm:** run the same step on every node in the same rollout.

### Pattern B — encrypt at build time

Use only if immutable, build-once artifacts are a hard requirement.

- Import only the **public** key on the build agent (`aspnet_regiis -px "<name>" <file>` without
  `-pri`, then `-pi` on the agent). **Test this first** — it has not been confirmed that
  `aspnet_regiis` encrypts with a public-only container.
- If the agent needs the private key, it can decrypt every artifact: use a dedicated, locked-down
  agent, not a shared pool.
- Inject and encrypt in the same build step, before packaging.
- Treat rollback as a key change: rolling back restores the old key.

---

## 4. Changes to advise app teams

**Source control and artifacts**
- No real key in the repository, transforms, Web Deploy parameter files or pipeline variables.
- Remove `<machineKey>` handling from `Web.Release.config` transforms and Web Deploy parameters; the
  deploy step owns it.
- Scan artifacts and the artifact store for `validationKey="` and `decryptionKey="`. Clean old
  artifacts that contain keys, and treat those keys as exposed — rotate them.

**Pipeline steps**
- Inject and encrypt in **one** step, as the last action before the recycle.
- Never print the key: no echo or `Write-Host`, no debug or transcript logging in that step. Rely on
  Harness/Jenkins secret masking, but not on masking alone.
- Clean the workspace after the run, including on Jenkins agents.
- If Web Deploy syncs the whole `web.config`, run the encrypt step **after** the sync, every time.

**Vault**
- One entry per app and environment, holding: validation key, decryption key, algorithms,
  `compatibilityMode`. A farm shares one entry per app; apps never share an entry.
- The RSA container export is its own vault secret with tighter access.
- Restrict read access to the app's deploy identity; audit reads; alert on reads outside deploy
  windows.
- Record which vault version is deployed on each server. This replaces file-hash drift checks.

**Farm rotation**
- Classic `<machineKey>` takes one key: deploy all nodes in one window, or drain the farm.
- Replay test on **every** node: an old cookie and an old ViewState must be rejected.

---

## 5. Pipeline gates

**Before deploy, on each node — container present:**

```powershell
$p = New-Object System.Security.Cryptography.CspParameters
$p.KeyContainerName = 'MyAppKeys-Prod'
$p.Flags = [System.Security.Cryptography.CspProviderFlags]'UseMachineKeyStore, UseExistingKey'
try { $r = New-Object System.Security.Cryptography.RSACryptoServiceProvider($p); "Container present, $($r.KeySize)-bit"; $r.Dispose() }
catch { throw "RSA container MyAppKeys-Prod missing on $env:COMPUTERNAME" }
```

Run it as an account that can read the container (an administrator, or one granted with `-pa`).

**After the encrypt step — encrypted with the custom provider, no clear text:**

```powershell
$cfg = 'D:\Sites\MyApp\web.config'
[xml]$x = Get-Content $cfg
$prov = $x.configuration.'system.web'.machineKey.configProtectionProvider
if ($prov -ne 'MyAppRsaProd') { throw "machineKey not encrypted with MyAppRsaProd (found: '$prov')" }
if (Select-String -Path $cfg -Pattern 'validationKey="[0-9A-Fa-f]{20,}' -Quiet) { throw 'Clear-text machine key found' }
```

**After the recycle, on every node:** a smoke test that loads a page and signs in, to catch
decryption failures and keys that differ between nodes.

---

## 6. Limits

Encryption protects against file disclosure (IIS2Bleed, leaked backups, copied configs). It does
**not** protect against code running as the app pool (NemesIIS), which can decrypt the section and
likely read the RSA private key. Rotation after exposure is still required.
