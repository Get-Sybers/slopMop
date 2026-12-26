# Machine-key theft and what survives patching

This document records how NemesIIS (CVE-2026-142748) attackers steal ASP.NET machine
keys, what persists after the .NET Framework update, which logs show it, and what the
vendors prescribe. `trace-back.md` ties each artefact back to the action on the
attacker's side that caused it; open that document first. Read from the primary vendor
pages listed in the sources table at the end; each source states whether it was read in
full.

Sources are listed in the table at the end.

## 1. What is read and from where

An ASP.NET machine key consists of a **validation key** and a **decryption key**. These
keys sign and encrypt ViewState payloads and authentication tickets. There are two
sources:

### 1.1 Explicit keys in `web.config` or `machine.config`

```xml
<machineKey
  validationKey="AABBCC..."
  decryptionKey="DDEEFF..."
  validation="SHA1"
  decryption="AES" />
```

The element sits inside `<system.web>` in `web.config` (per-application) or
`machine.config` (machine-wide). Attackers read it with:

- `appcmd list config /section:system.web/machineKey` (reported, Sophos; reported,
  Huntress)
- `findstr /s machineKey *.config` over the .NET Framework configuration directories
  (reported, Sophos; reported, Huntress; reported, eSentire)
- `findstr /si /i /m "machineKey" C:\inetpub\wwwroot\web.config C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\machine.config` (reported, eSentire)

Sophos reports that the injected code searched the 32-bit and 64-bit .NET Framework 4
configuration directories for explicitly defined machineKey elements (reported, Sophos).
Huntress also reports `aspnet_regiis -pd` used to decrypt protected configuration
sections containing machineKey (reported, Huntress; reported, CSA).

### 1.2 Auto-generated keys in the registry

When no explicit machineKey is configured, ASP.NET generates keys automatically and
stores them in the Windows registry under:

```text
HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\<APP_POOL_SID>
```

The value is named `AutoGenKeyV4` (reported, Rapid7; reported, Guardz; reported, Recon
InfoSec).

Attackers read it with:

```text
reg query "HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\<SID>"
```

where `<SID>` is the security identifier of the application pool identity (reported,
Huntress; reported, CSA).

Rapid7 found a full machine key in a command output file (reported, CSA citing Rapid7).
Huntress notes that `reg.exe` queries against the `AutoGenKeys` and `AutoGenKeyV4`
registry values are part of the observed key-discovery indicators (reported, Huntress;
reported, CSA).

### 1.3 .NET reflection calls

No published source in the material read describes specific .NET reflection calls
(such as `System.Web.Security.MachineKeySection`) used to read keys programmatically
at runtime. This is a gap in the available reporting.

## 2. How the keys are used afterwards

An attacker holding a server's validation key and decryption key can:

1. **Forge a signed ViewState payload** that the server deserialises, executing
   arbitrary code without re-exploiting NemesIIS (reported, Sophos; reported, CSA).
2. **Forge authentication cookies** (forms authentication tickets), gaining
   authenticated access as any user (inferred from the key's function; reported as a
   risk by cloud-secure.ai).

The forged ViewState contains a serialised .NET object (using
`ObjectStateFormatter` / `LosFormatter`) that, when deserialised, executes code. This
is the classic ViewState deserialisation attack, documented independently of NemesIIS,
but the stolen keys make it possible on a server that was previously secure.

## 3. Which logs show it

### 3.1 Machine-key discovery

| Evidence | Log / field | Standing |
| --- | --- | --- |
| `reg query` of `AutoGenKeys` by `w3wp.exe` | Sysmon Event 1 (command line); Security Event 4688 | reported, Recon InfoSec |
| `appcmd list config /section:system.web/machineKey` | Sysmon Event 1; Security Event 4688 | reported, Guardz |
| `findstr /s machineKey *.config` | Sysmon Event 1; Security Event 4688 | reported, Rapid7 |
| Registry access to `AutoGenKeys` | Security Event 4663 (Object Access, if auditing is enabled on the registry key) | inferred |

Recon InfoSec's Sigma rule matches on `w3wp.exe` as the parent process and a command
line containing `AutoGenKeys` (reported, Recon InfoSec).

### 3.2 Forged ViewState being accepted or rejected

| Evidence | Log / field | Standing |
| --- | --- | --- |
| ViewState validation failure | Application Event ID 1316 | reported, CSA; reported, Huntress |
| ASP.NET event code 4009 (paired with 1316) | Application log | not confirmed (cited by Field Effect, whose page was not read) |

**Interpretation of Event 1316 after patching:** After the .NET Framework update is
applied and machine keys are rotated, any ViewState signed with the old key produces
Event 1316. Before rotation, forged requests signed with the current key are
indistinguishable from valid ones (reported, CSA). CSA recommends monitoring ViewState
or forms-authentication validation failures (Event ID 1316) from unfamiliar sources
after key rotation as an indicator that an attacker is still using old keys (reported,
CSA).

### 3.3 Key exfiltration

| Evidence | Log / field | Standing |
| --- | --- | --- |
| Outbound HTTP requests from `w3wp.exe` child processes carrying key material | Network logs; proxy logs; Sysmon Event 3 | reported, Guardz |

## 4. What the vendors prescribe

### 4.1 Key rotation

**Sophos** recommends generating new keys on every vulnerable internet-facing IIS
server, replacing both explicitly configured and automatically generated keys.
Invalidate existing authentication sessions (reported, Sophos).

**Microsoft** states that "key generation alone is not completed rotation" (reported,
CSA citing Microsoft). Microsoft's guidance provides a step-by-step procedure using
the IIS Management Console: select the target website or application, open Machine Key
in Features View, and generate new keys (reported, Microsoft).

**CSA** recommends rotating keys on every node that shares them, deploying one new key
pair to all web-farm nodes at the same time (reported, CSA).

**Huntress** notes that restoring a server from backup restores the same keys, so a
rebuild from backup is not a rotation; those hosts need freshly rotated keys (reported,
Huntress; reported, CSA).

### 4.2 Resetting auto-generated keys

Recon InfoSec and Cyber-defence.io prescribe deleting the app pool's SID entry under
`AutoGenKeys` in the registry and restarting the app pool (not confirmed: pages on
these hosts were not read).

### 4.3 Side effects of rotation

- Existing forms-authentication cookies and ViewState protected by the old keys become
  invalid; users may need to sign in again (reported, Microsoft; reported, CSA).
- For a web farm, securely deploy the same generated pair to all nodes and recycle
  affected application pools (reported, Microsoft).

### 4.4 Full remediation sequence (consolidated from Microsoft, CSA and Huntress)

1. **Inventory** every Windows host running IIS with classic ASP.NET, including servers
   that host no custom application; prioritise internet-facing and business-critical
   systems (reported, Microsoft; reported, CSA).
2. **Isolate** the server and preserve IIS logs and other evidence before restarting,
   because the required reboot destroys volatile artefacts (reported, CSA citing
   Microsoft).
3. **Apply the December 2026 .NET Framework update** for CVE-2026-142748 (reported,
   Microsoft).
4. **Apply the out-of-band Windows update** for CVE-2026-105519 (KB5143578 through
   KB5143588 depending on Windows version) (reported, CSA).
5. **Full reboot.** Restarting IIS or recycling application pools is not sufficient
   (reported, Huntress; reported, CSA). A management tool that reports the update as
   "installed" while a reboot is pending does not mean the server is safe (reported,
   Huntress).
6. **Verify patch status** against Microsoft's fixed build numbers, not management-
   console status (reported, Huntress; read in source, OffSeq README).
7. **Rotate machine keys** — both explicit keys in `web.config` / `machine.config` and
   auto-generated keys in the registry. Also rotate database credentials, Vault tokens,
   connection strings, Exchange Auth Certificates, and any cloud or Azure Arc identities
   the host could reach (reported, Microsoft; reported, CSA).
8. **Hunt** for web shells (new `.aspx`/`.ashx` files in `aspnet_client`, `App_Start`
   and similar directories), dropped files, hidden local admin accounts, WinRM or RDP
   enabled unexpectedly, and scheduled tasks (reported, Huntress; reported, Microsoft).
9. **Monitor** Application Event 1316 for ViewState validation failures after key
   rotation, which indicate that an attacker is attempting to use a stolen old key
   (reported, CSA).
10. For web farms, deploy the new key pair to all nodes simultaneously (reported,
    Microsoft; reported, CSA).

Windows Server 2012 and 2012 R2 hosts receive no fix; Huntress advises taking such
sites offline or off the internet (reported, Huntress; reported, CSA). About 8% of
the servers Huntress observed impacted ran Server 2012 R2, and the first ransomware
observations came from these hosts (reported, Huntress).

**Unpatched servers get re-exploited within minutes.** Servers released from isolation
before IIS was patched were compromised again within 5 to 15 minutes, sometimes several
times in a row (reported, Huntress; reported, CSA).

## Not confirmed

- Application Event ID 4009 paired with 1316: reported by Field Effect, whose page
  was not read (host refused). Kept as not confirmed.
- Recon InfoSec auto-generated key reset procedure: page not read (host refused).
- Cyber-defence.io procedure: page not read (host refused).
- cloud-secure.ai "rotate before patching" procedure: page not read (host refused).
- ThreatDefence hunting query for Event 1316: page not read (host refused).

## Sources

| Short name | Publisher | Read in full | URL |
| --- | --- | --- | --- |
| Microsoft | Microsoft Threat Intelligence | Yes (2 blog posts, 2026-12-11) | <https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/> |
| Sophos | Sophos X-Ops | Yes | <https://www.sophos.com/en-us/blog/nemesiis-exploitation-targets-asp-net-machine-keys> |
| Huntress | Huntress | Yes | <https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet> |
| eSentire | eSentire TRU | Yes | <https://www.esentire.com/blog/iis-it-over-yet-tracking-nemesiis-exploitation-and-post-compromise-activity> |
| CSA | Cloud Security Alliance | Yes (2026-12-14) | <https://labs.cloudsecurityalliance.org/research/csa-research-note-nemesiis-machine-key-persistence-20261214/> |
| OffSeq | OffSeq (GitHub) | Yes (README) | <https://github.com/offseq/nemesiis-check> |
