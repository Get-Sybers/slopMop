# NemesIIS campaign: timeline, scale, attribution and attack chain

This document records the NemesIIS (CVE-2026-142748) exploitation campaign of December
2026, section by section by reporting publisher, with the attack chain stage by stage,
published commands and artefacts quoted exactly, the ARTEX markers, and a consolidated
artefact table. `trace-back.md` ties each artefact back to the action on the attacker's
side that caused it; open that document first. Read from the primary vendor pages listed
in the sources table at the end; each source states whether it was read in full.

Sources are listed in the table at the end.

## 1. Timeline

| Date (UTC) | Event | Source |
| --- | --- | --- |
| 2026-12-08 | Microsoft publishes .NET Framework cumulative update fixing CVE-2026-142748 (Patch Tuesday) | CISA; Rapid7; multiple |
| 2026-12-08 | Microsoft publishes .NET Framework cumulative update fixing CVE-2026-142748 (Patch Tuesday). VulnCheck publishes a PoC the same day (reported, CSA; reported, Huntress) | Microsoft; CSA |
| 2026-12-09, 07:20 UTC approx. | Arctic Wolf observes the first exploitation attempt (reported, CSA citing Arctic Wolf) | CSA |
| 2026-12-09, 07:28 UTC | Infrawatch sensors record first exploit attempt (reported, Infrawatch) | Infrawatch |
| 2026-12-09, 08:51 UTC | Sophos customer telemetry records `w3wp.exe` launching `cmd.exe` for reconnaissance on internet-facing servers (reported, Sophos) | Sophos |
| 2026-12-09 | CISA adds CVE-2026-142748 to the KEV catalogue with a federal remediation deadline of 2026-12-12 (reported, CSA; reported, Huntress) | CSA; Huntress |
| 2026-12-09 | Searchlight Cyber publishes full technical write-up (reported, CSA) | CSA |
| 2026-12-09 | First hands-on exploitation observed; Bitdefender times first hands-on activity at 3 hours 16 minutes after the first exploit (reported, CSA citing Bitdefender) | CSA |
| 2026-12-09 | First ARTEX-style deployment: an antivirus killer plus v8agent, 4 hours 25 minutes after the first exploitation Bitdefender observed (reported, CSA citing Bitdefender) | CSA |
| 2026-12-09, 13:24 UTC | Infrawatch's first record: a working web shell on a city server (reported, Infrawatch) | Infrawatch |
| 2026-12-09 to 2026-12-10 | Infrawatch reports 81 US government servers compromised in under 13 hours (12 hours 45 minutes from first attempt to 81 servers) (reported, Infrawatch) | Infrawatch |
| 2026-12-10 | Microsoft publishes out-of-band Windows update for CVE-2026-105519 (reported, CSA; reported, Huntress). CVE-2026-145705 (IIS2Bleed) is fixed in the December cumulative update from 2026-12-08 (reported, CSA) | CSA; Huntress |
| 2026-12-10 | eSentire observes a 21-minute session on a customer server (13:22 to 13:43 UTC), issuing 211 distinct commands (reported, eSentire) | eSentire |
| 2026-12-10 | eSentire observes an ARTEX panel at `179.43.140[.]215` attempt exploitation of 27 servers at 15 customers in about four hours (reported, eSentire) | eSentire |
| 2026-12-10 | Microsoft updates advisory to confirm exploitation in the wild (reported, CSA) | CSA |
| 2026-12-11 | Microsoft Threat Intelligence publishes two blog posts reporting ARTEX involvement (reported, Microsoft) | Microsoft |
| 2026-12-11 | Infrawatch publishes report (reported, Infrawatch) | Infrawatch |
| 2026-12-12 | Huntress observes first ransomware (Sorry ransomware on Windows Server 2012 R2) (reported, Huntress) | Huntress |
| By 2026-12-12, 13:33 UTC | Huntress reports at least 3,395 servers in about 3,066 organisations (reported, Huntress) | Huntress |
| By 2026-12-15, 19:21 UTC | Huntress reports at least 3,722 servers in about 3,354 organisations (reported, Huntress) | Huntress |
| 2026-12-14 | CSA publishes "Patched but Still Owned" research note (reported, CSA) | CSA |

## 2. Scale (every figure with its source)

| Figure | Publisher | Standing |
| --- | --- | --- |
| 3,722 servers across 3,354 organisations under 1,712 partners (by 2026-12-15 19:21 UTC) | Huntress | reported |
| 3,395 servers across 3,066 organisations (by 2026-12-12 13:33 UTC) | Huntress | reported |
| 3,247 servers in about 2,945 organisations under 1,656 partners (by 2026-12-10 21:16 UTC) | Huntress | reported |
| 81 US government servers, 65 entities (10 federal agencies/courts, 10 state agencies, 45 municipal bodies), 123 working web shells | Infrawatch | reported |
| 31 of the 81 with NT AUTHORITY\SYSTEM control | Infrawatch | reported |
| 928 individual tasks (agent "intents") in under 13 hours for the Infrawatch-observed actor | Infrawatch | reported |
| Exploitation on 181+ hosts across 149 organisations in Sophos telemetry (initial wave) | Sophos | reported |
| ARTEX panel at one IP attempted exploitation of 27 servers at 15 customers in about four hours | eSentire | reported |
| New compromises peaked at about 145 servers per hour on the evening of 2026-12-09, down to about 3 per hour by afternoon of 2026-12-11 (a 98% drop) | Huntress | reported |
| 66 organisations in ~18 hours (ARTEX-style kit) | Bitdefender (via CSA) | reported |
| 655 organisations analysed, agentic activity suspected in 100 | Bitdefender (via CSA) | reported |
| 510K internet-facing IIS servers with classic ASP.NET observed by Infrawatch on 2026-12-11, 110K in the United States | Infrawatch | reported |
| ~3.7 million internet-facing IIS servers estimated from Shodan (Kevin Beaumont, cited by CSA) | CSA | reported |
| 25,405 endpoints scanned in a mass run | SOCRadar | not confirmed (page not read) |
| 532 servers in 56 countries, 23 organisations (separate operator) | SOCRadar | not confirmed (page not read) |

Infrawatch's title reads "Chinese-speaking ARTEX Actor Gains Access To Over 80 U.S.
Government Servers" (reported, Infrawatch). The working notes in the actor's register
are written partly in Chinese (reported, Infrawatch). Infrawatch does not state
nationality or government affiliation; it treats the operator's working language as
evidence.

## 3. Reporting publishers

### 3.1 Bitdefender

Title: "NemesIIS: AI Agents Joined the Edge Exploitation Playbook in Four Hours"

- First hands-on activity 3 hours 16 minutes after first exploitation.
- First ARTEX-style deployment 4 hours 25 minutes after first exploitation.
- The same script, matching byte for byte, ran 10 times on 6 servers in 6 different
  organisations.
- On 4 of those servers the agent repeated the whole chain on a machine already
  compromised.
- The ARTEX-style kit reached 66 organisations in about 18 hours.
- None of the publicly reported ARTEX markers or hosts showed up in this deployment;
  Bitdefender calls these cases "ARTEX-style," not confirmed ARTEX.
- Chain begins with the IIS worker process launching `vbc.exe`, then PowerShell
  (including `sqlps.exe`), which downloads a stager from attacker infrastructure.

### 3.2 Vectra AI

Title: "NemesIIS: ARTEX Ran Full Attack Chains Hours After the First Exploit"

- Cites Bitdefender's 4 hours 25 minutes timing.
- Reports that Vectra shipped signature-based rule coverage for NemesIIS exploit
  requests within about two days.
- Core recommendation: check every internet-facing IIS server for compromise, patched
  or not.

### 3.3 Picus Security

Title: "How AI Finds Critical Web Server Zero-Days: NemesIIS and ARTEX"

- Analyses the relationship between ARTEX and NemesIIS.
- Notes that ARTEX is an open-source agentic offensive framework published on GitHub in
  mid-2026.
- Details not available beyond the search summary.

### 3.4 Cloud Security Alliance

Title: "Patched but Still Owned: ARTEX-Driven ASP.NET Machine Key Theft" (2026-12-14)

- Core finding: stolen machine keys survive the .NET Framework update.
- Reports that agents issued their first command about one second after entry and spent
  roughly 20 minutes hunting machine keys, database credentials, and cloud identity
  endpoints (citing Microsoft and The Hacker News).
- Servers taken out of isolation before IIS was patched were compromised again within
  5 to 15 minutes.
- Windows Server 2012 and 2012 R2 hosts receive no fix.

### 3.5 Sophos

Title: "NemesIIS (CVE-2026-142748) Exploitation Targets ASP.NET Machine Keys"

- Confirmed ARTEX agentic offensive framework is being used to exploit NemesIIS.
- The exploit chains three logic flaws in how IIS and ASP.NET process request paths.
- Initial access needs only one unauthenticated GET request (T1190).
- The injected code searched the 32-bit and 64-bit .NET Framework 4 configuration
  directories for explicitly defined machineKey elements.
- Recommends generating new keys on all vulnerable internet-facing IIS servers,
  replacing both explicit and auto-generated keys.

### 3.6 eSentire

Title: "IIS: Is It Over Yet? Tracking NemesIIS Exploitation and Post-Compromise
Activity" (read in full)

- Since the first successful exploit on 2026-12-09 at 09:48 UTC, TRU observed hundreds
  of successful exploits, resulting in approximately 190 investigations (reported,
  eSentire).
- Confirmed use of ARTEX in several cases; an ARTEX panel at `179.43.140[.]215` (AS
  51852 Private Layer INC) attempted exploitation of 27 servers at 15 customers in about
  four hours on 2026-12-10. The panel serves a self-signed TLS certificate with common
  name `artex-panel`, issued 2026-12-02 (reported, eSentire).
- Stager output carried `ARTEX-P5` status markers. Both hosts received the same
  `winsvc.exe` hash, side-loaded through a malicious `WINMM.dll` beside a genuine
  `zoom.exe`, with C2 at `179.43.175[.]22` (reported, eSentire).
- A separate 21-minute session on 2026-12-10 (13:22 to 13:43 UTC) issued 211 distinct
  commands: profiled the host, staged a token-impersonation tool, planted a backdated
  web shell (copied over `default.aspx`), decrypted the application's connection strings
  with `aspnet_regiis -pd`, and queried its database in eight rounds (reported,
  eSentire). The pace suggests an AOF or human attacker using an LLM, but the commands
  carried no obvious AOF self-labels (reported, eSentire).
- Tracked Cobalt Strike (C2 at `38.33.137[.]165`), XMRig (SupportXMR pool via batch
  script `b.bat`), AntSword web shell (`ant.aspx`), WolF web shell, EtherSnake
  (Python-based backdoor using EtherHiding with Ethereum smart contract
  `0xe2204a0869ace9db931fb79730ae9fa867a67de8`), and FleetAgent V8 RAT (reported,
  eSentire).
- Machine-key theft was prevalent: `findstr` sweeps for `machineKey` across
  `web.config` and `machine.config`; in one instance, VB code read ASP.NET key material
  and wrote it into the HTTP response, visible in IIS logs (reported, eSentire).

### 3.7 Infrawatch

Title: "Chinese-speaking ARTEX Actor Gains Access To Over 80 U.S. Government Servers
In Under 13 hours, Leveraging NemesIIS Vulnerability" (2026-12-11; read in full)

- 81 US government servers with at least one working web shell, spanning 65 entities:
  10 federal agencies/courts, 10 state agencies, 45 municipal bodies (reported,
  Infrawatch).
- 144 web shells across 92 servers; 123 working web shells on 81 servers (reported,
  Infrawatch).
- 31 of 81 achieved NT AUTHORITY\SYSTEM using EfsPotato and PrintSpoofer (reported,
  Infrawatch).
- Compromises happened in under 13 hours between 2026-12-09 and 2026-12-10 (reported,
  Infrawatch).
- The agent carried out at least 928 individual tasks ("intents") across 13 hours, more
  than one task a minute (reported, Infrawatch).
- The agent used 23 exploit variants and sent up to 363 HTTP requests at a single
  target (reported, Infrawatch).
- Infrawatch assesses "almost certain" that the actor used ARTEX or a fork: logs call
  each numbered task an "intent" (ARTEX's term), scripts ran from ARTEX's container
  directory, and helper script names matched those from unrelated ARTEX intrusions
  (reported, Infrawatch).
- Working notes in the register are written partly in Chinese (reported, Infrawatch).
  Infrawatch does not state nationality or government affiliation.
- Web shells: `g<10 hex-digits>.aspx` and `*.q7x` in the web folder, about 1.5 KB
  (read in source, Infrawatch IOC table).
- An open directory on the actor's staging server exposed the web-shell register and
  access keys (reported, Infrawatch).

### 3.8 Microsoft

Title: "Critical ASP.NET and IIS vulnerabilities: Exploitation, mitigation, and
Microsoft guidance" and "Beyond patching: Protecting your business against AI-enabled
attacks like ARTEX" (both 2026-12-11; read in full)

- Published the fix on 2026-12-08 (reported, Microsoft).
- Microsoft Threat Intelligence analysts "directly observed the use of ARTEX, an
  agentic offensive framework (AOF), in many of the attacks exploiting CVE-2026-142748,
  alongside other unidentified frameworks" (reported, Microsoft).
- Describes ARTEX as "an open-source framework used by both nation-state actors and
  cybercriminals" that uses "AI agents to plan, adapt, and act with limited human
  intervention" (reported, Microsoft).
- **Server A**: about one second after `w3wp.exe` compiled the injected code, ARTEX ran
  `cmd /c echo artex-7421`. Over the following 21 minutes, agents searched for
  `machineKey` settings, ran database queries for account and password-hash data, probed
  a local Azure Arc identity endpoint, and ran privilege-escalation tools (reported,
  Microsoft).
- **Server B**: ARTEX searched configuration files and binaries for HashiCorp Vault
  references, token indicators, and connection strings; then DNS and domain discovery,
  followed by credentialed attempts to access IPC, NETLOGON, and SYSVOL shares
  (reported, Microsoft).
- **Server C**: ARTEX used `srv.exe` to attempt to write a web shell `sh.aspx` under an
  Office Web Apps web root, ran file-inspection commands, DNS probing and TCP probing
  (reported, Microsoft).
- **Server D**: ARTEX attempted to retrieve and use PrintSpoofer and GodPotato, checked
  for credential material, tried to access SMB shares, and launched Redis probes with
  credential-like arguments. Security controls blocked parts of this activity (reported,
  Microsoft).
- In one campaign, attackers "went from initial targeting to highly privileged cloud
  access in less than three hours" (reported, Microsoft "Beyond patching" blog).
- Microsoft describes a self-propagating worm targeting IIS servers, NemesIIS Autohunt,
  which retrieves country-specific IP address ranges from IPdeny, scans multiple hosts
  in parallel, and when exploitation succeeds, downloads and launches `iis.exe`. It
  creates SYSTEM scheduled tasks named `WinDefUpd` (every 30 minutes) and
  `WinDefUpdBoot` (at logon). The worm reports hostnames to
  `x.trustx[.]cc/iispost.php` using the `autohunt/1.0` user agent (reported,
  Microsoft).
- Microsoft did not attribute the activity to any specific group (reported, Microsoft).
- States "patching alone does not remove an attacker's existing access" (reported,
  Microsoft).

### 3.9 SOCRadar

Page not read (host refused). The following claims remain not confirmed from primary
sources:

- 532 servers in 56 countries, 23 organisations, with hidden loaders (not confirmed).
- Mass run against 25,405 IIS endpoints on 2026-12-10 (not confirmed).

## 4. Attack chain, stage by stage

### Stage 1: Initial access (T1190)

One unauthenticated GET request to any `.aspx` endpoint on a vulnerable IIS server.
The path contains Unicode-encoded quotation marks and line separators that inject
VB.NET code into ASP.NET's dynamic compilation pipeline. The IIS worker process
(`w3wp.exe`) launches the .NET compiler (`vbc.exe`), and the injected code executes
with the privileges of the application pool identity.

### Stage 2: Execution (T1059.001, T1059.003)

The injected code spawns child processes under `w3wp.exe`:

- `cmd.exe` for command-shell execution (reported, Elastic; reported, Sophos)
- `powershell.exe` or `sqlps.exe` for PowerShell execution (reported, Bitdefender)
- `msbuild.exe` for .NET code execution without a script on disk (reported, Unit 42)

### Stage 3: Discovery

Under the app-pool identity, the agent runs discovery commands. Published examples:

- `appcmd list config /section:system.web/machineKey` — reads the IIS-configured
  machine key (reported, Guardz)
- `findstr /s machineKey *.config` — searches .NET config files for machineKey
  elements (reported, Rapid7)
- `reg query "HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\<SID>"` — reads
  the auto-generated machine key from the registry (reported, Recon InfoSec; reported,
  Rapid7)

The agent also enumerates database credentials and cloud identity endpoints (reported,
Microsoft via CSA).

### Stage 4: Machine-key theft (T1552.001, T1005)

Two sources of keys:

1. **Explicit keys** in `web.config`: `<machineKey validationKey="..." decryptionKey="..."
   validation="..." decryption="..." />` (reported, Sophos; reported, Guardz)
2. **Auto-generated keys** in the registry under
   `HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\<APP_POOL_SID>`,
   value `AutoGenKeyV4` (reported, Rapid7; reported, Guardz; reported, Recon InfoSec)

Guardz reports operators exfiltrating `AutoGenKeyV4` machine keys alongside cleartext
configuration secrets over HTTP (reported, Guardz).

### Stage 5: Credential access

- Reading `web.config` for database connection strings (reported, Microsoft via CSA)
- Harvesting database credentials (reported, CSA)
- Scanning for identity and privilege paths (reported, Microsoft via CSA)

### Stage 6: Persistence

- **Web shells**: files named `_vti_<6hex>.aspx` dropped in the web root (reported,
  Huntress); web shells on 81 government servers (reported, Infrawatch).
- **ViewState deserialisation with stolen keys**: a forged ViewState payload signed with
  the stolen validation and decryption keys is accepted by the patched server,
  executing code without re-exploiting NemesIIS (reported, Sophos; reported, CSA).
- **Hidden loaders**: the 532-server campaign planted hidden loaders (reported, SOCRadar).

### Stage 7: Privilege escalation

On 31 of 81 compromised government servers, Infrawatch confirmed
`NT AUTHORITY\SYSTEM` control using EfsPotato and PrintSpoofer (reported, Infrawatch).
Microsoft observed ARTEX attempting to retrieve and use PrintSpoofer and GodPotato on
another server; security controls blocked GodPotato (reported, Microsoft). Huntress
observed `certutil.exe` fetching `GodPotato-NET4.exe` from GitHub, saved as
`C:\Windows\Temp\gp.exe` (reported, Huntress).

### Stage 8: Staging, exfiltration and further payloads

**Staging.** eSentire observed a 21-minute session that staged artefacts in a folder
structure under the web application directory. At 13:29:19 a token-impersonation tool
was uploaded, rebuilt and hash-checked. At 13:41:25 an identity provider's database file
was copied to the staging folder. At 13:42:07 the agent read user accounts and truncated
client secrets from the copy (reported, eSentire). Huntress observed command output
written to `C:\Windows\TEMP\o_<6 characters>.txt` files and to files named
`nmx_<8 hex>.txt` (reported, Huntress; reported, Sophos).

**Exfiltration.** Infrawatch's actor collected files from a county land-records server
at 13:18 UTC on 2026-12-10 (reported, Infrawatch). eSentire observed one operator read
ASP.NET key material and write it into the HTTP response in several GET requests
(reported, eSentire). Rapid7 found a full machine key in a command output file (reported,
CSA citing Rapid7). Huntress observed web-root content archived into compressed file
formats and staged for retrieval (reported, Huntress).

**Command and control / payloads:**

| Payload | Detail | Standing |
| --- | --- | --- |
| Cobalt Strike | Beacon at `38.33.137[.]165` (AS 398993), hash `02ffab86...cae4`, decoded with XOR key 0x2E | reported, eSentire |
| XMRig | Batch script `b.bat` from `180.71.194[.]241:5999`, SupportXMR pool, config `tesst.json` | reported, eSentire |
| Sorry ransomware | `.sorry` extension, `FileEncryptor20.dll`, staged via scheduled task `DeviceHealth_<ID>` running MSBuild as SYSTEM; encrypts with custom AES-GCM; beacon to `198.211.104[.]54`; first observed 2026-12-12 on Windows Server 2012 R2 | reported, Huntress |
| FleetAgent V8 RAT | Two hashes in eSentire IOC table | reported, eSentire |
| Pikabot (possible) | DLL sideloading: `mcbuilder.exe` loads malicious `mrmcoreR.dll`; JavaScript `datacheck.js`; scheduled task `UpdateIntegrity`. Strings referencing `pika.dll` and `pikaLoader`; not confirmed as Pikabot (reported, Huntress) | reported, Huntress |
| EtherSnake | Python-based backdoor using EtherHiding with Ethereum smart contract `0xe2204a...67de8`; persistence via scheduled task masquerading as Microsoft Edge update; C2 header `X-Bot-Type: python` | reported, eSentire |
| NemesIIS Autohunt worm | Self-propagating; retrieves country-specific IP ranges from IPdeny; downloads `iis.exe` loader; creates SYSTEM scheduled tasks `WinDefUpd` (30 minutes) and `WinDefUpdBoot` (logon); reports to `x.trustx[.]cc/iispost.php` with user agent `autohunt/1.0` | reported, Microsoft |
| Competing cryptominers | Multiple miner campaigns fighting over the same servers; one disguised as Microsoft Edge updates (MyKings-style botnet); hidden PowerShell loops that restart the miner | reported, Huntress |
| In-memory execution via Cloudflare Quick Tunnels | Encoded PowerShell used IEX to launch embedded Python 3.11.7 from `%TEMP%\EdgeComponentStaging\` | reported, Huntress |
| Weaxor ransomware | Sophos recorded samples on 22 servers belonging to 21 organisations from 14:58 UTC on 2026-12-09; likely added NemesIIS as new initial access vector to existing Weaxor operations | reported, Sophos |

## 5. ARTEX markers in this campaign

### Confirmed in source code (from docs/artex/)

- User agent `artex-enrich/1.0` (10/12 checkouts; read in source)
- Guard marker `【ARTEX 平台管控·非目标防御】` and its variants (8–12/12; read in source)
- Token `artex-selfupdate` (7/12; read in source)

### Reported in this campaign

- `ARTEX-P5` status markers in stager output (reported, eSentire)
- `cmd /c echo artex-7421`: ARTEX intent marker written into a command one second
  after exploitation on Microsoft's Server A (reported, Microsoft)
- ARTEX "intent" numbering in task logs: Infrawatch's observed actor advanced from task
  3726 to 4654 across 928 tasks (reported, Infrawatch)
- Self-signed TLS certificate with common name `artex-panel`, issued 2026-12-02, on the
  ARTEX panel at `179.43.140[.]215` (reported, eSentire)
- User agents `artex-pentest/1.0`, `artex-verify/1.0`, `artex-audit/1.0` (reported,
  Corelight; in no checkout per docs/artex/findings.md — model-generated or from
  another build; Corelight page not read)

### Cadence and distinguishing marks

- Bitdefender: the same script ran byte-for-byte identically on multiple servers
  (reported, CSA citing Bitdefender).
- Microsoft: an ARTEX-marked command (`cmd /c echo artex-7421`) ran about one second
  after the exploit; 21 minutes of probing followed (reported, Microsoft).
- CSA: agents spent roughly 20 minutes hunting machine keys, database credentials, and
  cloud identity endpoints (reported, CSA citing Microsoft).
- Infrawatch: 928 tasks in under 13 hours, more than one per minute; 23 exploit
  variants, up to 363 HTTP requests at a single target (reported, Infrawatch).
- eSentire: a credential and cloud-metadata playbook ran the same ordered command set
  across three hosts, a median of 3 to 7 seconds apart, each running 16 to 30 commands
  in 3 to 6 minutes (reported, eSentire).
- Huntress: on nearly a third of impacted servers, attackers went beyond initial
  exploitation to deploy payloads, establish persistence, or run hands-on commands
  (reported, Huntress).

### eSentire unlabelled session vs ARTEX

eSentire's 21-minute, 211-command session on 2026-12-10 (13:22–13:43 UTC) carried no
obvious AOF self-labels in the commands, but eSentire notes "the pace of the command
execution and adaptation to the target environment in short order suggests an AOF or
human attacker using an LLM to guide them" (reported, eSentire). The session profiled
the host, staged a token-impersonation tool, planted a backdated web shell, decrypted
connection strings, and queried the database in eight rounds (reported, eSentire).

What distinguishes framework activity from a person, per the sources:

- **Microsoft's criterion**: the first command ran one second after the exploit, with
  ARTEX's intent marker in the command line (`artex-7421`). That timing and marker are
  consistent with automated dispatch (reported, Microsoft).
- **Bitdefender's criterion**: byte-identical scripts on multiple unrelated servers.
  A human operator adapts; an automated framework replays (reported, CSA citing
  Bitdefender).
- **Infrawatch's criterion**: logs call each task an "intent" (ARTEX's term), scripts
  ran from ARTEX's container directory, and helper script names matched those from
  unrelated ARTEX intrusions (reported, Infrawatch).
- **No published source** gives a definitive forensic test to distinguish ARTEX from
  another agentic framework or a manual operator using a model.

## 6. What the reports do not say

- No published source attributes the campaign to a nation state or names a threat actor.
  Microsoft, Sophos, and Infrawatch all decline attribution. Infrawatch notes that the
  working notes are written partly in Chinese but does not state nationality.
- No source explains how ARTEX obtained the NemesIIS exploit: whether from the public
  PoC, from its own discovery, or from a third party. Infrawatch reports the actor
  downloaded public PoC code (command-line history), then built 23 variants (reported,
  Infrawatch).
- No source quantifies ARTEX's share of total NemesIIS exploitation volume.
- Lateral movement from a compromised IIS server is documented at the domain-discovery
  level (eSentire: `net group "Domain Admins" /domain`, SYSVOL `cpassword` search;
  Microsoft Server B: IPC, NETLOGON, SYSVOL share access; Huntress: AD domain-admin and
  domain-computer enumeration) but no published source gives a full lateral-movement
  chain with specific pivot commands.
- Exfiltration destinations beyond the HTTP response body (eSentire's key-in-response
  observation) and Infrawatch's staging server are not detailed. No source describes the
  encoding or protocol used for bulk data exfiltration.

## 7. Consolidated artefact table

| Stage | Observed behaviour | Exact artefact as published | Log or file | ATT&CK technique | Reports |
| --- | --- | --- | --- | --- | --- |
| Initial access | Crafted GET to `.aspx` with Unicode injection | Path with U+2028, encoded quotes | IIS W3C `cs-uri-stem`; HTTPERR | T1190 | Sophos, Elastic, HoneyLabs |
| Execution | `w3wp.exe` spawns `vbc.exe` | `vbc.exe` as child of `w3wp.exe` | Sysmon 1; Security 4688 | T1059 | Elastic, Bitdefender |
| Execution | `w3wp.exe` spawns `cmd.exe` / `powershell.exe` | `cmd.exe`, `powershell.exe` child processes | Sysmon 1; Security 4688 | T1059.001, T1059.003 | Sophos, Elastic |
| Execution | `w3wp.exe` spawns `msbuild.exe` | `msbuild.exe` as child of `w3wp.exe` | Sysmon 1; Security 4688 | T1127.001 | Unit 42 |
| Discovery | Machine-key read from IIS config | `appcmd list config /section:system.web/machineKey` | Process command line (Sysmon 1) | T1082 | Guardz |
| Discovery | Machine-key search in config files | `findstr /s machineKey *.config` | Process command line | T1005 | Rapid7 |
| Credential access | Auto-generated key read from registry | `reg query "HKLM\...\AutoGenKeys\<SID>"` | Process command line; Registry 4663 | T1552.001 | Rapid7, Recon InfoSec |
| Credential access | Explicit key read from web.config | `machineKey validationKey="..." decryptionKey="..."` | `web.config` XML | T1552.001 | Sophos, Guardz |
| Credential access | Key exfiltration over HTTP | AutoGenKeyV4 and config secrets sent over HTTP | Network logs | T1048 | Guardz |
| Persistence | Web shell dropped | `_vti_<6hex>.aspx` in web root | File system; Sysmon 11 | T1505.003 | Huntress |
| Persistence | Forged ViewState accepted | Signed ViewState with stolen keys | Application Event 1316 | T1550 | Sophos, CSA |
| Persistence | Hidden loaders | Not named | File system | T1505 | SOCRadar |
| Priv. escalation | SYSTEM-level control | Public priv-esc tools (not named) | Process events | varies | Infrawatch |
| C2 / payload | Cobalt Strike, XMRig, ransomware | Cobalt Strike beacon; XMRig; Sorry ransomware | Process events; network | T1071, T1496 | eSentire |
| Compilation artefact | Injected source compiled | Files under `Temporary ASP.NET Files` | File system; Sysmon 11 | — | Huntress, OffSeq |
| Command output | Output file | `C:\Windows\TEMP\o_[a-z0-9]{6}.txt` | File system | — | Huntress |

## Not confirmed

- SOCRadar figures (532 servers, 25,405 endpoints): page not read (host refused).
- Corelight user agents: page not read (host refused).
- CISA KEV details: page returned access denied; KEV addition confirmed through CSA
  and Huntress.
- Bitdefender "100 of 655" and "96 high-confidence ARTEX" figures: cited through CSA,
  not read on the Bitdefender page directly (the Bitdefender page that loaded was
  the technical advisory, not the "AI Agents" post at the en-gb URL).

## Sources

| Short name | Publisher | Read in full | URL |
| --- | --- | --- | --- |
| Microsoft | Microsoft Threat Intelligence | Yes (2 blog posts, 2026-12-11) | <https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/> and <https://www.microsoft.com/en-us/security/blog/2026/12/11/beyond-patching-protecting-your-business-against-ai-enabled-attacks-like-artex/> |
| Sophos | Sophos X-Ops | Yes | <https://www.sophos.com/en-us/blog/nemesiis-exploitation-targets-asp-net-machine-keys> |
| Huntress | Huntress | Yes | <https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet> |
| eSentire | eSentire TRU | Yes | <https://www.esentire.com/blog/iis-it-over-yet-tracking-nemesiis-exploitation-and-post-compromise-activity> |
| Infrawatch | Infrawatch | Yes | <https://infrawatch.com/blog/artex-us-government-servers-nemesiis> |
| CSA | Cloud Security Alliance | Yes (2026-12-14) | <https://labs.cloudsecurityalliance.org/research/csa-research-note-nemesiis-machine-key-persistence-20261214/> |
| Rapid7 | Rapid7 | Yes | <https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework/> |
| Arctic Wolf | Arctic Wolf | Yes | <https://arcticwolf.com/resources/blog/nemesiis-cve-2026-142748-unauthenticated-remote-code-execution-in-asp-net-on-net-framework-exploited/> |
| Vectra AI | Vectra AI | Yes | <https://www.vectra.ai/blog/nemesiis-artex-ran-full-attack-chains-hours-after-the-first-exploit> |
| Elastic | Elastic Security Labs | Yes | <https://www.elastic.co/security-labs/threat-command/nemesiis-iis2bleed-detection> |
| Bitdefender | Bitdefender | Partial (technical advisory only) | <https://www.bitdefender.com/en-us/blog/businessinsights/technical-advisory-nemesiis-rce-in-iis-and-aspnet-framework-cve-2026-142748> |
| CISA | CISA | No (access denied) | <https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerabilities-impacting-aspnet-and-net-framework-require-immediate-patching> |
| SOCRadar | SOCRadar | No (host refused) | — |
| Corelight | Corelight | No (host refused) | — |
