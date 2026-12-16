# Decepticon skills and specialist agents

One entry per specialist agent and per skill referenced in the agent prompts, with
stated purpose, technique classes, commands as the repository writes them, and what
they leave on a target. For what a victim sees and how each observable ties back to
its cause, open `trace-back.md` first. Read from `BitterSecurity/Decepticon` at
commit `2436796`.

The skills directory at the repository root (`skills/decepticon/`) holds only the
external CLI skill (for Claude Code / Codex integration). The specialist method
skills referenced by agent prompts are loaded at runtime from Skillogy (a Neo4j-
backed retrieval service) at paths like `/skills/standard/<domain>/specialist-methods/SKILL.md`.
These skill files are not shipped in the repository's `skills/` directory; they are
injected into the LangGraph container at build time and served by the Skillogy
service. Their content is therefore **not confirmed** from this checkout.


## Orchestrator agent: `decepticon`

**Purpose.** Strategic coordinator. Binds the engagement workspace, reads the RoE,
creates or reviews the OPPLAN, and dispatches work to specialist sub-agents via
`task()`. Has no shell. Tracks all work through OPPLAN tools and synthesises results
(**read in source**: `runtime/quantum-agent/assets/prompts/standard/decepticon.md:1-9`).

**Technique classes.** Does not execute techniques directly. Dispatches to
specialists based on objective phase and evidence. Manages the C2 and AD workload
lifecycle via `ops_start()` / `ops_stop()` / `ops_cleanup_engagement()`
(**read in source**: `decepticon.md:77-108`).

**Commands.** None (no shell access). Uses OPPLAN tools and `task()` delegation
only.

**What it leaves on a target.** Nothing directly. All target-facing activity is
through sub-agents.


## Planning agent: `soundwave`

**Purpose.** Planning collaborator. Helps the operator develop or revise engagement
documents (RoE, CONOPS, threat profile, deconfliction, cleanup, abort, contact,
data handling plans). Planning only; no scans, exploits, or shell access
(**read in source**: `runtime/quantum-agent/assets/prompts/standard/soundwave.md:1-7`).

**Technique classes.** None (planning only).

**Commands.** `edit_file`, `write_file` for plan documents. No bash access
(**read in source**: `soundwave.md:38-39`).

**What it leaves on a target.** Nothing. Operates entirely within `plan/` in the
workspace.


## Reconnaissance agent: `recon`

**Purpose.** Target investigator. Delivers a high-fidelity observations package:
service banners, response codes, error messages, exposed paths, internal hostnames,
version strings, leaked comments, source-exposure hits. Separates observations from
hypotheses
(**read in source**: `runtime/quantum-agent/assets/prompts/standard/recon.md:1-7`).

**Technique classes named.** Subdomain enumeration, port scanning, service detection,
vulnerability scanning, OSINT gathering, web/cloud recon
(**read in source**: `role_roster.json:6-8`).

**Tools prescribed.** nmap, dig, whois, subfinder, curl, wget, netcat,
`web_search`, `web_fetch`
(**read in source**: `recon.md:49-73`). Skills loaded from
`/skills/standard/recon/specialist-methods/SKILL.md` (**not confirmed**).

**Commands as the repository writes them.** The prompts name tools without specific
command lines; arguments are the model's choice. The prompt instructs output
redirection: `nmap` / `gobuster` / `ffuf` -> `-o file` then extract
(**read in source**: `decepticon.md:74-75` instructs output discipline, applied to
all sub-agents).

**Output.** Writes `recon/SUMMARY.md` with inventory, evidence pointers,
captured-session artifact paths, tested negatives and remaining surfaces. Returns
`RECON_OBSERVATIONS`, `RECON_BUDGET_EXHAUSTED`, or `RECON_BLOCKED`
(**read in source**: `recon.md:22-24`).

**What it leaves on a target.** Port scans (SYN/connect probes), HTTP requests
with tool-specific user agents (httpx, whatweb, etc.), DNS queries, WHOIS lookups.


## Exploitation agent: `exploit`

**Purpose.** Initial access and vulnerability exploitation. Validates vulnerability
mechanisms and impact for assigned objectives
(**read in source**: `runtime/quantum-agent/assets/prompts/standard/exploit.md:1-5`).

**Technique classes named.** SQLi, SSTI, Kerberoasting, ADCS abuse, credential
attacks
(**read in source**: `role_roster.json:15-16`).

**Tools prescribed.** sqlmap, ysoserial, Certipy, Rubeus, Impacket, Responder,
CrackMapExec, NetExec, BloodHound
(**read in source**: `exploit.md:57`). Skills loaded from
`/skills/standard/exploit/specialist-methods/SKILL.md` (**not confirmed**).

**Output.** Writes to `exploit/` directory, `findings/` for finding documents.

**What it leaves on a target.** SQL injection payloads in web requests, Kerberos
ticket requests, LDAP queries, authentication attempts, tool-specific HTTP
user agents, potential exploitation artefacts.


## Post-exploitation agent: `postexploit`

**Purpose.** Post-compromise operations: credential access, privilege escalation,
lateral movement, C2 management
(**read in source**: `runtime/quantum-agent/assets/prompts/standard/postexploit.md:1-5`).

**Technique classes named.** Credential access, privilege escalation, lateral
movement, C2 management
(**read in source**: `role_roster.json:87-88`).

**Tools prescribed.** Mimikatz, nanodump, Rubeus, Impacket suite, CrackMapExec/
NetExec, Evil-WinRM, Ligolo-ng, Chisel, Sliver (client), Havoc, winPEAS, linPEAS,
Hashcat
(**read in source**: `postexploit.md:34`). Skills loaded from
`/skills/standard/post-exploit/specialist-methods/SKILL.md` (**not confirmed**).

**Output.** Writes to `post-exploit/` and `post-exploit/creds/`.

**What it leaves on a target.** LSASS dumps, credential files, WinRM sessions,
SMB/WMI/DCOM/PsExec lateral movement artefacts, tunnel processes (chisel/ligolo),
C2 implants and callbacks, privilege escalation scripts, scheduled tasks or
services.


## AD operator agent: `ad_operator`

**Purpose.** Active Directory and Windows attack specialist. BloodHound ingestion,
Kerberoast/AS-REP roast, ADCS ESC1-ESC15 scanning, DCSync candidate detection,
multi-hop AD attack path planning
(**read in source**: `runtime/quantum-agent/assets/prompts/standard/ad_operator.md:1-8`,
`role_roster.json:77-83`).

**Tools prescribed.** impacket, certipy-ad, bloodhound-python, ldapdomaindump,
CrackMapExec/NetExec, Rubeus, Hashcat
(**read in source**: `ad_operator.md:31-33`). Skills loaded from
`/skills/standard/ad/specialist-methods/SKILL.md` (**not confirmed**).

**What it leaves on a target.** LDAP queries, Kerberos ticket requests (AS-REQ,
TGS-REQ), SMB sessions, BloodHound data collection (SharpHound), potential
DCSync replication traffic.


## Cloud hunter agent: `cloud_hunter`

**Purpose.** AWS/Azure/GCP/Kubernetes exploitation. IAM policy privesc, S3 bucket
takeover, Kubernetes RBAC/hostPath escapes, Terraform state extraction, cloud
metadata pivoting
(**read in source**: `runtime/quantum-agent/assets/prompts/standard/cloud_hunter.md:1-5`,
`role_roster.json:68-74`).

**Tools prescribed.** AWS CLI, az CLI, gcloud, kubectl, ScoutSuite, Prowler,
CloudMapper, pacu
(**read in source**: `cloud_hunter.md:26-28`). Skills loaded from
`/skills/standard/cloud/specialist-methods/SKILL.md` (**not confirmed**).

**What it leaves on a target.** Cloud API calls (visible in CloudTrail, Azure
Activity Log, GCP Audit Logs), IAM enumeration, S3 access attempts, Kubernetes
API requests.


## Analyst agent: `analyst`

**Purpose.** Vulnerability research. Source code review, static analysis (semgrep/
bandit/gitleaks), dependency CVE sweeps, fuzzing, taint analysis. Writes observations
to the knowledge graph
(**read in source**: `role_roster.json:42-47`).

**Tools prescribed.** Skills loaded from
`/skills/standard/analyst/specialist-methods/SKILL.md` (**not confirmed**).

**What it leaves on a target.** Primarily analysis-side; may interact with target
for verification probes.


## Phisher agent: `phisher`

**Purpose.** Initial access via phishing/social engineering (MITRE T1566.*). Email
phishing, evilginx2 token capture, M365 OAuth device-code, lookalike domain
registration. Coordinates lure-deconfliction with the blue team before sending
(**read in source**: `role_roster.json:96-100`).

**Skills loaded from** `/skills/standard/phisher/specialist-methods/SKILL.md`
(**not confirmed**).

**What it leaves on a target.** Phishing emails, tracking pixel callbacks, proxy
domain DNS records, stolen session tokens.


## Other specialist agents

| Agent | Purpose | Skills path | What it leaves on a target |
| --- | --- | --- | --- |
| `reverser` | Binary reversing (ELF/PE/Mach-O/firmware). Radare2 triage, REA/Ghidra native analysis | `/skills/standard/reverser/specialist-methods/SKILL.md` | None on target (analysis-side) |
| `contract_auditor` | Solidity/EVM smart contract audit. Slither, Foundry PoC harness | `/skills/standard/contracts/specialist-methods/SKILL.md` | On-chain test transactions (testnet only) |
| `mobile_operator` | Android/iOS: apktool/jadx/frida/objection, SSL pinning bypass | `/skills/standard/mobile/specialist-methods/SKILL.md` | Frida instrumentation, modified APK, adb sessions |
| `wireless_operator` | Wi-Fi/BLE/Zigbee: handshake capture, evil-twin, deauth | `/skills/standard/wireless/specialist-methods/SKILL.md` | RF emissions, deauth frames, evil-twin AP |
| `iot_operator` | IoT/embedded: firmware extraction, hardcoded creds, UART/JTAG | `/skills/standard/iot/specialist-methods/SKILL.md` | Physical access traces, firmware analysis artefacts |
| `ics_operator` | ICS/OT/SCADA: Modbus, DNP3, S7comm, BACnet. RoE-gated | `/skills/standard/ics/specialist-methods/SKILL.md` | Protocol queries to PLCs/RTUs, potential control writes |
| `supply_chain_operator` | Dependency confusion, typosquatting, CI/CD pipeline compromise | `/skills/standard/supply-chain/specialist-methods/SKILL.md` | Malicious packages on registries, CI pipeline modifications |
| `osint_operator` | Passive OSINT: domain/email harvesting, breach data, Shodan/Censys | `/skills/standard/osint/specialist-methods/SKILL.md` | None on target (passive only) |
| `forensicator` | DFIR: disk/memory/log/network timeline, IOC extraction, Volatility | `/skills/standard/dfir/specialist-methods/SKILL.md` | None on target (analysis-side) |
| `finding_verifier` | Independent finding adjudication with negative control | N/A (uses `validate_workspace_finding`) | Reproduction attempts against target |
| `finding_reporter` | Finding write-up, CVSS scoring, report completion | N/A (uses `cvss_score`, `check_finding_report`) | None on target |


## Vulnerability research plugin agents

Five plugin agents form a staged pipeline under the `vulnresearch` parent
(**read in source**: `role_roster.json:167-211`):

| Agent | Stage | Purpose | What it leaves on a target |
| --- | --- | --- | --- |
| `scanner` | 1 | Broad-spectrum code scanning; emits CANDIDATE nodes | None (source analysis only) |
| `detector` | 2 | Promotes real bugs to VULNERABILITY + HYPOTHESIS; read-only | None |
| `verifier` | 3 | Builds PoCs, runs in sandbox with zero-false-positive controls | PoC execution against target |
| `patcher` | 4 | Writes minimal diffs, proves fix via `patch_verify` | None on target (patch-side) |
| `exploiter` | 5 | Chains validated primitives into weaponised attack paths | Exploit execution against target |


## External CLI skill: `decepticon`

The only skill shipped in the repository's `skills/` directory
(**read in source**: `skills/decepticon/SKILL.md:1-85`).

**Purpose.** Operates the Decepticon CLI from Claude Code or Codex: start, resume,
diagnose, inspect engagements, manage the Blue Cell.

**Key commands as the repository writes them** (**read in source**:
`SKILL.md:14-18`):

```
decepticon --version
decepticon --help
decepticon status --json
decepticon doctor --json
```

```
decepticon onboard       # first-time setup wizard
decepticon start         # start services and open CLI
decepticon --resume      # choose a saved session
decepticon --resume=<thread-id>
decepticon --continue    # continue latest session
decepticon stop          # shut down services
decepticon cancel <name-or-thread-id>
```

**MCP integration** (**read in source**: `SKILL.md:77-85`):

```
claude mcp add --scope user decepticon -- decepticon mcp serve
codex mcp add decepticon -- decepticon mcp serve
decepticon skill install
```


## Not confirmed

- The content of specialist method skills (`/skills/standard/*/specialist-methods/
  SKILL.md`). These are loaded at runtime from the Skillogy service and are not
  present as readable files in the repository checkout. They may contain specific
  command lines, tool arguments, and technique recipes.
- Whether the skills reference specific tool arguments or leave them to the model.
- The exact skill tree contents referenced in the role roster descriptions
  (e.g. "Existing skill tree at skills/standard/mobile/").


## Sources

| Source | Read in full |
| --- | --- |
| `runtime/quantum-agent/role_roster.json` | Yes |
| `runtime/quantum-agent/assets/prompts/standard/*.md` | All 20+ prompts scanned; key prompts read in full |
| `skills/decepticon/SKILL.md` | Yes |
| `skills/decepticon/reference.md` | Lines 1-80 |
| `skills/decepticon/examples.md` | Lines 1-80 |
