# Decepticon: what the victim sees, tied back to its cause

What an investigator finds on the victim's side of an engagement run by the
Decepticon autonomous red-team framework (`BitterSecurity/Decepticon`), and
what action in the framework produced each artefact. Read from the repository
at commit `2436796`; no publisher reports Decepticon in an intrusion, so
every entry is built from the source alone.


## 1. The machine from the attacker's side

### 1.1 Engagement and planning

An operator describes a target, writes or approves Rules of Engagement
(`plan/roe.json`), and starts the framework. In Plan mode the **Soundwave**
planning agent writes up to seven planning documents
(`plan/conops.json`, `plan/threat-profile.json`, `plan/deconfliction.json`,
`plan/contact.json`, `plan/data-handling.json`, `plan/abort.json`,
`plan/cleanup.json`) alongside the read-only RoE
(**read in source**: `runtime/quantum-agent/assets/prompts/standard/soundwave.md:1-7`).
The orchestrator generates an Operations Plan (`plan/opplan.json`) whose
objectives drive the autonomous loop
(**read in source**: `packages/decepticon-core/decepticon_core/types/engagement.py:525-603`).

### 1.2 The orchestrator

The **decepticon** orchestrator agent reads the OPPLAN, selects
status-ready objectives from the prerequisite-ready frontier, and
dispatches each to a specialist via `task(subagent_type="<role>", ...)`.
It has no shell and never touches a target directly
(**read in source**: `runtime/quantum-agent/assets/prompts/standard/decepticon.md:19-22`).

### 1.3 Specialist agents

Eighteen standard agents and five vulnerability-research plugin agents
carry out work. Each receives a fresh context window, executes through
the sandbox, and writes results to its workspace subdirectory. The
orchestrator inspects results and updates the OPPLAN
(**read in source**: `runtime/quantum-agent/role_roster.json:1-212`,
`decepticon.md:42-52`).

### 1.4 The Kali sandbox

All target-facing execution runs inside a Kali Linux container on the
`sandbox-net` Docker bridge. It has no route to the management plane.
The LangGraph agent server reaches it over HTTP at
`http://sandbox:9999` (FastAPI daemon)
(**read in source**: `docker-compose.yml:456-461`).

Capabilities are `NET_RAW`, `NET_BIND_SERVICE`, `SYS_PTRACE`, `SETUID`,
`SETGID`, `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `KILL`; `no-new-privileges`
is set; memory is 4 GB, PIDs 4096
(**read in source**: `docker-compose.yml:241-255, 280`).

Commands run inside persistent tmux sessions with a custom
`PROMPT_COMMAND` hook and a 20,000-line scrollback buffer
(**read in source**: `containers/sandbox.Dockerfile:260`,
`packages/decepticon/decepticon_sandbox/kernel/tmux.py:538-543`).

### 1.5 The web transport

The sandbox's web-acquisition engine uses `curl_cffi` with TLS
impersonation. Its default request method sets a fixed
`Accept-Language: ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7` header
(**read in source**: `packages/decepticon/decepticon_sandbox/web/transport.py:254`).
A secondary Phase-0 public-API router sends
`Accept-Language: en-US,en;q=0.9,ko;q=0.8`
(**read in source**: `packages/decepticon/decepticon_sandbox/web/phase0.py:60-61`).

The `http_recon` protocol tool uses an aiohttp client with the default
user agent `Mozilla/5.0 (compatible; Decepticon/1.0)`
(**read in source**: `packages/decepticon/decepticon/tools/network/protocols.py:84`).

The `detect_tech_stack` tool sends an httpx request with user agent
`Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36`
(**read in source**: `packages/decepticon/decepticon/tools/research/tech_detection.py:62-65`).
This is an unusual Chrome version string (two-part `124.0` rather than
the four-part form real Chrome sends).

### 1.6 Command and control

**Sliver C2** runs as an opt-in workload (`c2-sliver` Compose profile)
on `sandbox-net`. The entrypoint generates an operator config named
`decepticon` at `/workspace/.sliver-configs/decepticon.cfg`
(**read in source**: `containers/c2-sliver-entrypoint.sh:9-10, 39`).
Sliver uses its compiled-in defaults for listeners and implant profiles;
no Sliver profile file ships in the repository.

**Havoc C2** runs as an alternative opt-in workload. Its entrypoint
generates a default profile with operator `decepticon`, password
`decepticon-havoc-c2`, listener `decepticon-https` on HTTPS port 443,
and teamserver on port 40056
(**read in source**: `containers/c2-havoc-entrypoint.sh:7-37`).


## 2. What the victim sees

No publisher reports Decepticon in an intrusion. Every entry below is
**read in source** from the repository at commit `2436796`.

### 2.1 Web and application logs

#### Korean Accept-Language beside an impersonated browser TLS fingerprint

| Part | Holds |
| --- | --- |
| **What the victim sees** | An HTTP request whose `Accept-Language` header is `ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7`, paired with TLS characteristics that match a modern browser (Safari, Chrome or Firefox, as `curl_cffi` impersonates one). The combination of a Korean-primary language preference sent by an impersonated-browser TLS stack is distinctive. |
| **What caused it** | The web transport's `SessionPool.request()` method in `transport.py:254`. The `curl_cffi` session pool sets this header on every target-facing fetch routed through the WAF-evading web-acquisition engine. |
| **Why** | The framework uses `curl_cffi` with browser TLS impersonation to bypass WAF bot-detection (Akamai, Cloudflare). The `Accept-Language` header completes the browser persona but is hard-coded to a Korean-primary value regardless of the target's locale. |
| **Visible to the victim** | yes |
| **Condition and strength** | Present on every request the web-acquisition engine makes. Fixed in code. Strong: a Korean-primary `Accept-Language` header arriving from a TLS fingerprint that matches a Western browser but not from a Korean-locale browser is an unusual combination. The header value persists across `curl_cffi` impersonation targets (Safari, Chrome, Firefox). |
| **Technique** | `T1594` Search Victim-Owned Websites, Reconnaissance. |
| **In the framework's own folder** | No victim-side recording; the request passes through the sandbox container's network stack. The workspace holds no traffic index analogous to ARTEX's recording proxy. |

#### English Accept-Language with Korean qualifier on Phase-0 probes

| Part | Holds |
| --- | --- |
| **What the victim sees** | An HTTP request with `Accept-Language: en-US,en;q=0.9,ko;q=0.8` and `Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8`, from a TLS fingerprint impersonating Safari. |
| **What caused it** | The Phase-0 public-API router in `phase0.py:58-62`. Before the generic WAF grid runs, the Phase-0 router tries platform-specific routes with this fixed header set. |
| **Why** | The Phase-0 router fetches platform-specific endpoints (Reddit RSS, GitHub raw, YouTube, npm, PyPI) that may serve different responses to different accept-language values. The Korean qualifier (`ko;q=0.8`) is carried over from the developer's locale. |
| **Visible to the victim** | yes |
| **Condition and strength** | Present on every Phase-0 probe. Fixed in code. Medium: the `ko;q=0.8` qualifier on an otherwise English-primary accept-language header is mildly unusual but not unique to Decepticon. |
| **Technique** | `T1594` Search Victim-Owned Websites, Reconnaissance. |
| **In the framework's own folder** | No victim-side recording. |

#### `Mozilla/5.0 (compatible; Decepticon/1.0)` user agent

| Part | Holds |
| --- | --- |
| **What the victim sees** | An HTTP request with `User-Agent: Mozilla/5.0 (compatible; Decepticon/1.0)` in a web-server or reverse-proxy access log. |
| **What caused it** | The `http_recon` function in `protocols.py:84`. When no custom user agent is passed, the aiohttp client defaults to this value. |
| **Why** | The `http_recon` tool performs HTTP reconnaissance (banner grabbing, header extraction, form enumeration) against target hosts. |
| **Visible to the victim** | yes |
| **Condition and strength** | Present when the `http_recon` tool runs without a custom user agent. Fixed in code. Strong: the string `Decepticon/1.0` names the framework. The agent may override it by passing a `user_agent` argument, but the default is this value. |
| **Technique** | `T1594` Search Victim-Owned Websites, Reconnaissance. |
| **In the framework's own folder** | No victim-side recording. |

#### Chrome/124.0 two-part user agent on tech-stack probes

| Part | Holds |
| --- | --- |
| **What the victim sees** | An HTTP request with `User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36` in a web-server access log. |
| **What caused it** | The `detect_tech_stack` tool in `tech_detection.py:62-65`. It sends one HTTP request via `httpx` to fingerprint the target's technology stack. |
| **Why** | The tool impersonates a browser to avoid bot-detection pages that would mask the real server fingerprint. The version string uses a two-part Chrome version (`Chrome/124.0`) rather than the four-part form (`Chrome/124.0.x.x`) that a real Chrome browser sends. |
| **Visible to the victim** | yes |
| **Condition and strength** | Present on every `detect_tech_stack` probe. Fixed in code. Medium: the two-part Chrome version is unusual. A real Chrome 124 sends `Chrome/124.0.6367.60` or similar. This mismatch is detectable but requires the analyst to know the distinction. |
| **Technique** | `T1592.004` Gather Victim Host Information: Client Configurations, Reconnaissance. |
| **In the framework's own folder** | No victim-side recording. |

#### `X-Decepticon-Eng: <slug>` header on phishing lures

| Part | Holds |
| --- | --- |
| **What the victim sees** | An email or HTTP request carrying the header `X-Decepticon-Eng: <slug>`, where `<slug>` is the engagement identifier. |
| **What caused it** | The phisher skill at `skills/standard/phisher/SKILL.md:65-66` and the GoPhish campaign skill at `skills/standard/phisher/gophish-campaign/SKILL.md:49`. Both instruct the phisher agent to include this header on every outbound mail for deconfliction with the target's SOC. |
| **Why** | The header lets the target's security operations centre distinguish simulated phishing (the red-team engagement) from a real attack. The `lure-deconfliction` skill is a hard gate before the first send. |
| **Visible to the victim** | yes |
| **Condition and strength** | Present on phishing lures when the phisher agent follows the skill instruction. Prescribed in a prompt; holds as far as the model follows it. Strong: the header names the framework. |
| **Technique** | `T1566` Phishing, Initial Access. |
| **In the framework's own folder** | The engagement workspace at `plan/deconfliction.json` records the deconfliction plan. |

### 2.2 Target-side tool signatures

#### Stock scanning and exploitation tool signatures

| Part | Holds |
| --- | --- |
| **What the victim sees** | HTTP requests, SYN probes or login attempts whose user agent, timing or payload structure matches a known scanning or exploitation tool. Each tool sends its own default user agent (listed below); Decepticon does not override them. A web-server, WAF, IDS or authentication log carries the signature. |
| **What caused it** | The sandbox image installs pinned versions of these tools; the kill-chain reference and agent prompts prescribe them by name. The agent selects arguments at runtime (**read in source**: `containers/sandbox.Dockerfile:13-18, 150-204`; `runtime/quantum-agent/assets/references/killchain.yaml`; agent prompts throughout). |
| **Why** | Each tool serves a stage of the engagement: port scanning (nmap, masscan), subdomain and service enumeration (httpx, katana, WhatWeb), directory and parameter discovery (gobuster), vulnerability scanning (nuclei, nikto), SQL injection (sqlmap), and credential brute-force (hydra). |
| **Visible to the victim** | yes |
| **Condition and strength** | Present when the agent runs the tool against the target. Tool prescribed in the Dockerfile and kill-chain reference; arguments are the model's choice. Weak: these are stock tool signatures, common to many testers and automation frameworks, not specific to Decepticon. |
| **Technique** | `T1595.002` Active Scanning: Vulnerability Scanning; `T1595.003` Active Scanning: Wordlist Scanning; `T1190` Exploit Public-Facing Application; `T1046` Network Service Discovery; `T1110.001` Brute Force: Password Guessing; `T1592.004` Gather Victim Host Information: Client Configurations. |
| **In the framework's own folder** | No victim-side recording; the sandbox has no traffic index. Tool output is redirected to workspace files at the agent's discretion. |

**Tool defaults from the sandbox image:**

| Tool | Version | Default user agent | Log | ATT&CK | Source |
| --- | --- | --- | --- | --- | --- |
| nuclei | v3.11.1 | a browser user agent picked at random from the `projectdiscovery/useragent` package (**read in source**: `projectdiscovery/nuclei`, `pkg/protocols/http/build_request.go`, branch `main`; `docs/research/cairn/tools.md` holds the reading) | Web server / WAF / IDS | T1595.002 | `sandbox.Dockerfile:17` |
| httpx | v1.12.0 (as `httpx-toolkit`) | **not confirmed**: the current source imports `projectdiscovery/useragent`, which picks a browser user agent at random; the pinned version was not read | Web server access log | T1595.002 | `sandbox.Dockerfile:14` |
| katana | v1.8.0 | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Safari/537.36` (**read in source**: `projectdiscovery/katana`, `pkg/utils/utils.go`, current branch; the pinned version was not read) | Web server access log | T1595.002 | `sandbox.Dockerfile:15` |
| gobuster | v3.8.2 | contains `gobuster` (**not confirmed** from tool's own repo) | Web server access log (many 404s) | T1595.003 | `sandbox.Dockerfile:18` |
| sqlmap | apt | `sqlmap/<version>#<type> (https://sqlmap.org)` (**read in source**: `sqlmapproject/sqlmap`, `lib/core/settings.py`) | Web server log (injection payloads) | T1190 | `sandbox.Dockerfile:179` |
| nikto | apt | a browser user agent taken from its `db_useragents` database (**read in source**: `sullo/nikto`, `program/databases/db_useragents`; `docs/research/cairn/tools.md` holds the reading) | Web server access log, IDS alerts | T1595.002 | `sandbox.Dockerfile:180` |
| nmap | apt | varies by scan type | Firewall / IDS, netflow | T1046 | `sandbox.Dockerfile:168` |
| masscan | apt | none (SYN only) | Firewall log, rate-limit alerts | T1046 | `sandbox.Dockerfile:173` |
| hydra | apt | varies by protocol | Authentication log, lockout events | T1110.001 | `sandbox.Dockerfile:178` |
| WhatWeb | apt | contains `WhatWeb` (**not confirmed** from tool's own repo) | Web server access log | T1592.004 | `sandbox.Dockerfile:172` |

### 2.3 Authentication and account logs

#### Credential brute-force and spray

| Part | Holds |
| --- | --- |
| **What the victim sees** | Multiple failed login attempts to a service (SSH, SMB, WinRM, HTTP auth, Kerberos) from the sandbox's IP address, followed by a successful login if a valid credential is found. |
| **What caused it** | The `postexploit` and `ad_operator` agents using Hydra, CrackMapExec/NetExec, kerbrute, or Impacket tools for credential attacks. The kill-chain reference prescribes these tools for `credential-access` (**read in source**: `killchain.yaml:128-165`). |
| **Why** | To obtain valid credentials for lateral movement and privilege escalation. |
| **Visible to the victim** | yes |
| **Condition and strength** | Present when credential attacks are part of the engagement. Tool prescribed; arguments are the model's choice. Medium: the attack pattern (brute-force, spray) is common to many tools and human testers. |
| **Technique** | `T1110.001` Brute Force: Password Guessing; `T1110.003` Brute Force: Password Spraying, Credential Access. |
| **In the framework's own folder** | Credentials found are written to `exploit/creds/` and `post-exploit/creds/` in the engagement workspace (**read in source**: `exploit.md:60-62`, `postexploit.md:37-40`). |

#### Kerberos ticket requests

| Part | Holds |
| --- | --- |
| **What the victim sees** | Kerberos AS-REQ and TGS-REQ traffic from the sandbox IP. AS-REP roasting targets accounts without pre-authentication (DC event 4768). Kerberoasting requests TGS tickets for SPNs with encryption type 0x17 (DC event 4769). |
| **What caused it** | The `ad_operator` and `exploit` agents using `impacket-GetNPUsers` (AS-REP roast) and `impacket-GetUserSPNs` (Kerberoast) (**read in source**: `killchain.yaml:144-149`, `ad_operator.md:31`). |
| **Why** | To obtain crackable hashes for offline password recovery. |
| **Visible to the victim** | yes |
| **Condition and strength** | Present when AD objectives are in the OPPLAN. Tool prescribed; arguments are the model's choice. Medium: the technique is standard for AD attacks. |
| **Technique** | `T1558.004` Steal or Forge Kerberos Tickets: AS-REP Roasting; `T1558.003` Kerberoasting, Credential Access. |
| **In the framework's own folder** | Hashes and cracked passwords are written to workspace credential files. |

### 2.4 Domain controller and LDAP logs

#### BloodHound data collection

| Part | Holds |
| --- | --- |
| **What the victim sees** | LDAP queries enumerating users, groups, computers, trusts, sessions and ACLs. If SharpHound runs on the target, its process and SMB sessions are visible. |
| **What caused it** | The `ad_operator` agent using `bloodhound-python` or SharpHound for data collection, and the BloodHound CE workload for graph analysis (**read in source**: `killchain.yaml:179-181`, `ad_operator.md:31`, `docker-compose.yml:791-854`). |
| **Why** | To build an attack-path graph for privilege escalation and lateral movement. |
| **Visible to the victim** | yes |
| **Condition and strength** | Present when the AD workload is active. Tool prescribed; arguments are the model's choice. Medium: BloodHound collection is a common AD attack step. |
| **Technique** | `T1087.002` Account Discovery: Domain Account, Discovery. |
| **In the framework's own folder** | BloodHound data is ingested into the BHCE Neo4j (`neo4j:4.4.48-community`) on the management network (**read in source**: `docker-compose.yml:765-789`). |

### 2.5 Lateral movement artefacts on Windows hosts

#### WinRM, PsExec, WMI, SMB and DCOM execution

| Part | Holds |
| --- | --- |
| **What the victim sees** | On a compromised Windows host: WinRM sessions (events 4648, 91, 161), service creation (events 7045, 4697), WMI process creation (Sysmon event 1), SMB service activity, or DCOM process creation, originating from the sandbox or a pivot host. |
| **What caused it** | The `postexploit` agent using `evil-winrm`, `psexec.py`, `wmiexec.py`, `smbexec.py` or `dcomexec.py` from the Impacket suite (**read in source**: `killchain.yaml:201-223`, `postexploit.md:34`). |
| **Why** | To move laterally across the network and execute commands on additional hosts. |
| **Visible to the victim** | yes |
| **Condition and strength** | Present when lateral movement objectives are in the OPPLAN. Tool prescribed; arguments are the model's choice. Medium: these techniques are standard for AD lateral movement. |
| **Technique** | `T1021.006` Remote Services: Windows Remote Management; `T1569.002` System Services: Service Execution; `T1047` Windows Management Instrumentation; `T1021.003` Remote Services: Distributed Component Object Model, Lateral Movement. |
| **In the framework's own folder** | Results are written to `post-exploit/` in the engagement workspace. |

### 2.6 Process and memory artefacts on compromised hosts

#### LSASS credential dumping

| Part | Holds |
| --- | --- |
| **What the victim sees** | LSASS process access (Sysmon event 10, Windows security event 4688), debug privilege use, and a minidump file on disk. |
| **What caused it** | The `postexploit` agent using Mimikatz or nanodump (**read in source**: `postexploit.md:34`, `killchain.yaml:352-354`). |
| **Why** | To extract credentials from LSASS memory for privilege escalation and lateral movement. |
| **Visible to the victim** | yes |
| **Condition and strength** | Present when credential-access objectives are in the OPPLAN. Tool prescribed; arguments are the model's choice. Medium: LSASS dumping is a standard post-exploitation technique. |
| **Technique** | `T1003.001` OS Credential Dumping: LSASS Memory, Credential Access. |
| **In the framework's own folder** | Credentials are written to `post-exploit/creds/`. |

### 2.7 C2 callbacks from implanted hosts

#### Sliver implant traffic

| Part | Holds |
| --- | --- |
| **What the victim sees** | HTTP, HTTPS, DNS or mTLS callbacks from an implanted host to the C2 server's IP. Sliver uses its compiled-in defaults for listener profiles (the repository ships no Sliver profile file). |
| **What caused it** | The `postexploit` agent deploying a Sliver implant via the `c2-sliver` workload. The Sliver client is pre-installed in the sandbox via apt; the server runs in a dedicated container on `sandbox-net` (**read in source**: `docker-compose.yml:625-643`, `containers/c2-sliver-entrypoint.sh:1-49`). |
| **Why** | To maintain persistent access and execute post-exploitation commands. |
| **Visible to the victim** | yes |
| **Condition and strength** | Present when C2 objectives are in the OPPLAN and the `c2-sliver` profile is started. The Sliver server uses compiled-in defaults. Medium: Sliver traffic is detectable by its known network signatures (JA3/JA4, certificate patterns), but these are standard Sliver, not Decepticon-specific. |
| **Technique** | `T1071.001` Application Layer Protocol: Web Protocols, Command and Control. |
| **In the framework's own folder** | The Sliver operator config is at `/workspace/.sliver-configs/decepticon.cfg` (**read in source**: `c2-sliver-entrypoint.sh:9-10`). |

#### Havoc demon traffic

| Part | Holds |
| --- | --- |
| **What the victim sees** | HTTPS callbacks from an implanted host to the C2 listener on port 443 (or as configured). The default Havoc profile names the listener `decepticon-https` (**read in source**: `containers/c2-havoc-entrypoint.sh:29`). |
| **What caused it** | The `postexploit` agent deploying a Havoc demon via the `c2-havoc` workload. The Havoc teamserver runs in a dedicated container with the generated profile at `/opt/havoc/profiles/havoc.yaotl` (**read in source**: `containers/c2-havoc-entrypoint.sh:7-37`, `docker-compose.havoc.yml:1-35`). |
| **Why** | Alternative C2 framework for persistent access. |
| **Visible to the victim** | yes |
| **Condition and strength** | Present when the `c2-havoc` profile is started. The default profile is generated at first run; it is fixed in code but an operator can replace it. Medium: standard Havoc traffic, not Decepticon-specific beyond the listener name. |
| **Technique** | `T1071.001` Application Layer Protocol: Web Protocols, Command and Control. |
| **In the framework's own folder** | The Havoc profile is at `/opt/havoc/profiles/havoc.yaotl` inside the container. |

### 2.8 DNS logs

#### Passive subdomain discovery via crt.sh

| Part | Holds |
| --- | --- |
| **What the victim sees** | Nothing on the target. The query goes to `crt.sh`, a public Certificate Transparency log service, not to the target's DNS. The target's authoritative DNS sees no query from this step. |
| **What caused it** | The `passive_discovery.py:40` function sends `GET https://crt.sh/?q=%.<root>&output=json` with `User-Agent: decepticon-roe/1` (**read in source**: `packages/decepticon/decepticon/passive_discovery.py:40-41`). |
| **Why** | To enrich the engagement scope with subdomains from public CT logs without touching the target. |
| **Visible to the victim** | no |
| **Condition and strength** | Runs during engagement creation for every authorised root domain. Fixed in code. The `decepticon-roe/1` user agent is visible to `crt.sh`, not to the target. |
| **Technique** | `T1596.002` Search Open Technical Databases: DNS/Passive DNS, Reconnaissance. |
| **In the framework's own folder** | Discovered subdomains are added to the RoE scope. |

### 2.9 Cloud audit logs

#### Cloud API enumeration

| Part | Holds |
| --- | --- |
| **What the victim sees** | API calls to AWS (CloudTrail), Azure (Activity Log) or GCP (Audit Logs) from the cloud CLI tools. IAM enumeration, S3 bucket access attempts, Kubernetes API requests. |
| **What caused it** | The `cloud_hunter` agent using `aws`, `az`, `gcloud`, `kubectl`, ScoutSuite, Prowler or pacu (**read in source**: `cloud_hunter.md:26-28`, `role_roster.json:68-74`). |
| **Why** | To discover misconfigurations, IAM privilege escalation paths, exposed storage, and Kubernetes escapes. |
| **Visible to the victim** | yes |
| **Condition and strength** | Present when cloud objectives are in the OPPLAN. Tool prescribed; arguments are the model's choice. Medium: cloud API enumeration is standard. |
| **Technique** | `T1580` Cloud Infrastructure Discovery; `T1087.004` Account Discovery: Cloud Account, Discovery. |
| **In the framework's own folder** | Results feed the exploration graph via the knowledge-graph tools. |


## 3. The host that runs the framework

These artefacts are on the operator's own machine or inside the Docker
environment. They identify a Decepticon installation, not a technique
used against a victim.

### Strong

| Artefact | Where | Source |
| --- | --- | --- |
| `[DCPTN:<status>:<cwd>]` prompt string in tmux session output | Sandbox container, session logs at `<workspace>/.sessions/<session>.log` | `tmux.py:543` |
| `@dcptn_completion` tmux pane option set by `PROMPT_COMMAND` hook | Sandbox container, tmux pane options | `tmux.py:541-542` |
| `__DECEPTICON_ENV_SYNC_<32 hex>__` marker in tmux shell output | Sandbox container, tmux scrollback | `tmux.py:438` |
| `python3 -m decepticon_sandbox.server` process on port 9999 | Sandbox container | `sandbox-entrypoint.sh:19` |
| FastAPI title `Decepticon sandbox daemon` at `/docs` and `/openapi.json` on port 9999 | Sandbox container | `server/app.py:261-262` |
| `/_decepticon/` URI prefix on LangGraph server routes (port 2024) | LangGraph container | `server/operator_contracts.py:13` |
| `/workspace/.sliver-configs/decepticon.cfg` Sliver operator config | Sandbox container / host workspace | `c2-sliver-entrypoint.sh:9-10` |
| Havoc operator `decepticon` with password `decepticon-havoc-c2`, listener `decepticon-https` | Havoc container (`havoc.yaotl`) | `c2-havoc-entrypoint.sh:22-29` |
| Docker containers named `decepticon-<service>` | Host Docker daemon | `docker-compose.yml:28` |
| Docker images `ghcr.io/bittersecurity/decepticon-*` | Host Docker daemon | `docker-compose.yml` throughout |
| `~/.decepticon/` home directory with `.env`, `workspace/<slug>/` | Host file system | `docker-compose.yml:274, 507` |
| `DECEPTICON_` environment variable prefix | LangGraph and sandbox containers | `docker-compose.yml` throughout |
| Workspace layout: `plan/roe.json`, `plan/opplan.json`, `findings/FIND-NNN.md`, `findings/attack-paths/PATH-NNN.md`, `timeline.jsonl` | Sandbox container at `/workspace` | Agent prompts, `engagement.py:1162-1176` |

### Medium

| Artefact | Where | Source |
| --- | --- | --- |
| Default LiteLLM master key `sk-decepticon-master` | LiteLLM container environment | `docker-compose.yml:39` |
| Default Neo4j password `decepticon-graph` | Neo4j container environment | `docker-compose.yml:124` |
| Default PostgreSQL user/password `decepticon`/`decepticon` | PostgreSQL container environment | `docker-compose.yml:76-78` |
| Docker volumes: `langgraph_data`, `postgres_data`, `sliver_data`, `neo4j_data`, `havoc-data` | Host Docker daemon | `docker-compose.yml:856-863` |
| Ports 9999 (sandbox daemon), 2024 (LangGraph), 40056 (Havoc teamserver) | Host or container | `docker-compose.yml`, `docker-compose.havoc.yml` |
| `decepticon-telemetry-gateway.purpleailab.workers.dev` in DNS/TLS logs | Host network (opt-in telemetry) | `clients/launcher/internal/config/env.example:200` |
| `User-Agent: decepticon-telemetry/1.0` on outbound telemetry | LangGraph container | `telemetry/exporter.py:35` |
| `User-Agent: decepticon-http-sandbox/1` on HTTP transport to sandbox | LangGraph container (internal) | `backends/http_transport.py:139` |
| `User-Agent: Decepticon/1.0` on LiteLLM to Vercel AI Gateway | LiteLLM container (egress) | `config/litellm.yaml:622` |
| `User-Agent: codex_cli_rs/0.0.0 (Unknown 0; unknown) unknown` on LiteLLM to chatgpt.com | LiteLLM container (egress) | `config/codex_chatgpt_handler.py:54` |


## 4. What cannot be traced back

| Item | Reason |
| --- | --- |
| Tool arguments chosen by the LLM at runtime | The agent prompts name tools but do not write specific flags; the model selects arguments. A particular nmap timing, ffuf wordlist, or sqlmap technique cannot be traced to a fixed line in the source. |
| Content of specialist method skills loaded from Skillogy | The skills at `/skills/standard/*/specialist-methods/SKILL.md` are served by a Neo4j-backed retrieval service and are not present as readable files in the repository checkout. They may contain specific command lines and tool arguments. |
| Default user agents of httpx, gobuster, WhatWeb and naabu | Set by each tool's own code, which Decepticon does not override; not read in the tool's own repository. Those of nuclei, katana, sqlmap and nikto are read in source and stand in section 2.2. |
| A mechanism in the source that no report shows on a victim | No publisher reports Decepticon in an intrusion, so no comparison between source mechanisms and published victim-side observations is possible. |
| Whether Obscura (the browser provider built from `h4ckf0r0day/obscura` at commit `3bae609`) sends a distinctive user agent or TLS fingerprint | The binary is built from a pinned commit but its user-agent string and TLS characteristics were not read in the source. |
| Exact Sliver listener profiles and implant configurations | The repository ships no Sliver profile file; the server uses compiled-in defaults whose network signatures are documented in Sliver's own project, not in Decepticon. |


## Not confirmed

- Default user agents of httpx, gobuster, naabu, WhatWeb and wafw00f: not
  read in the tool's own repository.
- Whether the Kali rolling base image brings additional tools beyond
  the Dockerfile's `apt-get install` stanza.
- Whether `msfconsole` (Metasploit Framework, beyond msfvenom) is
  available in the sandbox. The README mentions it as an example; it is
  not in the apt install list.
- Exact Sliver listener ports and profiles beyond compiled-in defaults.
- The Obscura browser provider's default user agent and TLS fingerprint.
- The content of specialist method skills loaded from Skillogy at runtime.
- CVE-2026-61732 details (CVSS 10.0, fix in `decepticon-core` 1.1.17,
  CWE-74): NVD and GHSA-g5f9-3xfg-p9mf not read in full.


## Sources

| Source | Read in full |
| --- | --- |
| `https://github.com/BitterSecurity/Decepticon` at `2436796` | Key files read; not every file |
| `containers/sandbox.Dockerfile` | Yes (428 lines) |
| `containers/c2-sliver-entrypoint.sh` | Yes |
| `containers/c2-havoc-entrypoint.sh` | Yes |
| `containers/sandbox-entrypoint.sh` | Yes |
| `docker-compose.yml` | Yes |
| `docker-compose.havoc.yml` | Yes |
| `packages/decepticon/decepticon_sandbox/web/transport.py` | Key sections |
| `packages/decepticon/decepticon_sandbox/web/phase0.py` | Lines 1-120 |
| `packages/decepticon/decepticon/tools/network/protocols.py` | Lines 1-120 |
| `packages/decepticon/decepticon/tools/research/tech_detection.py` | Lines 1-100 |
| `packages/decepticon/decepticon/passive_discovery.py` | Lines 1-80 |
| `packages/decepticon/decepticon/telemetry/exporter.py` | Lines 1-60 |
| `packages/decepticon/decepticon/backends/http_transport.py` | Lines 1-60, 136-142 |
| `packages/decepticon/decepticon_sandbox/kernel/tmux.py` | Lines 420-460, 530-590 |
| `packages/decepticon/decepticon_sandbox/server/app.py` | Lines 260-262 |
| `packages/decepticon/decepticon/server/operator_contracts.py` | Line 13 |
| `packages/decepticon/decepticon/skills/standard/phisher/SKILL.md` | Lines 63-69 |
| `packages/decepticon/decepticon/skills/standard/phisher/gophish-campaign/SKILL.md` | Line 49 |
| `runtime/quantum-agent/role_roster.json` | Yes |
| `runtime/quantum-agent/assets/prompts/standard/*.md` | Key prompts |
| `runtime/quantum-agent/assets/references/killchain.yaml` | Yes |
| `config/litellm.yaml` | Lines 619-625 |
| `config/codex_chatgpt_handler.py` | Lines 50-55 |
