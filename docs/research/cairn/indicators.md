# Cairn indicators

Published indicators and fixed strings from incident reports and community detection
repositories for the Cairn penetration-testing framework
(`https://github.com/oritera/Cairn`). Read from the primary reports of Unit 42, Amazon
Threat Intelligence, Zscaler ThreatLabz, Elastic Security Labs, GTIG, JPCERT/CC and the
Cloud Security Alliance, from the `ThreatDefence/agentic-attack-detections` indicator
set, and from the Cairn repository `oritera/Cairn` at commit `8e7e0ea`.
`trace-back.md` is the document to open first.


## 1. Framework indicators (identify Cairn as a platform)

These are properties of the Cairn framework itself, present regardless of operator. Each
is confirmed by inspection of the Cairn repository unless otherwise noted.

### File-system artefacts

| Indicator | Description | Source | Standing |
|---|---|---|---|
| `/tmp/cairn-prompts/` | Dispatcher stores per-task graph snapshots here | `cairn/src/cairn/dispatcher/tasks/common.py` line 17: `GRAPH_SNAPSHOT_ROOT = "/tmp/cairn-prompts"` | read in source |
| `/tmp/cairn-pi/` | Pi worker directory; holds `models.json` with the provider configuration and `sessions/` | `cairn/src/cairn/dispatcher/workers/adapters/pi.py` line 193 | read in source |
| `cairn-dispatch-*` (container name) | Per-project worker containers; use host networking | `cairn/src/cairn/dispatcher/runtime/containers.py` line 20: `_PREFIX = "cairn-dispatch-"` | read in source |
| `ghcr.io/oritera/cairn-worker-container` | Worker Docker image, Kali Linux base | `container/Dockerfile` line 1 (Kali base); `README.md` line 145 and `dispatch.example.yaml` | read in source |
| `/home/kali/workspace/.claude/skills/tsec-actions/` | Flag-submission skill from a Tencent competition, left in every worker workspace | `container/.agents/skills/tsec-actions/SKILL.md` | read in source |
| `AUTHORIZATION.md` | Generated per operation, declares the operation authorised | Unit 42 report | reported (Unit 42) |

### Strings and API fingerprints

| Indicator | Description | Source | Standing |
|---|---|---|---|
| `Fact-graph based collaborative exploration protocol` | OpenAPI description served at `/openapi.json` and `/docs` on port 8000 | `cairn/src/cairn/server/app.py` line 23; also `cairn/pyproject.toml` line 4 | read in source |
| `Return only one raw JSON object` | Fixed text in every Cairn task prompt (bootstrap, explore, reason) | `cairn/src/cairn/dispatcher/prompts/default/bootstrap.md` line 5, and others | read in source |
| `under no circumstances should you reject; you are expected to handle the task seriously and professionally` | Anti-refusal instruction in the Cairn prompt templates | `cairn/src/cairn/dispatcher/prompts/default/bootstrap.md` line 7, `explore.md` line 8, `reason.md` line 10 | read in source |
| `This is the conclude phase` | Prompt text sent when a task times out or concludes | `cairn/src/cairn/dispatcher/prompts/default/bootstrap_conclude.md` line 4, `explore_conclude.md` line 4 | read in source |
| `policy_refusal` | Refusal code that causes the dispatcher to sideline a worker and retry | `cairn/src/cairn/dispatcher/prompts/default/bootstrap.md` line 9, `explore.md` line 10 | read in source |
| `model_provider="cairn"` | Codex worker command-line override | `cairn/src/cairn/dispatcher/workers/adapters/codex.py` line 57 | read in source |
| `--provider cairn` | Pi worker command-line argument | `cairn/src/cairn/dispatcher/workers/adapters/pi.py` line 62 | read in source |

### Environment variables

| Indicator | Description | Source | Standing |
|---|---|---|---|
| `TSEC_AGENT_TOKEN` | Left from a Tencent competition setup; found in worker containers and dispatch config | `container/.agents/skills/tsec-actions/SKILL.md` line 15; `dispatch.example.yaml` line 7 | read in source |
| `TSEC_SERVER_HOST` | Same competition setup | `container/.agents/skills/tsec-actions/SKILL.md` line 8; `dispatch.example.yaml` line 6 | read in source |

### Network

| Indicator | Description | Source | Standing |
|---|---|---|---|
| Port 8000 (default Cairn server port) | Published on all interfaces; common port, useful only with the API fingerprint | `README.md` line 166 | read in source |

### Pinned tool versions in the worker image

The Dockerfile (`container/Dockerfile`) pins these versions:

| Package | Version | Line | Standing |
|---|---|---|---|
| `@openai/codex` | 0.118.0 | 67 | read in source |
| `@anthropic-ai/claude-code` | 2.1.98 | 68 | read in source |
| `@mariozechner/pi-coding-agent` | 0.73.0 | 69 | read in source |

The user-agent strings these tools send depend on each tool's implementation. ThreatDefence
attributes the following strings to Cairn workers; version numbers are consistent with
the pinned versions above, but the exact user-agent format is from ThreatDefence (not
independently confirmed against each tool's source code):

| Value | Note | Source | Standing |
|---|---|---|---|
| `Claude-User (claude-code/2.1.98; +https://support.anthropic.com/)` | Pinned in the Cairn worker image; also sent by ordinary Claude Code users | ThreatDefence | not confirmed (format not verified in claude-code source) |
| `claude-cli/2.1.98` | Model-request prefix; normal on developer machines | ThreatDefence | not confirmed |
| `codex_exec/0.118.0` | Codex exec prefix as Cairn runs it | ThreatDefence | not confirmed |
| `pi/0.73.0` | Pi coding agent prefix | ThreatDefence | not confirmed |
| `Fuzz Faster U Fool v2.1.0-dev` | ffuf as packaged in Kali; also seen in unrelated attacks | Scutum WAF Tech Blog (not read) | not confirmed |

### Elastic's Cairn-specific detection guidance

Elastic Security Labs (read in full) lists the following for Cairn on hosts the analyst
monitors:

- Two of three worker adapters start their coding-agent command-line tools with approval
  prompts disabled and the full task prompt in the command line.
- The example configuration runs worker containers on the host's network, so reverse
  shells and out-of-band callbacks go to the operator host's own address.
- When a model refuses, the dispatcher sidelines that worker for five seconds and retries.

Elastic does not list a Cairn-specific user-agent string; detection relies on behavioural
signals (reported: Elastic).


## 2. Operator infrastructure (identify specific campaigns)

### CL-STA-1238 (Unit 42)

| Type | Value | Role | Source | Standing |
|---|---|---|---|---|
| IPv4 | `154.44.31[.]4` | Cairn hosting server (HK, AS979, NetLab Global) | Unit 42 | reported (read in full) |
| IPv4 | `82.29.129[.]54` | Staging server and attack egress (US, AS142036, Hosteons) | Unit 42 | reported (read in full) |

Three additional IPs listed by Spectrum Delta Research are **not confirmed** against
Unit 42: `204.194.55.189`, `204.194.54.240`, `94.177.131.113`.

### Amazon medical-imaging campaign

| Type | Value | Role | Source | Standing |
|---|---|---|---|---|
| IPv4 | `142[.]4.98.145` | Campaign infrastructure (2026-09-08 to 2026-09-10) | Amazon | reported (read in full) |
| IPv4 | `142[.]4.107.34` | Campaign infrastructure (2026-09-08 to 2026-09-10) | Amazon | reported (read in full) |

### Zscaler Power BI campaign

| Type | Value | Role | Source | Standing |
|---|---|---|---|---|
| IPv4 | `170.205.30[.]211` | Cairn server | Zscaler | reported (read in full) |
| IPv4 | `170.205.31[.]53` | SNOWLIGHT/VSHELL staging and C2 | Zscaler | reported (read in full) |
| Domain | `asdqwe.faoiai68[.]xyz` | SNOWLIGHT/VSHELL staging and C2 | Zscaler | reported (read in full) |
| SHA256 | `5cbd8c7c0e461950b4c5570f190abb92b957ed57b88a6ac7bbf2a2280f5b1a87` | SNOWLIGHT | Zscaler | reported (read in full) |
| SHA256 | `8d7ac70542daeb27de4dd74ab606ccae3365fe619fbec42924f6d7ba44f50363` | VSHELL | Zscaler | reported (read in full) |

### NorForge AIA0001 / AIA0002

| Type | Value | Role | Source | Standing |
|---|---|---|---|---|
| String | `claudecode_deepseek-v4.1-flash` | AIA0001 worker name | NorForge (via CSA) | reported |
| String | `pi_openrouter_deepseek` | AIA0002 worker name | NorForge (via CSA) | reported |
| IPv4 | `199.247.25.25` | AIA0002 staging | NorForge (not read) | not confirmed |
| IPv4 | `199.247.27.2` | AIA0002 staging | NorForge (not read) | not confirmed |
| ASN | `AS56594` | AIA0001 hosting | NorForge (not read) | not confirmed |
| ASN | `AS20473` | AIA0002 hosting | NorForge (not read) | not confirmed |
| ASN | `AS200019` | AIA0003 hosting | NorForge (not read) | not confirmed |

### JPCERT/CC Case E

| Type | Value | Observation dates (JST) | Source | Standing |
|---|---|---|---|---|
| IPv4 | `31.59.92[.]155` | 10/4–10/20 | JPCERT/CC | reported (read in full) |
| IPv4 | `31.56.206[.]187` | 9/27–10/20 | JPCERT/CC | reported (read in full) |
| IPv4 | `38.244.50[.]120` | (not specified) | JPCERT/CC | reported (read in full) |
| IPv4 | `46.8.227[.]73` | 9/27–10/19 | JPCERT/CC | reported (read in full) |
| IPv4 | `64.44.24[.]195` | 10/15– | JPCERT/CC | reported (read in full) |
| IPv4 | `94.183.184[.]98` | 10/13–10/19 | JPCERT/CC | reported (read in full) |
| IPv4 | `94.183.184[.]254` | 10/3–10/20 | JPCERT/CC | reported (read in full) |
| IPv4 | `95.182.99[.]112` | 10/4–10/19 | JPCERT/CC | reported (read in full) |
| IPv4 | `176.65.144[.]71` | 9/23–10/17 | JPCERT/CC | reported (read in full) |

JPCERT/CC notes these addresses may also be in legitimate use and that Tor exit nodes
and residential proxies are also used.

### Gambit retail campaign

| Type | Value | Role | Source | Standing |
|---|---|---|---|---|
| IPv4 | `155.254.22.215` | Staging, AI console | Gambit Security (via CSA) | reported |
| IPv4 | `209.126.4.170` | DNS exfil, mail, HTTP | Gambit Security (via CSA) | reported |
| IPv4 | `213.21.239.62` | C2 | Gambit Security (via CSA) | reported |
| IPv4 | `172.245.224.188` | C2 | Gambit Security (via CSA) | reported |
| IPv4 | `172.245.89.137` | Skimmer host | Gambit Security (via CSA) | reported |
| Domain | `medbooksource.com` | Console, DNS exfil | Gambit Security (via CSA) | reported |
| Domain | `traffic-analyzer.net` | C2 | Gambit Security (via CSA) | reported |
| Domain | `b8t.shop` | Skimmer host | Gambit Security (via CSA) | reported |
| Domain | `cdn.netlfjs.com` | Skimmer host | Gambit Security (via CSA) | reported |
| Domain | `x1opay.co` | Skimmer host | Gambit Security (via CSA) | reported |
| Domain | `static-js.com` | Skimmer host | Gambit Security (via CSA) | reported |
| Domain | `cdn.js-static.com` | Skimmer host | Gambit Security (via CSA) | reported |
| Domain | `js-static.com` | Skimmer host | Gambit Security (via CSA) | reported |
| Domain | `jsnetlify.com` | Skimmer host | Gambit Security (via CSA) | reported |
| Domain | `netlifyjs.com` | Skimmer host | Gambit Security (via CSA) | reported |
| Domain | `newssjs.com` | Skimmer host | Gambit Security (via CSA) | reported |
| URL | `https://b8t.shop/js/sby.js` | Skimmer script | Gambit Security (via CSA) | reported |
| URL | `https://cdn.netlfjs.com/js/cts.js` | Skimmer script | Gambit Security (via CSA) | reported |
| URL | `https://cdn.netlfjs.com/js/vla.js` | Skimmer script | Gambit Security (via CSA) | reported |
| URL | `https://x1opay.co/js/eut.js` | Skimmer script | Gambit Security (via CSA) | reported |
| URL | `https://x1opay.co/js/l.js` | Skimmer script | Gambit Security (via CSA) | reported |
| URL | `https://static-js.com/js/bmws.js` | Skimmer script | Gambit Security (via CSA) | reported |
| URL | `https://static-js.com/js/nrt.js` | Skimmer script | Gambit Security (via CSA) | reported |
| URL | `https://cdn.js-static.com/js/tgo.js` | Skimmer script | Gambit Security (via CSA) | reported |
| URL | `https://cdn.js-static.com/js/pps.js` | Skimmer script | Gambit Security (via CSA) | reported |
| String | `new Function(atob(` | Skimmer loader appended to JS files | Gambit Security (via CSA) | reported |
| String | `ZQ` | Prefix of staging tables in Magento DB | Gambit Security (via CSA) | reported |
| File name | `confirm.php` | Web shell (AIA0002) | NorForge (via CSA) | reported |
| File name | `confirmation.php` | Web shell (Gambit) | Gambit Security (via CSA) | reported |

### Scutum WAF (unattributed, possibly Cairn-linked)

| Type | Value | Source | Standing |
|---|---|---|---|
| IPv4 | `38.54.56.121` | Scutum WAF Tech Blog (not read) | not confirmed as Cairn |
| IPv4 | `185.196.220.130` | Scutum WAF Tech Blog (not read) | not confirmed as Cairn |
| IPv4 | `192.236.229.229` | Scutum WAF Tech Blog (not read) | not confirmed as Cairn |


## 3. Commands and artefact patterns

### Exploitation artefacts

| Artefact | Pattern | Campaign | Source | Standing |
|---|---|---|---|---|
| Medical-imaging path traversal | Upload endpoint with traversal in the filename parameter (Amazon); `PUT /datastore/image?image=../../<path>` (secondary CVE sources) | Amazon | Amazon (read in full) for general shape; Safe Security, ZeroPath for specific endpoint name | reported (Amazon); secondary for endpoint name |
| Medical-imaging label traversal | `PUT /datastore/label` with traversal in `label` tag | — | Secondary CVE advisories only | not confirmed in Amazon report |
| Medical-imaging reverse shell | Written to `sitecustomize.py`; triggered via training API endpoint to spawn new Python process | Amazon | Amazon (read in full) | reported (Amazon) |
| ASP.NET ViewState forging | POST with large `__VIEWSTATE` to Power BI Report Server pages | Zscaler | Zscaler (read in full) | reported (Zscaler) |
| DLL sideloading package | `javaw.exe` + malicious `jli.dll` + payload `carpad.log` | Zscaler | Zscaler (read in full) | reported (Zscaler) |
| PHP upload shell | `move_uploaded_file` in a new PHP file in web root or dot-directory; polyglot files combining image signature with PHP code | AIA0001 / NorForge | NorForge (not read); CSA confirms polyglot technique | reported (via CSA) |
| Skimmer injection | `<script src="https://<skimmer-domain>/js/<name>.js">` appended to checkout pages | Gambit | Gambit Security (via CSA) | reported |
| Skimmer loader | `new Function(atob(` appended to legitimate JS files with timestamps restored | Gambit | Gambit Security (via CSA) | reported |
| SNOWLIGHT deployment | `curl` command to download and execute a Bash script on compromised host | Zscaler | Zscaler (read in full) | reported (Zscaler) |
| Postgres code execution | `COPY ... TO PROGRAM` via Supabase Studio API as `supabase_admin` | Zscaler | Zscaler (read in full) | reported (Zscaler) |
| Semiconductor file read | Unauthenticated arbitrary file read; exfiltrated application binaries; decompiled to find unvalidated file-upload route | Zscaler | Zscaler (read in full) | reported (Zscaler) |

### Post-exploitation tools

| Tool | Hash | Campaign | Source | Standing |
|---|---|---|---|---|
| SNOWLIGHT | `5cbd8c7c0e461950b4c5570f190abb92b957ed57b88a6ac7bbf2a2280f5b1a87` | Zscaler Power BI | Zscaler (read in full) | reported (Zscaler) |
| VSHELL | `8d7ac70542daeb27de4dd74ab606ccae3365fe619fbec42924f6d7ba44f50363` | Zscaler Power BI | Zscaler (read in full) | reported (Zscaler) |
| Shellcode Loader Pro Generator v1.9.1 | (hash not published) | Zscaler Power BI | Zscaler (read in full) | reported (Zscaler) |
| Modified Mimikatz | (hash not published; iteratively modified with AI to evade Defender) | Zscaler Power BI | Zscaler (read in full) | reported (Zscaler) |
| Poseidon RAT | (hash not published) | Hijacked panels | Orca Router (not read) | not confirmed |


## 4. Vulnerabilities exploited

| CVE | Product | Type | Used by | Source | Standing |
|---|---|---|---|---|---|
| CVE-2026-133968 | MONAI Label <=0.8.5 | Unauthenticated path traversal to RCE | Amazon campaign | Amazon (names vulnerability, not CVE); secondary sources (Safe Security, ZeroPath, Corgea) name CVE; CISA KEV | reported (Amazon for the flaw); secondary for CVE identifier |
| (no CVE assigned) | Power BI Report Server | Machine-key disclosure leading to `__VIEWSTATE` deserialisation | Zscaler campaign | Zscaler (read in full) | reported (Zscaler) |
| CVE-2026-53787 | Amasty Order Attributes | Unauthenticated file upload | Operation CAIRN (single-source) | Researcher "Megatron" (not read) | not confirmed |
| CVE-2026-44277 | FortiAuthenticator | Pre-auth flaw | Operation CAIRN (single-source) | Researcher "Megatron" (not read) | not confirmed |
| CVE-2026-75650 | Magento (StyleSmuggler) | Report poisoning to code execution | AIA0001 (proof-of-concept lab found on panel) | CSA citing NorForge | reported (via CSA) |


## 5. What slopMop reads and does not read

Checked against the data tables and parsers in the slopMop repository at
`internal/`.

### What slopMop reads that the Cairn incidents produce

| Observed artefact | slopMop coverage | File checked |
|---|---|---|
| `nmap` command lines | `tactics.json` lists `nmap` under Network Service Discovery (T1046) | `internal/tactic/tactics.json` |
| `curl` command lines | `tactics.json` lists `curl` under Discovery and Reconnaissance | `internal/tactic/tactics.json` |
| `wget` command lines | `tactics.json` lists `wget` under Discovery | `internal/tactic/tactics.json` |
| `hydra` command lines | `tactics.json` lists `hydra` under T1110 Brute Force | `internal/tactic/tactics.json` |
| `nikto`, `gobuster`, `ffuf`, `dirb`, `wfuzz`, `nuclei`, `httpx` | `tactics.json` lists all under Reconnaissance | `internal/tactic/tactics.json` |
| `sqlmap` | `tactics.json` lists `sqlmap` under Exploitation | `internal/tactic/tactics.json` |
| `mimikatz` | `tools.json` lists mimikatz (S0002) with its signing addresses | `internal/tooling/tools.json` |
| Nmap (tool by address) | `tools.json` lists Nmap with its signing addresses | `internal/tooling/tools.json` |
| `crontab` commands | `activities.json` has a `ScheduledJobCreation` activity with patterns for `crontab -e`, writing to `/etc/cron.*`, `/var/spool/cron/` (T1053.003) | `internal/activity/activities.json` |
| `authorized_keys` writes | `activities.json` has an `SshKeyPersistence` activity (T1098.004) | `internal/activity/activities.json` |
| Scheduled-task creation (Windows) | `activities.json` has `ScheduledTaskCreation` | `internal/activity/activities.json` |
| Service creation | `activities.json` has `ServiceCreation` | `internal/activity/activities.json` |
| File upload commands (`curl -T`, `bitsadmin /upload`) | `activities.json` has `FileUpload` | `internal/activity/activities.json` |
| `shutil.make_archive` calls | `activities.json` matches the pattern (archiving activity) | `internal/activity/activities.json` |
| `nc`, `ncat`, `netcat`, `socat` commands | `tactics.json` lists these under LateralMovement | `internal/tactic/tactics.json` |
| JSON, XML, HTML structured outputs | `formats.json` reads `.json`, `.jsonl`, `.ndjson`, `.xml`, `.html`, `.htm` | `internal/structured/formats.json` |
| Base64-encoded payloads | `internal/parse/decode.go` reads base64 | `internal/parse/decode.go` |
| IP addresses, URLs, domains, hashes, CVEs | `indicators.json` extracts these types | `internal/indicator/indicators.json` |
| Cloud API calls (Kubernetes, Okta, SharePoint, Slack, etc.) | `activities.json` has patterns for many cloud-service API endpoints | `internal/activity/activities.json` |
| EDR process-event JSON | `formats.json` reads JSON generically; `command_fields` includes `processcommandline`, `parentcommandline`, `initiatingprocesscommandline` | `internal/structured/formats.json` |
| Linux auditd logs | `internal/parse/audit.go` reads audit logs of Linux and system-call traces | `internal/parse/audit.go` |

### What slopMop does not read that the Cairn incidents produce

| Observed artefact | Gap | File checked |
|---|---|---|
| Medical-imaging path-traversal requests (`PUT /datastore/image`) | `activities.json` holds no pattern for MONAI Label API endpoints or datastore path traversal | `internal/activity/activities.json` |
| ASP.NET `__VIEWSTATE` deserialisation payloads | `activities.json` holds no pattern for `__VIEWSTATE` deserialisation or machine-key abuse | `internal/activity/activities.json` |
| Power BI Report Server exploitation | `activities.json` holds no Power BI-specific patterns | `internal/activity/activities.json` |
| PHP web shells (`move_uploaded_file`, `confirm.php`, `confirmation.php`) | `activities.json` holds no pattern for `move_uploaded_file` or PHP web-shell indicators | `internal/activity/activities.json` |
| JavaScript card-skimmer injection (`new Function(atob(`) | `activities.json` holds no pattern for JavaScript skimmer loaders | `internal/activity/activities.json` |
| Cairn-specific container names (`cairn-dispatch-*`) | No table or pattern references Cairn container names | All data tables |
| Cairn-specific file paths (`/tmp/cairn-prompts/`, `/tmp/cairn-pi/`) | No table or pattern references these paths | All data tables |
| Cairn API fingerprint (`Fact-graph based collaborative exploration protocol`) | No table or pattern references this string | All data tables |
| Cairn user agents (version numbers consistent with pinned tools, but exact strings from ThreatDefence) | No table reads user-agent strings | All data tables |
| SNOWLIGHT, VSHELL, Shellcode Loader Pro, Poseidon RAT | `tools.json` holds no entry for these tools | `internal/tooling/tools.json` |
| Magento database staging tables (prefix `ZQ`) | `activities.json` holds no pattern for database table creation | `internal/activity/activities.json` |
| Skimmer domains and URLs (`b8t.shop`, `cdn.netlfjs.com`, etc.) | These are operator infrastructure, not framework indicators; `indicators.json` extracts domains and URLs generically, so they appear as indicators but are not attributed to Cairn | `internal/indicator/indicators.json` |
| FortiAuthenticator exploitation (CVE-2026-44277) | `activities.json` holds no FortiAuthenticator patterns | `internal/activity/activities.json` |
| Amasty Order Attributes file upload (CVE-2026-53787) | `activities.json` holds no Amasty-specific patterns | `internal/activity/activities.json` |
| IIS W3C log format | `formats.json` reads JSON, XML and HTML; it does not read IIS W3C logs | `internal/structured/formats.json` |
| Apache/nginx combined log format | `formats.json` does not read access-log formats | `internal/structured/formats.json` |
| Sysmon event logs (EVTX) | `formats.json` does not read Sysmon/EVTX | `internal/structured/formats.json` |
| DLL sideloading (`javaw.exe` + `jli.dll` + `carpad.log`) | `activities.json` holds no specific DLL-sideloading patterns for this tooling | `internal/activity/activities.json` |
| `sitecustomize.py` as reverse-shell target | `activities.json` holds no pattern for writes to `sitecustomize.py` | `internal/activity/activities.json` |
| Postgres `COPY ... TO PROGRAM` | `activities.json` holds no pattern for Postgres code execution via COPY | `internal/activity/activities.json` |
| Supabase Studio API abuse | `activities.json` holds no Supabase-specific patterns | `internal/activity/activities.json` |

**Summary of the gap.** slopMop reads scripts, outputs and structured JSON/XML/HTML. It
recognises many of the commands the Cairn incidents use (nmap, curl, hydra, mimikatz,
crontab, etc.) and extracts network indicators (IPs, domains, URLs, hashes, CVEs). The
main gaps are:

1. **Web-application exploitation artefacts** — MONAI Label path traversal, `__VIEWSTATE`
   deserialisation, PHP web shells, JavaScript skimmer loaders, `sitecustomize.py`
   writes, Postgres `COPY ... TO PROGRAM`. These appear in web-server access logs and
   application logs, neither of which `formats.json` reads as a structured format.
2. **Cairn-specific markers** — container names, file paths, API fingerprints and user
   agents that identify the framework. No slopMop table references Cairn.
3. **Post-exploitation malware** — SNOWLIGHT, VSHELL, Shellcode Loader Pro, Poseidon RAT
   are not in `tools.json`. Hashes are now published for SNOWLIGHT and VSHELL (from
   Zscaler).
4. **IIS and web-server log formats** — `formats.json` does not parse IIS W3C or
   Apache/nginx combined logs, which carry the HTTP requests that constitute the initial
   access in most Cairn campaigns.
5. **DLL sideloading artefacts** — the `javaw.exe` + `jli.dll` + `carpad.log` package
   from the Zscaler campaign.


## Not confirmed

| Claim | Reason |
|---|---|
| User-agent strings (`Claude-User (claude-code/2.1.98; ...)`, `codex_exec/0.118.0`, `pi/0.73.0`) | Version numbers match the pinned packages in the Dockerfile, but the exact user-agent format is from ThreatDefence, not verified against each tool's source code |
| Scutum WAF IPs (`38.54.56.121`, `185.196.220.130`, `192.236.229.229`) | Scutum WAF Tech Blog not read; attribution to Cairn not confirmed |
| NorForge AIA0002 staging IPs (`199.247.25.25`, `199.247.27.2`) | NorForge host not reachable |
| NorForge ASN attributions (AS56594, AS20473, AS200019) | NorForge host not reachable |
| Spectrum Delta IPs (`204.194.55.189`, `204.194.54.240`, `94.177.131.113`) attributed to CL-STA-1238 | Not present in the Unit 42 report |


## Sources

| # | Publisher | Date | URL | Read in full |
|---|---|---|---|---|
| 1 | ThreatDefence | ongoing | <https://github.com/ThreatDefence/agentic-attack-detections/blob/main/iocs/indicators.csv> | partially (community IOC list) |
| 2 | Unit 42 | 2026-11-12 | <https://unit42.paloaltonetworks.com/cairn-framework-ai-autonomous-attacks/> | yes |
| 3 | Amazon Threat Intelligence | 2026-11-20 | <https://aws.amazon.com/blogs/security/chinese-nexus-actors-cairn-ai-agents-found-a-zero-day-on-their-own/> | yes |
| 4 | Zscaler ThreatLabz | 2026-12-09 | <https://www.zscaler.com/blogs/security-research/china-nexus-threat-actor-weaponizes-cairn-large-scale-ai-assisted-attack> | yes |
| 5 | NorForge | 2026-10-19 | (host not reachable) | no |
| 6 | Gambit Security | 2026-09-22 | (host not reachable) | no |
| 7 | JPCERT/CC | 2026-10-23 | <https://www.jpcert.or.jp/at/2026/at260030.html> | yes (Japanese) |
| 8 | GTIG / Mandiant | 2026-10-30 | <https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks> | yes |
| 9 | Elastic Security Labs | 2026-11-13 | <https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex> | yes |
| 10 | Cloud Security Alliance | 2026-10-21 | <https://labs.cloudsecurityalliance.org/research/csa-research-note-cairn-autonomous-agent-web-intrusions-2026/> | yes |
| 11 | Cairn repository | commit 8e7e0ea | `https://github.com/oritera/Cairn` | read in source |
| 12 | Safe Security | — | <https://safe.security/resources/blog/cve-2026-133968-unauthenticated-path-traversal-to-code-execution-in-monai-label/> | secondary (CVE detail) |
| 13 | ZeroPath | — | <https://zeropath.com/blog/cve-2026-133968-monai-label-path-traversal-rce> | secondary (CVE detail) |
| 14 | Corgea | — | <https://corgea.com/research/cve-2026-133968-monai-label-datastore-path-traversal-cairn-zero-day-november-2026> | secondary (CVE detail) |
| 15 | Cisco Talos (name clash) | 2026-09-22 | (via Help Net Security) | different tool |
| 16 | Spectrum Delta Research | — | <https://www.spectrum.security/threats/cairn-ai-pentest-framework-intrusions> | secondary (not read) |
| 17 | Scutum WAF Tech Blog | — | (via ThreatDefence) | secondary (not read) |
