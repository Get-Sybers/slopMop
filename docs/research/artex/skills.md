# ARTEX skills across the four checkouts

Read from four checkouts as data (nothing run). Each section covers one skill: its goal,
the technique it teaches, the tools and commands it prescribes (quoted with path and line),
and what running those against or on a target leaves there.

---

## BaaRai/ARTEX (e9d4217) — 16 skills

### ai-app-security

**Goal**: Offensive testing of AI-enabled web applications — LLM chat/assistant endpoints,
RAG knowledge bases, agentic tool-use workflows, MCP servers.

**Technique**: OWASP LLM Top 10, indirect prompt injection, cross-tenant RAG leakage,
tool abuse, OOB exfiltration verification. The skill teaches a gate on external code
fetching and a SHA-256 blocklist for known malicious packages.

**Prescribed commands**: The skill references curl and browser-based testing but prescribes
no fixed command lines; payloads are model-generated per the OWASP LLM Top 10 categories.

**What is left on the target**: HTTP requests to LLM/RAG endpoints with adversarial
prompts in request bodies; responses containing leaked data or tool-use artifacts.

### android-surface

**Goal**: Offline APK static surface extraction.

**Technique**: Extract the static attack surface from an Android APK without running it.
Uses `artex-android-surface` (a Go binary built in `Dockerfile.worker:49`,
`cmd/artex-android-surface/`).

**Prescribed commands**: `artex-android-surface <apk>` (read in source:
`Dockerfile.worker:49`, `cmd/artex-android-surface/`).

**What is left on the target**: Nothing — offline analysis of an APK file, no network
contact with a device.

### api-recon

**Goal**: Discover API endpoints and parameters of a target web application.

**Technique**: Wordlist-driven fuzzing and manual endpoint exploration. Ships a curated
wordlist at `skills/api-recon/wordlists/api.txt` (also copied to `/opt/wordlists/api.txt`
in the worker image).

**Prescribed commands**: The skill prescribes Python-based harvest and spider scripts
(`scripts/harvest_static.py`, `scripts/spider_mpa.py`, `scripts/runtime_harvest.js`),
not ffuf directly. The wordlist at `skills/api-recon/wordlists/api.txt` is copied to
`/opt/wordlists/api.txt` in the Docker image (`Dockerfile.worker:144`) and referenced
in the worker prompt (`agent/worker.go:301`) for route discovery completeness. The skill
itself does not name ffuf (read in source: `skills/api-recon/SKILL.md`,
`skills/api-recon/reference.md`, BaaRai — neither mentions ffuf).

**What is left on the target**: HTTP requests from the harvest and spider scripts; if
the model uses ffuf with the bundled wordlist, one request per wordlist entry with ffuf
default UA `Fuzz Faster U Fool v2.3.0` (unless overridden by noise profile).

### api-security

**Goal**: API security testing — authentication, authorisation, rate limiting, injection.

**Technique**: OWASP API Security Top 10 testing methodology.

**Prescribed commands**: curl and httpx for probing; model-generated payloads.

**What is left on the target**: HTTP requests testing API endpoints with varied
authentication tokens, missing/forged headers, injection payloads.

### bbot-recon

**Goal**: Import and analyse bbot scan results.

**Technique**: Ingest bbot output into the ARTEX asset graph via `bbot_ingest` tool
(`agent/bbot_ingest_tool.go`).

**Prescribed commands**: The skill drives the `bbot_ingest` tool, not direct bbot
execution. Bbot itself runs externally.

**What is left on the target**: Whatever bbot left during its scan (HTTP requests, DNS
queries with bbot's default UA).

### codeaudit

**Goal**: Source code audit for security vulnerabilities.

**Technique**: Static analysis of application source code for injection, authentication,
crypto, and logic flaws.

**Prescribed commands**: Code review with file tools; no external scanning tools.

**What is left on the target**: Nothing — offline source analysis.

### edr-bypass-re

**Goal**: Reverse engineering EDR/security product bypass techniques.

**Technique**: Analysis of EDR hooking, detection patterns, and evasion methods.

**Prescribed commands**: Ghidra analysis tools; no target interaction.

**What is left on the target**: Nothing — offline analysis.

### finding-evidence

**Goal**: Record, verify, and bind evidence for vulnerability findings.

**Technique**: Structured evidence chain — `record_fact`, `report_finding`,
`bind_finding_traffic`, `update_finding_report`, `prove_goal`. Requires verbatim evidence
quotes from recorded traffic (read in source: `skills/finding-evidence/SKILL.md:1-80`,
BaaRai).

**Prescribed commands**: Tool calls only (`traffic_search`, `traffic_get`, `traffic_blob`,
`bind_finding_traffic`, `update_finding_report`).

**What is left on the target**: Nothing — operates on ARTEX's own traffic store.

### ghidra

**Goal**: Binary reverse engineering with Ghidra.

**Technique**: Ghidra headless analysis via `artex-ghidra` tools
(`agent/tools_ghidra.go`). Docker image `Dockerfile.ghidra` runs Ghidra in a container.

**Prescribed commands**: `analyzeHeadless <project> <name> -import <binary> -scriptPath
<path> -postScript <script>` (read in source: `agent/tools_ghidra.go`).

**What is left on the target**: Nothing — offline binary analysis.

### gsc-sast

**Goal**: Static application security testing using language-aware grep/semgrep patterns.

**Technique**: Pattern-based source code scanning.

**Prescribed commands**: grep/semgrep commands over source files.

**What is left on the target**: Nothing — offline analysis.

### nuclei-scan

**Goal**: Automated vulnerability scanning with Nuclei templates.

**Technique**: Template-based vulnerability detection and verification.

**Prescribed commands**: The skill prescribes several recipes, the safe baseline being
`nuclei -l targets.txt -severity critical,high,medium -etags dos,intrusive,fts,brute-force
-rl 50` with a common tail `-jsonl -o nuclei-out/<pass>.jsonl -duc -ni -nc -stats` (read
in source: `skills/nuclei-scan/SKILL.md`, BaaRai). Nuclei v3.11.1 is pinned at
`/usr/local/bin/nuclei` with baked templates at `/opt/nuclei-templates` and
`-duc` (disable update check) on every run.

**What is left on the target**: HTTP requests per template; nuclei picks a random real
browser user agent from the `projectdiscovery/useragent` package (**read in source**:
`projectdiscovery/nuclei`, `pkg/protocols/http/build_request.go:576`, main branch).
WAF/IDS may flag template-specific payloads.

### patch-diff

**Goal**: Analyse patch diffs to identify security-relevant changes.

**Technique**: Compare pre-patch and post-patch code to find vulnerability details.

**Prescribed commands**: `git diff` and file comparison tools.

**What is left on the target**: Nothing — offline analysis.

### playwright-cli

**Goal**: Browser automation for web testing.

**Technique**: Chromium-based browser interaction via Playwright.

**Prescribed commands**: `playwright-cli open`, `playwright-cli goto <url>`,
`playwright-cli click <ref>`, `playwright-cli snapshot`, `playwright-cli screenshot`
and other subcommands (read in source: `skills/playwright-cli/SKILL.md`, BaaRai). The
skill notes that `npx --no-install playwright cli` is an alternative when the global
`playwright-cli` binary is not available.

**What is left on the target**: HTTP requests from a Chromium browser instance; default
Playwright UA string identifying the browser version.

### rea

**Goal**: Runtime dynamic analysis of Android applications with Frida.

**Technique**: Frida instrumentation via REA (Runtime Exploration Agent) MCP server.
`Dockerfile.mcp-rea` runs a Node.js MCP server bridging Frida.

**Prescribed commands**: Frida hooks via the REA MCP interface; `frida -U -f <package>
-l <script>` (read in source: `Dockerfile.worker:78-97` installs frida and frida-tools
pinned to version 17.23.2).

**What is left on the target** (Android device): Frida agent injected into the target
process; Frida server running on the device; network traffic between Frida client and
server. After disconnection, the agent is unloaded from the process.

### scopesentry

**Goal**: Integration with ScopeSentry scanning platform.

**Technique**: MCP interface to manage ScopeSentry projects, tasks, templates, assets.

**Prescribed commands**: Tool calls via MCP; no direct target interaction.

**What is left on the target**: Whatever ScopeSentry's own scans leave.

### third-party-code-review

**Goal**: Security review of third-party code and dependencies.

**Technique**: Analyse third-party libraries and dependencies for known vulnerabilities
and malicious code.

**Prescribed commands**: Code review with file tools; dependency analysis.

**What is left on the target**: Nothing — offline analysis.

---

## panda0x123/artex-ymh (48adc7f) — 12 skills

Shares `api-recon`, `playwright-cli`, `scopesentry` with other forks. The distinctive
skills are the `chains-*` family:

### chains-web

**Goal**: Web vulnerability exploitation decision chains — SQLi, file upload,
deserialisation, SSRF, SSTI, XXE, command injection, logic/IDOR, authentication bypass,
CMS exploitation, WAF bypass, web-to-shell escalation.

**Technique**: Each `refs/*.md` file is a Q&A decision tree teaching the worker how to
diagnose, exploit, and pivot when blocked. The skill covers 13 vulnerability classes
with explicit bypass strategies.

**Prescribed commands** (quoted from `skills/chains-web/refs/`):
- SQLi: `current_user`, `is_srvrolemember('sysadmin')`, `secure_file_priv`, `INTO OUTFILE`,
  `xp_cmdshell`, `sp_configure`, UDF to plugin directory (`web-to-shell.md:6-11`)
- XXE: external entity with DNS/HTTP OOB callback, `php://filter/convert.base64-encode`,
  CDATA wrapping, local DTD reuse (`web-xxe.md:9,21-22,62`)
- WAF bypass: binary search to locate trigger token, inline comments `/**/`, `%09`/`%0a`/
  `%a0` as space replacements, double URL encoding `%25xx`, chunked transfer encoding
  (`web-waf-bypass.md:17-19,41-47`)
- File upload: `.php3/.phtml/.pht` suffix alternatives, `GIF89a` magic byte prepend,
  `.htaccess` upload to remap extensions, zip slip (`web-upload.md:26-32,67-76`)
- SSTI: `{{7*7}}` probe, `__class__.__mro__.__subclasses__()` chain for Jinja2,
  `attr()` filter bypass (`web-ssti.md:47-53`)
- Command injection: `${IFS}` as space bypass, backtick and `$()` wrappers, `\n` / `%0a`
  newline injection (`web-cmdi.md`)

**What is left on the target**: HTTP requests containing the payloads described above;
payloads in web server logs, WAF logs, database query logs; uploaded files on the server
filesystem; DNS callbacks to attacker-controlled domains for OOB verification.

### chains-priv

**Goal**: Privilege escalation and foothold stabilisation decision chains — Linux/Windows
privilege escalation, execution primitive grading, disable_functions bypass, container/cloud
escape, foothold reconnaissance, persistence.

**Technique**: Decision trees for post-exploitation enumeration and escalation.

**Prescribed commands** (quoted from `skills/chains-priv/refs/`):
- Linux enumeration: `id`, `sudo -l`, `uname -a`, `ss -tlnp`, `find / -perm -4000`
  (`priv-linux.md:18`)
- SUID/sudo exploitation: `sudo -l` output analysis, known GTFOBins abuse
  (`priv-linux.md:19`)
- disable_functions bypass: `LD_PRELOAD` via `mail()`, `FFI`, `proc_open`
  (`priv-disablefunc.md:11-12`)
- Container escape: mount namespace escape, cgroup exploitation, Kubernetes API abuse
  (`priv-container-cloud.md`)
- Foothold recon: `ip a`, `arp -a`, `cat /etc/hosts`, `env`, credential file search
  (`priv-foothold-recon.md:29-30`)

**What is left on the target**: Command execution traces (process creation events for
enumeration commands), file access events for sensitive files, modified SUID bits or
crontab entries if exploited.

### chains-ad

**Goal**: Active Directory domain penetration decision chains.

**Technique**: Internal network mapping, Kerberos attacks, delegation abuse, ADCS, DCSync.

**What is left on the target**: Kerberos ticket requests (4768/4769 events), DRSUAPI
replication traffic, LDAP queries, process creation for AD tools.

### chains-meta

**Goal**: Meta-decision chains for the planner — when stuck, how to pivot, when to give up.

**Technique**: Decision framework for the planner, not a target-facing technique.

**What is left on the target**: Nothing — planner-side reasoning.

### chains-pivot

**Goal**: Tunnel and internal network reachability decision chains.

**Technique**: SOCKS proxy selection, reverse tunnel construction, multi-layer pivoting.

**Prescribed commands**: `ssh -D`, chisel, ligolo selection based on connectivity.

**What is left on the target**: Tunnel processes, SSH sessions, network connections.

### chains-recon

**Goal**: Information gathering decision chains — asset mapping, fingerprinting, JS
endpoint extraction, leak hunting, OSINT.

**Technique**: Structured reconnaissance methodology.

### chains-app

**Goal**: Mobile/client application reverse engineering — APK reverse, packing bypass,
Frida hooking, protocol encryption recovery.

### chains-pwn

**Goal**: Binary exploitation decision chains — stack overflow, heap UAF, exploit chain
construction.

### chains-rev

**Goal**: Reverse engineering decision chains — static analysis, deobfuscation, dynamic
debugging, algorithm recovery.

---

## icebergn2026/artex-ld (f89a374) — 3 skills

Carries the base three skills: `api-recon`, `playwright-cli`, `scopesentry`.
No additional skills.

Distinctive feature: `trace_cleaner` agent (not a skill, an agent) and
`planner_domain_templates` / `worker_domain_templates` (read in source:
`agent/planner_domain_templates.go`, `agent/worker_domain_templates.go`), which provide
domain-specific prompt templates the planner and worker can select.

---

## bdg9412/artex-ko-plus (556495c) — 4 skills

### autonomous-diagnosis

**Goal**: Autonomous diagnosis of security issues.

**Technique**: Diagnostic reasoning chain for identifying and classifying security issues.

Shares `api-recon`, `playwright-cli`, `scopesentry` with other forks.

---

## Sources

| Source | Type | Commit/line |
|---|---|---|
| BaaRai/ARTEX `skills/*/SKILL.md` | read in source | e9d4217 |
| BaaRai/ARTEX `Dockerfile.worker` | read in source | e9d4217 |
| BaaRai/ARTEX `agent/tools_ghidra.go` | read in source | e9d4217 |
| panda0x123/artex-ymh `skills/chains-web/SKILL.md` | read in source | 48adc7f |
| panda0x123/artex-ymh `skills/chains-web/refs/*.md` | read in source | 48adc7f |
| panda0x123/artex-ymh `skills/chains-priv/SKILL.md` | read in source | 48adc7f |
| panda0x123/artex-ymh `skills/chains-priv/refs/*.md` | read in source | 48adc7f |
| icebergn2026/artex-ld `agent/trace_cleaner.go` | read in source | f89a374 |
| icebergn2026/artex-ld `agent/planner_domain_templates.go` | read in source | f89a374 |
| bdg9412/artex-ko-plus `skills/*/SKILL.md` | read in source | 556495c |
| BaaRai/ARTEX `skills/api-recon/reference.md` | read in source | e9d4217 |
| BaaRai/ARTEX `skills/nuclei-scan/SKILL.md` | read in source | e9d4217 |

## Not confirmed

- The `edr-bypass-re` skill's specific Ghidra analysis techniques are described at
  the level of "analysis of EDR hooking and detection patterns"; the full content of
  its SKILL.md was read but technique details are not expanded per the brief's
  instruction.
- The `chains-ad`, `chains-pivot`, `chains-app`, `chains-pwn`, `chains-rev`,
  `chains-recon` and `chains-meta` skills are listed by name and goal from their
  SKILL.md files; their refs/ files carry detailed decision trees that are not
  expanded per the brief's instruction to keep chain skills at the level of technique
  classes and tools called.
