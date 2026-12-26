# Exaforce: ARTEX technical teardown and SILENT CLAIMANT

Findings from two Exaforce publications on ARTEX. `trace-back.md` is the document to open
first. The technical teardown (Bleon Proko, 26 November 2026) and the SILENT CLAIMANT
threat-actor report (Devesh Mittal, Ariful Huq, 19 November 2026) were both read in full. The teardown reads BaaRai/ARTEX
at commit 8e6acb0 on the main branch, cloned 19 November 2026; the four checkouts in this
repository (`BaaRai/ARTEX` at e9d4217, `panda0x123/artex-ymh` at 48adc7f,
`icebergn2026/artex-ld` at f89a374, `bdg9412/artex-ko-plus` at 556495c) are cross-referenced
below. The ThreatDefence network-inspection signals are from a separate source
(`threatdefence.com/article/artex-source-code-signals-deep-hunting`, not read; content supplied
by the slopMop owner).

---

## 1. Build and fork read

Exaforce notes that ARTEX was released on 8 October 2026, was immediately adopted by threat
actors, and the original repository was then made private (**reported**, Exaforce).

Exaforce read BaaRai/ARTEX at commit `8e6acb0`, which is earlier than the `e9d4217` commit in
this repository's checkout. The key difference is the `php2shell` skill, which Exaforce
describes and which the BaaRai `CHANGELOG.md` says was removed after that commit (read in
source: `CHANGELOG.md:182`, BaaRai e9d4217). The Exaforce commit carried 10 skills; the
e9d4217 checkout carries 16 (read in source: `skills/` directory listing, BaaRai e9d4217).
Exaforce lists the Go module path as `github.com/Autumn-27/artex` across forks (**reported**,
Exaforce).

---

## 2. Architecture and execution flow

Exaforce describes the same planner-and-worker loop documented in `framework.md`:

- An operator describes a goal in plain language; a goals agent produces goal nodes and
  constraints; a planner wakes on every graph change and issues intents (at most four per
  round); workers claim one intent each and complete it with real tools. The runtime is one
  planner loop, one sweeper that reopens intents whose claim lease expired, worker loops
  named `work#1` onward, and a deadline timer (**reported**, Exaforce; agrees with
  `framework.md` section 1).

- Three workers by default; this agrees with the Datadog report and with `framework.md`
  section 1.3 (**reported**, Exaforce; **reported**, Datadog).

- Multi-step attacks are kept as a to-do list across rounds and dispatched one step at a
  time (**reported**, Exaforce).

- A guard inspects every tool call before it runs: deny rules for destructive commands, an
  optional LLM judge and per-target approval gate, both off by default. An interception proxy
  records every HTTP request and response (**reported**, Exaforce; agrees with
  `framework.md` section 2.2).

- Workers write back three kinds of result: assets (new hosts, services, endpoints into the
  asset graph), facts (observations and conclusions into the exploration graph), and findings
  (confirmed vulnerabilities with evidence) (**reported**, Exaforce; agrees with
  `framework.md` section 1.4).

- The loop ends when each goal is proven or when budget or deadline runs out (**reported**,
  Exaforce).

The backend is one Go module, written in Go 1.26.10 (**reported**, Exaforce). Exaforce
lists the Go packages: `agent`, `cmd/artex`, `config`, `db`, `egress`, `enrich`,
`evidence`, `guard`, `intercept`, `llmpool`, `llmrec`, `mcphttp`, `notify`, `report`,
`server`, `sidequestion`, `traffic`. It notes:

- `llmpool`: failover and rotation across LLM profiles, with a circuit breaker for failing
  ones (**reported**, Exaforce).
- `llmrec`: records LLM requests, responses and token usage (**reported**, Exaforce).
- `evidence`: preserves the proof behind a finding independently of the disposable traffic
  index (**reported**, Exaforce).
- `sidequestion`: the `/btw` feature, answering a side question from a snapshot of a running
  agent's context (**reported**, Exaforce).
- `traffic/rewrite`: rules that modify requests and responses in flight (**reported**,
  Exaforce).

The `scripts` directory holds maintenance and support scripts. Exaforce names the
sub-folders: `benchmark` with ground-truth data for scoring runs, `poc/php2shell` as a lab
and proof of concept for that skill, `sql` for database scripts, and `submission_review`
with rules for checking findings before submission (**reported**, Exaforce).

The agent runtime is based on the norma SDK, also by Autumn-27 (**reported**, Exaforce; agrees
with `framework.md` section 2 and `tools.md` WebFetch section).

The Next.js frontend is in `src/app`, which has the login and setup pages, working pages
(chat, dashboard, tasks, assets, findings, traffic, workspace) and system pages (agents,
intercept approvals, LLM, logs, MCP, notifications, settings, skills, tools) (**reported**,
Exaforce).

Outside Go: the Next.js frontend is compiled into the binary with the `embedui` build tag; the
`extension` directory holds a Manifest V3 browser extension named "ARTEX Traffic Capture" with
`debugger` permission and `<all_urls>` host access that copies a tab's traffic into ARTEX
(**reported**, Exaforce; read in source: `extension/` directory, BaaRai e9d4217). The skills
directory is at `skills/` (**reported**, Exaforce).

---

## 3. Tools shipped in the Docker image

The Dockerfile is a multi-stage build (**reported**, Exaforce):

```text
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim AS web
FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS build
FROM --platform=$BUILDPLATFORM debian:bookworm-slim AS tools
FROM python:3.12-slim-bookworm
```

Exaforce lists the following tools installed in the Dockerfile with pinned versions and
checksum verification (**reported**, Exaforce):

```text
ARG NUCLEI_VERSION=v3.11.1
ARG NUCLEI_SHA256_AMD64=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
ARG NUCLEI_SHA256_ARM64=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07
ARG HTTPX_VERSION=v1.12.0
ARG HTTPX_SHA256_AMD64=9d8439e8b6c9aa7d1e2314817a392e00d5178da3af5652f7475f88868f418f76
ARG HTTPX_SHA256_ARM64=fd7b123c1dfbc3d69f19f524e4eebcd6ec06b9a6cbd56813c76f11645197331e
ARG SUBFINDER_VERSION=v2.17.0
ARG SUBFINDER_SHA256_AMD64=a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37
ARG SUBFINDER_SHA256_ARM64=24913d49dddc1d3a5e99a4a7580da5be980959b9415b96f52c4f7f4124392190
ARG KATANA_VERSION=v1.8.0
ARG KATANA_SHA256_AMD64=cb027ae99d0757061b70c07a15c7a80f62c5a535ab52c4a329f80c4b0a7309d2
ARG KATANA_SHA256_ARM64=80e269210727a855511ffac8dfb01297b2344742acec71a35e8ba4a67a90f0f2
ARG FFUF_VERSION=v2.3.0
ARG FFUF_SHA256_AMD64=b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb
ARG FFUF_SHA256_ARM64=e2d712615d53da797ee929006e41f2df5a7960a5353133db9c150ddaa22ae4e8
ARG DALFOX_VERSION=v3.2.4
ARG DALFOX_SHA256_AMD64=c11cfd2f8261973f0a2a2a1eba5a147ce77712a29acfa6343f9847fb8bb7eca2
ARG DALFOX_SHA256_ARM64=fd56b0b7da2d06868cd73b504f41d21314629feffcd5bdc97718db1c9dd2fa70
ARG SQLMAP_VERSION=1.9.9
ARG SQLMAP_COMMIT=cceda39208b5aad478de2c3f731df4239d9881f6
```

| Tool | Version | Purpose | Forks |
| --- | --- | --- | --- |
| nuclei | v3.11.1 | Template-based vulnerability scanning | BaaRai at 8e6acb0 and e9d4217 |
| httpx | v1.12.0 | HTTP probing and fingerprinting | BaaRai at 8e6acb0 and e9d4217 |
| subfinder | v2.17.0 | Subdomain enumeration | BaaRai at 8e6acb0 and e9d4217 |
| katana | v1.8.0 | Crawling | BaaRai at 8e6acb0 and e9d4217 |
| ffuf | v2.3.0 | Content and parameter fuzzing | BaaRai at 8e6acb0 and e9d4217 |
| dalfox | v3.2.4 | XSS scanning | BaaRai at 8e6acb0 and e9d4217 |
| sqlmap | 1.9.9 (commit `cceda39208`) | SQL injection | BaaRai at 8e6acb0 and e9d4217 |
| bbot | 3.0.2 | Recursive reconnaissance | BaaRai at 8e6acb0 and e9d4217 |
| Playwright MCP | 0.0.83 | Browser automation (MCP) | BaaRai at 8e6acb0 |
| Playwright CLI | 0.1.22 | Browser automation (CLI) | BaaRai at 8e6acb0 |
| Chromium | 1.64.1 | Browser automation | BaaRai at 8e6acb0 |

(**reported**, Exaforce)

Debian packages (**reported**, Exaforce; read in source: `Dockerfile`, BaaRai e9d4217):

```text
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates ripgrep curl wget vim git jq unzip xz-utils \
    dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
    && rm -rf /var/lib/apt/lists/*
```

The Docker Compose file deploys two services: `artex` and `postgres` (**reported**, Exaforce;
read in source: `docker-compose.yml`, BaaRai e9d4217).

The base images are `node:22-bookworm-slim`, `golang:1.26-bookworm`, `debian:bookworm-slim`
and `python:3.12-slim-bookworm` (**reported**, Exaforce).

The existing `tools.md` document lists nmap, ffuf, nuclei, httpx, subfinder, sqlmap, playwright
and bbot. It does not list katana or dalfox, both of which Exaforce confirms in the
Dockerfile.

**Checkpoint with the four checkouts:**

| Tool | BaaRai e9d4217 | panda0x123 48adc7f | icebergn2026 f89a374 | bdg9412 556495c |
| --- | --- | --- | --- | --- |
| katana in Dockerfile | present | absent | absent | present (Dockerfile.offensive-runner) |
| dalfox in Dockerfile | present | absent | absent | absent |

(read in source: `Dockerfile`, BaaRai e9d4217; `Dockerfile.offensive-runner`, bdg9412 556495c;
grepped the other two)

---

## 4. Skills

Exaforce lists 10 skills at commit 8e6acb0: `api-recon`, `api-security`, `bbot-recon`,
`codeaudit`, `edr-bypass-re`, `patch-diff`, `php2shell`, `playwright-cli`, `rea`,
`scopesentry`. The existing `skills.md` documents 16 skills at e9d4217 (the `php2shell` skill
was removed and six new skills were added between the two commits).

### Skills detail from Exaforce

**api-recon** ships a `scripts/` directory with custom scripts. Exaforce lists them and their
adjustable parameters:

- `harvest_static.py`: endpoint regex, webpack/Vite manifest parsing, micro-frontend
  `publicPath`, retries/concurrency (**reported**, Exaforce).
- `runtime_harvest.js`: neutralise field names and success values, stub matching rules, routes
  source, WS recording, `waitUntil` / `routeTimeout` / proxy (**reported**, Exaforce).
- `preload.js`: `loginPathRe`, L1 stubs, `neutralize.fields`, `apiPattern`, whether to enable
  L3, `recordDetail`, `observe.*`, `neutralizeVueRouter` (**reported**, Exaforce).
- `spider_mpa.py`: `--exclude` destructive links, cookie, depth/max, same-domain filtering
  (**reported**, Exaforce).
- `extract_route_map.py`: `routeMap` / `routeLink` regex, `KEY` naming pattern (**reported**,
  Exaforce).
- `build_perm_tree.py`: `userRouteAuth` parsing, `ROOTS` / `PREFIX_PARENT` hierarchy
  heuristics, stub outer field names; writes `permissions_tree.json`,
  `permissions_all_stub.json`, `role_permissions_stub.json`, `userRouteAuth.json`
  (**reported**, Exaforce).
- `config.json`: single entry point for all site-specific parameters (**reported**, Exaforce).

The `build_perm_tree.py` docstring and `build_tree` function (Exaforce quotes them verbatim):

```python
"""This script:
1. Locates userRouteAuth={MONITOR:{url:...},...} in js/
2. Resolves webpack alias refs (He=o.DASHBOARD) via route_map.json
3. Infers hierarchy from code prefixes (MONITOR_ -> MONITOR)
4. Writes permissions_tree.json, permissions_all_stub.json,
   role_permissions_stub.json, userRouteAuth.json
5. Optionally patches config.json stubs (permissions/all + role_permissions)
"""
def build_tree(entries, roots, prefix_parent, extra_parent):
    children_of = {k: [] for k in entries}
    for code in entries:
        p = parent_of(code, roots, prefix_parent, extra_parent)
        if p:
            children_of.setdefault(p, []).append(code)
    def make_node(code):
        node = {
            'code': code,
            'position': 'top' if code in roots else 'left',
            'name': code,
        }
        kids = sorted(children_of.get(code, []))
        if kids:
            node['children'] = [make_node(c) for c in kids]
        return node
    tree = [make_node(r) for r in roots if r in entries or children_of.get(r)]
    orphans = [c for c in entries
               if parent_of(c, roots, prefix_parent, extra_parent) is None
               and c not in roots]
    for code in sorted(orphans):
        tree.append(make_node(code))
    return tree
```

(**reported**, Exaforce)

The `runtime_harvest.js` configuration code from the page (Exaforce quotes it verbatim):

```javascript
function loadCfg(p) {
  const c = JSON.parse(fs.readFileSync(p, 'utf8'));
  c.baseUrl || (() => { throw new Error("config.baseUrl required"); })();
  c.chromium = c.chromium || process.env.CHROMIUM || '/usr/bin/chromium';
  c.neutralize = c.neutralize || {
    fields: ['response_code', 'code', 'errno', 'ret', 'status'],
    success: 0,
    flags: { success: true }
  };
  c.forward = c.forward !== false;
  c.apiPattern = new RegExp(c.apiPattern || '/api/|/rest/|/service/|/graphql|/gateway/');
  c.loginUrlPattern = c.loginUrlPattern || '/login';
  c.routes = c.routes || ['/'];
  c.waitMs = c.waitMs || 1200;
  c.perRouteMs = c.perRouteMs || 900;
  c.headless = c.headless !== false;
  c.waitUntil = c.waitUntil || 'domcontentloaded';
  c.routeTimeout = c.routeTimeout || 12000;
  c.captureResponses = c.captureResponses !== false; // record response body samples (forward mode)
  c.recordWs = c.recordWs !== false;                 // record WebSocket frames + SSE endpoints
  c.respMax = c.respMax || 600;                      // truncation length for captured bodies
  c.proxy = c.proxy || process.env.HTTP_PROXY || process.env.HTTPS_PROXY || '';
  (c.stubs || []).forEach(s => s._re = new RegExp(s.match));
  return c;
}
```

(**reported**, Exaforce)

**api-security** tests the mapped API in ten phases: JWT and OAuth flaws, authorisation,
GraphQL, input validation and business logic. An access-control finding counts only once a
second account has confirmed it. Tools: `curl + jq`, `jwt_tool`, `ffuf`, `kiterunner`, `Burp
Autorize`, `AuthMatrix` (**reported**, Exaforce).

**bbot-recon** runs in three modes:

- Mode P (passive, zero-touch): seeds only (`-s`, no `-t`), sources: `crt`, `crt_db`,
  `certspotter`, `dnsdumpster`, `hackertarget`, `anubisdb`, `rapiddns`, `subdomaincenter`,
  `urlscan`, `myssl`, `wayback`, `asn`, `shodan_idb`, `ipneighbor`; email family: `dnscaa`,
  `dnstlsrpt`, `emailformat`, `pgp`, `skymem` (**reported**, Exaforce).
- Mode A (active-safe): adds `dnsresolve`, `dnscommonsrv`, `baddns`, `baddns_direct`,
  `baddns_zone`, `sslcert`, `robots`, `securitytxt`, `oauth`, `graphql_introspection`,
  `fingerprintx`, `reflected_parameters`, `retirejs`, `badsecrets`, `gowitness`,
  `iis_shortnames`, `filedownload`, `newsletters`, `hunt`, HTTP spider (**reported**,
  Exaforce).
- Loud/invasive (explicit permission only): `paramminer_getparams`, `paramminer_headers`,
  `paramminer_cookies`, `virtualhost`, `waf_bypass`, `bypass403`, `dnsbrute`,
  `dnsbrute_mutations`, `portscan`, `lightfuzz`, `nuclei`, `legba`, `medusa`, `host_header`,
  `url_manipulation`, `generic_ssrf` (**reported**, Exaforce).

**php2shell** turns an existing PHP file-inclusion flaw into code execution through
`session.upload_progress`. It ships vendored PoCs and a lab. This skill was removed from
BaaRai after commit 8e6acb0; it uses `ikow/php2shell-poc` (**reported**, Exaforce; read in
source: `CHANGELOG.md:182,617`, BaaRai e9d4217).

**edr-bypass-re** uses `zhaoxuya520/reverse-skill` as a playbook and enumerates EDR
services, then evaluates bypass techniques mapped per telemetry surface:

```text
Get-Service | Where-Object {$_.Name -match
  'CSAgent|SentinelAgent|elasticendpoint|esets|ekrn|MsMpEng|wdsvc|
   cyserver|sysmon|aswbidsagent'}
fltmc filters
```

Bypass techniques (**reported**, Exaforce):

- ntdll inline hooks: indirect syscall with dynamic SSN resolution
- ETW-TI provider: `EtwEventWrite` head patch
- AMSI (PowerShell, .NET): `AmsiScanBuffer` patch or HWBP redirection
- Kernel callbacks: call-stack spoofing via legitimate gadgets
- Sysmon ProcessCreate: PPID spoofing plus unbacked memory

Tools: `pe-sieve`, `SysWhispers3`, `API Monitor`, `WinDbg` plus `IDA` or `Ghidra`, `Sysmon`
(**reported**, Exaforce). Agrees with `skills.md` section on edr-bypass-re.

**patch-diff** uses `zhaoxuya520/reverse-skill` as a playbook to diff a patched and unpatched
build and infer the bug class (**reported**, Exaforce):

```text
patched build (after)        unpatched build (before)
│                            │
└──────── binary diff ───────┘
                │
function-level diff (matched / unmatched / changed)
                │
focus on functions with moderate match scores (0.5 to 0.95)
                │
read the new guards: bounds checks, locks, zeroing, refcounts
                │
infer the bug class: OOB, race, UAF, info leak, int overflow
                │
PoC on the unpatched build
                │
verify: unpatched crashes, patched runs clean → bug confirmed
```

**Skill guardrails** are written into the SKILL.md file. Exaforce quotes the hard gates
verbatim (**reported**, Exaforce):

```text
## Hard gates (read before running anything)
1. **Authorization**: targets and seeds must be inside the task's authorized scope.
   Third-party sources are queried about the target, not exploited.
2. **Program policy first**: read the program rules, then pick the mode.
   - Scanner ban, "no automated scanning", or a tight rate limit (<= 5 req/s):
     **Mode P only** (passive, zero-touch; the target is never contacted).
   - Active scanning allowed: Mode A is allowed; loud families still need the
     program to be explicit about aggressive scanning.
   - Loud/invasive families only under explicit permission, and prefer the
     dedicated single tools (ffuf, nmap, nuclei) when they exist, for rate control.
3. **Scope discipline**: pass in-scope targets with `-t`, add `-b` blacklist entries
   for anything excluded (logout/auth endpoints, specific subdomains).
   `--strict-scope` treats subdomains as out-of-scope unless listed.
   Events with scope_distance > 0 are intel only: never probe them.
4. **No API keys by default**: keyless modules only. If the task vault provides a key
   for a permitted source, pass it via `-c modules.<name>.api_key=...` and never echo it.
5. **Never** run the `kitchen-sink` preset on a live bounty target.
6. Module deps are preinstalled in the image, so every run passes `--no-deps`.
   If a module still complains about a dependency, record it as unavailable and
   continue without it: runtime pip does not work under egress allowlists.
```

---

## 5. MITRE ATT&CK mapping

Exaforce maps ARTEX techniques to ATT&CK:

| Tactic | Technique | ARTEX method | Visible to target | Source in repo |
| --- | --- | --- | --- | --- |
| Reconnaissance | T1596.003, T1596.005 | bbot passive modules | No | skills/bbot-recon |
| Reconnaissance | T1590.002 | subfinder, enrich pool DNS | At authoritative DNS only | enrich/enrich.go |
| Reconnaissance | T1595.001, T1046 | nmap | Yes | Dockerfile |
| Reconnaissance | T1595.002 | nuclei, dalfox, sqlmap | Yes | Dockerfile |
| Reconnaissance | T1595.003 | ffuf, bbot paramminer | Yes | Dockerfile, skills/bbot-recon |
| Reconnaissance | T1594, T1592.002 | httpx, katana, Playwright, bbot | Yes | skills/api-recon, skills/bbot-recon |
| Initial access | T1190 | Worker-built payloads | Yes | worker prompt, judge policy |
| Initial access | T1078 | Operator-supplied or agent-registered creds | Yes | agent/tools_creds.go, extension/ |
| Credential access | T1110 | Password testing "at a regular rate" is classed as "a normal technique of an authorized penetration test" by the judge (`intercept/closed_judge.go:40`, **read in source**, BaaRai e9d4217) | Yes | intercept/closed_judge.go |
| Credential access | T1552 | Agents search recorded responses for secrets | No | worker prompt |
| Execution | T1059 | Post-exploitation commands, php2shell chain | Yes | skills/php2shell |
| Defence evasion | T1055, T1620 | Implant delivery: process injection, reflective load | Yes | edr-bypass-re |
| Defence evasion | T1134.004 + T1055 | PPID spoofing plus unbacked memory | Yes | edr-bypass-re |
| Defence evasion | T1106 + T1562.001 | Indirect syscall, SysWhispers3 stubs | Yes | edr-bypass-re |
| Defence evasion | T1562.006 | EtwEventWrite head patch | Yes | edr-bypass-re |
| Defence evasion | T1562.001 | AmsiScanBuffer patch or HWBP | Yes | edr-bypass-re |
| Collection | T1119 | Recording proxy stores every response | No | traffic/traffic.go |
| C2 | T1090.002 | Optional global egress proxy | As a changed source address | README, settings |

(**reported**, Exaforce)

Exaforce notes that the edr-bypass-re skill needs a Windows lab VM and tools the image does not
include (**reported**, Exaforce).

---

## 6. Detection guide

### 6.1 Behavioural patterns (target-side, in combination)

Exaforce frames the tool as a threat actor rather than a tool with indicators: "ARTEX
should not be treated as a tool with indicators, but as a threat actor with a specific
framework built and a list of tools selected and executed by them" (**reported**, Exaforce).

Exaforce states: "No single request identifies ARTEX." It lists eight patterns that in
combination might. Each is against a generic log with source address, timestamp, method, path,
status, User-Agent, TLS fingerprint and session identifier (**reported**, Exaforce):

1. **Tool usage from more than one type.** One source presents three or more unrelated client
   families within a few hours: a crawler, a fuzzer, an injection tool and a headless browser.

2. **Fingerprint mismatch.** One Go TLS fingerprint carrying many different claimed clients is
   the proxy.

3. **Metronomic pacing.** Gaps between consecutive requests cluster near 500 ms, 200 ms or
   50 ms with at most 250 ms of jitter, and never burst above the profile's allowance of 4,
   10 or 40.

4. **Polite backoff.** After a 429 or 503, the source goes quiet for the `Retry-After` period
   and resumes at the same rate.

5. **Breadth without damage.** Injection, traversal, access-control and authentication tests
   against one application, with zero DELETE requests and no calls to paths containing
   `/delete`, `/remove`, `/clear` or `/purge`.

6. **Bounded object probing.** The same endpoint requested with the account's own identifier
   and then with no more than three others.

7. **Registration followed by tooling.** A new account is created, and within minutes its
   session is used by a non-browser client.

8. **Session handover.** A session cookie first seen from a real browser reappears with the Go
   TLS fingerprint and a tool's User-Agent (the browser extension's capture in use).

### 6.2 Indicators of Compromise (target-side and operator-side)

Exaforce lists these IOCs and their strength (**reported**, Exaforce):

| Indicator | Strength | Detail | Where seen |
| --- | --- | --- | --- |
| `User-Agent: artex-update-check` to `api.github.com` | Strong but rare | Only with `ARTEX_UPDATE_CHECK=1` | Outbound from operator host |
| Go TLS fingerprint paired with a UA claiming curl, python-requests, a scanner or browser | Medium | go-mitmproxy re-originates HTTPS from proxied tools (**inferred**, Exaforce, untested) | Target TLS logs |
| Scanner request rates of ~2, 5 or 20 rps per host | Weak to medium | The quiet, balanced and aggressive profiles; only when a profile is set | Target web server logs |
| First request to a newly discovered site: single GET, no custom UA, connection not reused | Weak | The enrich probe sets no UA and uses `DisableKeepAlives: true`; Go default is the expected value | Target web server logs |
| nmap timing matching `-T2 --max-rate 2 --max-retries 2`, `-T3 --max-rate 5 --max-retries 2` or `-T4 --max-rate 20 --max-retries 1` | Weak | Exact flags from `agent/noise_profile.go` | Target network/firewall logs |
| sqlmap with one thread and a fixed delay of 0.5, 0.2 or 0.05 seconds | Weak | `--delay` is 1 / profile rate, `--threads=1` | Target web server and DB logs |
| Stock scanner signatures | Weak | nuclei, httpx, katana, ffuf, dalfox, sqlmap, bbot, Playwright defaults | Target web server logs |

The nmap timing flags are confirmed at the source level. `agent/noise_profile.go` (read in
source: BaaRai e9d4217) renders the following flags per profile:

```go
// nmap: -T2 --max-rate 2 --max-retries 2  (quiet)
// nmap: -T3 --max-rate 5 --max-retries 2  (balanced)
// nmap: -T4 --max-rate 20 --max-retries 1 (aggressive)
// nuclei: -rate-limit N -c M
// httpx: -rl N -t M
// katana: -rl N -c M
// ffuf: -rate N -t M
// dalfox scan: --rate-limit N --workers M
// sqlmap: --delay=D --threads=1
```

(read in source: `agent/noise_profile.go:52-58`, BaaRai e9d4217)

The `artex-update-check` user agent is confirmed in source: `server/update_check.go:69` sets
`User-Agent: artex-update-check` and is opt-in only (`ARTEX_UPDATE_CHECK=1`; read in source:
`server/update_check.go:15-22`, BaaRai e9d4217). Present in BaaRai e9d4217 only; absent from
the other three checkouts.

### 6.3 Host indicators (operator host running ARTEX)

Exaforce lists these by strength (**reported**, Exaforce):

| Indicator | Strength | Where |
| --- | --- | --- |
| Child process environment with `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO`, `NODE_EXTRA_CA_CERTS` all pointing at `mitmproxy-ca-cert.pem`, plus `NODE_USE_ENV_PROXY=1` and `HTTP_PROXY` on port 8788 | Strong | Set by `proxyEnv` on every worker shell |
| A process named `artex` parenting bash and through it nuclei, sqlmap, ffuf, nmap, bbot or curl | Strong | Launched by `start.sh` |
| Paths: `data/traffic/_index/index.sqlite`, `data/traffic/_ca/`, `data/traffic/_blobs/sha256/`, `data/tasks/<n>/i<n>/`, `data/transcripts/`, `keys/jwt.key`, `keys/secret.key` | Strong | In Docker under `/app` |
| PostgreSQL database with tables `exploration_nodes`, `exploration_edges`, `exploration_anchors`, `intercept_rules`, `target_pins`, `llm_records` | Strong | Rule names begin `[built-in]` |
| Log lines prefixed `[planner]`, `[work ...]`, `[traffic]`, `[auth]`, `[config]`, and startup line `ARTEX <version> backend listening on` | Strong | stdout or `artex.log` with nohup |
| Browser extension "ARTEX Traffic Capture" with `debugger` permission | Strong | Operator workstation only |
| Listeners on TCP 8787 and 8788, loopback by default | Medium | — |
| bbot output under `data/tasks/<task id>/bbot` | Medium | The path the bbot skill tells agents to use |
| Docker image `artex:local` with `postgres:16-alpine` sidecar, volumes `data`, `keys`, `skills` | Medium | — |
| Outbound HTTPS to an LLM API from a host that also runs scanners | Medium | Absent when local Ollama is used |

The five CA environment variables are confirmed in source: `agent/worker.go:246` (`proxyEnv`
function) sets `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO`,
`NODE_EXTRA_CA_CERTS` and `NODE_USE_ENV_PROXY=1` (read in source: BaaRai e9d4217). The
`proxyEnv` function is present in all four checkouts (read in source: `agent/worker.go` in
each). The database tables `exploration_nodes`, `exploration_edges`, `exploration_anchors` are
confirmed in `db/schema.sql` in all four checkouts; `intercept_rules` is in `db/schema.sql`
in all four (read in source). `target_pins` is in `db/target_pins.go` in BaaRai e9d4217 only
(read in source). `llm_records` is defined in `db/migrations/0001_llm_records.sql` in BaaRai
e9d4217 (read in source), not in `db/schema.sql`.

### 6.4 ThreatDefence user-agent feed

Exaforce references ThreatDefence's `user_agents.txt` feed and lists the following user agents
associated with ARTEX (**reported**, Exaforce, citing ThreatDefence):

```text
ARTEX-worker/1.0
ArtEx/1.0
Mozilla/5.0 (ARTEX)
Mozilla/5.0 (Windows NT 10.0; Win64; x64) ARTeX-authorized-pentest
Mozilla/5.0 (X11; Linux x86_64) artex-verify/1.0
Mozilla/5.0 (compatible; ArtEx/1.0)
Mozilla/5.0 (compatible; ArtExVerify/1.0)
Mozilla/5.0 (spa-api-recon spider)
Mozilla/5.0 (spa-api-recon)
Mozilla/5.0 ARTeX
ReconProbe/1.0
antifox-enrich/1.0
antifox-selfupdate
artex-agent
artex-audit/1.0
artex-enrich/1.0
artex-i21861-canary
artex-judge-r121
artex-pentest/1.0
artex-readonly/1.0
artex-spawn/1
artex-update-check
artex-verify/1.0
azure-toolkit/1.0
norma/0.4
scopeweaver
```

This list includes user agents from multiple sources: code-compiled UAs (`artex-enrich/1.0`,
`norma/0.4`, `artex-update-check`), model-generated UAs (`artex-pentest/1.0`,
`artex-readonly/1.0` and others from Datadog; `artex-agent`, `artex-judge-r121` from Dragos),
fork-specific UAs (`antifox-enrich/1.0`, `antifox-selfupdate`, `scopeweaver`), and UAs
attributed to operators in reports (`azure-toolkit/1.0` from Microsoft).

New UAs not previously documented in `indicators.md`:

- `ArtEx/1.0` and `Mozilla/5.0 (compatible; ArtEx/1.0)`: capitalised variant (**reported**,
  Exaforce citing ThreatDefence).
- `Mozilla/5.0 (compatible; ArtExVerify/1.0)`: capitalised verify variant (**reported**,
  Exaforce citing ThreatDefence).
- `Mozilla/5.0 (spa-api-recon spider)` and `Mozilla/5.0 (spa-api-recon)`: model-generated UAs
  referencing the api-recon skill name (**reported**, Exaforce citing ThreatDefence).
- `antifox-enrich/1.0` and `antifox-selfupdate`: from an ARTEX fork or rebrand named AntiFox
  (**reported**, Exaforce citing ThreatDefence).
- `scopeweaver`: from the ScopeWeaver rebrand (**reported**, Exaforce citing ThreatDefence).

Exaforce also references ThreatDefence's `frameworks/artex` folder for Sigma and YARA rules,
and other IoC feeds (domains, IP addresses, URLs, hashes) (**reported**, Exaforce).

---

## 7. Network-level signals in model traffic (ThreatDefence)

ThreatDefence prints the following
(`https://threatdefence.com/article/artex-source-code-signals-deep-hunting`, read in full;
`threatdefence.md` in this folder holds the page and checks each signal in the source):

ARTEX calls whichever model provider the operator chooses. Where outbound model traffic is
inspected through an AI gateway, a TLS-inspecting proxy or a data-loss-prevention tool, its
requests carry fixed strings the console cannot edit away:

### Tool function names

`record_fact`, `insert_assets`, `save_task_credential`, `search_all_worker_traces`,
`graph_overview`, `add_intent`, `prove_goal` and `steer_work`, next to the `shell_open` and
`shell_send` interactive shell tools (**reported**, ThreatDefence).

These tool names are confirmed in the BaaRai/ARTEX source (**read in source**):

| Tool name | File | Forks |
| --- | --- | --- |
| `record_fact` | `agent/tools.go` | all 4 |
| `insert_assets` | `agent/tools_insert.go` | all 4 |
| `save_task_credential` | `agent/tools_creds.go` | BaaRai only (1 of 4) |
| `search_all_worker_traces` | `agent/tools.go` | all 4 |
| `graph_overview` | `agent/tools.go` | all 4 |
| `add_intent` | `agent/tools.go` | all 4 |
| `prove_goal` | `agent/tools.go` | all 4 |
| `steer_work` | `agent/tools.go` | all 4 |
| `shell_open` | `intercept/intercept.go` (BaaRai `:452`, `artex-ymh` `:146`, `artex-ld` `:196`, `artex-ko-plus` `:161`) | all 4 |
| `shell_send` | the same lines | all 4 |

### Data envelope

`[[ARTEX_DATA nonce=` followed by 32 hex characters, and the replacement string
`artex-data-marker-removed` (**reported**, ThreatDefence).

Confirmed in source: `agent/data_envelope.go:22-33` (BaaRai e9d4217) defines
`dataMarkerStem = "ARTEX_DATA"`, `dataOpenPrefix = "[[" + dataMarkerStem + " nonce="`,
`dataNonceBytes = 16` (producing 32 hex characters), and
`dataMarkerNeutraliser = strings.NewReplacer(dataMarkerStem, "artex-data-marker-removed")`
(**read in source**, BaaRai e9d4217). The `ARTEX_DATA` envelope is present in BaaRai e9d4217
only; absent from the other three checkouts.

### Tool output framing

`<<<UNTRUSTED_OUTPUT` with a nonce, and system prompt headings such as
`Untrusted data rule (code-owned):` (**reported**, ThreatDefence).

Confirmed in source: `agent/antipoll.go:47` defines the regex
`(?m)^<<<(?:END_)?UNTRUSTED_OUTPUT [^\r\n]+>>>>\r?\n?` (BaaRai e9d4217).
`agent/untrusted_prompt.go:32` contains the literal string
`Untrusted data rule (code-owned):` (**read in source**, BaaRai e9d4217). The
`UNTRUSTED_OUTPUT` framing is present in BaaRai e9d4217 only; absent from the other three
checkouts.

### Target account passwords

Target account passwords in clear text in the first message to each worker (**reported**,
ThreatDefence). This is confirmed by the `save_task_credential` tool accepting `password` as a
plain-text field (`agent/tools_creds.go:17-61`, BaaRai e9d4217) and by the worker's first user
message including task credentials from the graph overview
(`agent/data_envelope.go:143-154`, BaaRai e9d4217; `agent/worker.go:570-572`). The credentials
are inside the data envelope (field `agent_credentials`) in BaaRai; in forks without the data
envelope, they are in plain text (**read in source**).

### Model call user agent

The model calls themselves use Go's default user agent unless the operator sets one, and carry
no SDK headers (**reported**, ThreatDefence). Go's default HTTP user agent is
`Go-http-client/1.1` (HTTP/1.1) or `Go-http-client/2.0` (HTTP/2).

---

## 8. SILENT CLAIMANT (EXA-2026-001)

**Publisher:** Exaforce (Devesh Mittal, Ariful Huq).
**Date:** 19 November 2026.
**URL:**
`https://www.exaforce.com/blogs/silent-claimant-artex-aws-data-exfiltration`
**Standing:** reported (read in full).

Exaforce tracks SILENT CLAIMANT (EXA-2026-001) as a threat actor that operated from
`102.220.160.0/22` (AS197769, VPSDEDICATED-AS) between late August and October 2026, targeting
several unrelated organisations.

### Attack chain

| Stage | Technique | Detail | ATT&CK |
| --- | --- | --- | --- |
| Resource development | Rented infrastructure | AS197769, AFRINIC space announced through RIPE, created May 2026; zero reputation on AbuseIPDB and VirusTotal | T1583.003 |
| Reconnaissance | Active scanning | From the /22 block | T1595 |
| Initial access | Public web portal abuse | Replayed breached credentials; abused account-recovery flaw (codes not bound to requesting account, no expiry) | T1190 |
| Initial access | Phishing | From SMTP relays in the block | T1566 |
| Credential access | Credential stuffing | Replayed breached credentials against portals | T1110.004 |
| Credential access | Stolen service-account token | IRSA token stolen from an unauthenticated endpoint on a third-party app; token valid 24 hours; each `AssumeRoleWithWebIdentity` returns fresh credentials | T1528 |
| Lateral movement | Use alternate authentication material | Stolen IRSA tokens exchanged for AWS role credentials | T1550.001 |
| Credential access | Long-lived IAM keys | Converted to temporary session credentials with `GetSessionToken`; credentials valid up to 36 hours even after key deactivation; new access key ID evades watchlists | T1078.004 |
| Discovery | Machine-speed enumeration | `GetCallerIdentity`, `ListBuckets`, Glue, EC2, ECR, EKS, IAM, RDS, Secrets Manager, cross-account roles, CloudTrail settings | T1526, T1580, T1087.004, T1069.003, T1613, T1654 |
| Stealth | User agent masquerading | Some calls carry a UA styled as internal tooling | T1036 |

Exaforce notes that EKS Pod Identity narrows this exposure because its token exchange also
requires the node's credentials, provided pods cannot reach the instance metadata service
(**reported**, Exaforce).

### ARTEX assessment

Exaforce assesses that SILENT CLAIMANT operates an agentic offensive framework such as ARTEX
based on: session names that pair an incremental counter with a probe-style suffix (matching
`^i\d{3}[a-z0-9-]*$`), burst tempo, and one source address persisting across phases. Exaforce
notes these artifacts resemble what GTIG has published for ARTEX (**reported**, Exaforce).
Several unrelated clusters use that tooling, so the overlap does not associate this activity
with any of them (**reported**, Exaforce).

### Network indicators

| IP | Type | Role | First seen |
| --- | --- | --- | --- |
| `102.220.160.0/22` | CIDR | Block used throughout | 2026-08-27 |
| `102.220.160.24` | IPv4 | Resolution target for domain of unknown purpose | 2026-09-25 |
| `102.220.160.55` | IPv4 | SMTP phishing relay | 2026-08-27 |
| `102.220.160.201` | IPv4 | Scanning | 2026-09-02 |
| `102.220.161.64` | IPv4 | Scanning | 2026-10-02 |
| `102.220.161.87` | IPv4 | Scanning, SMTP relay | 2026-09-08 |
| `102.220.161.102` | IPv4 | Scanning | 2026-09-29 |
| `102.220.161.139` | IPv4 | Scanning | 2026-09-26 |
| `102.220.163.65` | IPv4 | SMTP relay | 2026-09-29 |
| `102.220.163.155` | IPv4 | Scanning | 2026-10-06 |

Additional blocks announced by the same AS: `31.57.37.0/24`, `31.57.184.0/24`,
`31.57.216.0/24`, `130.12.181.0/24`, `130.12.182.0/24` (**reported**, Exaforce).

### User agents (from SILENT CLAIMANT)

| Substring | Context |
| --- | --- |
| `X11; Linux x86_64` with `Chrome/128.0.0.0` | Credential stuffing |
| `Boto3/1.43.120` with `7.2.11-200.fc44.x86_64` and Python `3.13.12` | AWS SDK discovery from Fedora Linux |
| `aws-cli/2.15.0` | AWS CLI discovery |
| `Python-urllib/3.13` | AWS API calls including STS |
| `curl/8.19.0`, `python-requests/2.32.5` | Sign-in and AWS requests |

(**reported**, Exaforce)

### Infrastructure ownership

The /22 block is registered with AFRINIC (Nigerian ISP) but announced through a RIPE
autonomous system (AS197769, VPSDEDICATED-AS), which was created in May 2026 for a US
company registered that February. The sponsoring local internet registry is a German hosting
provider present at internet exchanges in Amsterdam and Frankfurt. AFRINIC space announced
through a RIPE autonomous system is a cross-registry mismatch (**reported**, Exaforce).

### Hunting patterns

Exaforce publishes detailed CloudTrail and Kubernetes audit-log hunting patterns
(**reported**, Exaforce):

| Log source | Hunt for |
| --- | --- |
| CloudTrail, STS | `AssumeRoleWithWebIdentity` where `userIdentity.identityProvider` contains `oidc.eks.` and `sourceIPAddress` sits outside that cluster's egress ranges and VPC CIDRs. `userIdentity.userName` names the service account, `responseElements.credentials.accessKeyId` links the session's later calls |
| CloudTrail, STS | `GetSessionToken` called by an IAM user that does not normally call it |
| CloudTrail, STS | A role session name matching `^i\d{3}[a-z0-9-]*$`, or any naming pattern that role has not used before. `boto3` defaults to `botocore-session-<epoch>` |
| CloudTrail, any service | A user agent imitating internal tooling, from an identity or network that tooling never uses |
| CloudTrail, any service | A user agent matching no AWS SDK, CLI, or console format, excluding AWS service principals and AWS Internal |
| CloudTrail, any service | An identity's first cross-account `AssumeRole`, or its first CloudTrail read (`DescribeTrails`, `GetEventSelectors`, `LookupEvents`) |
| Kubernetes audit | `serviceaccounts/token` created for an IRSA service account by a caller other than `system:node:*`, or `pods/exec` into a pod that runs as one |
| Application logs with S3 data events | An application reporting a failed retrieval where S3 data events record a read of the same object, matched on object key or request ID |
| Network | A third-party application's egress to addresses it has never used |
| Network | Any successful sign-in or API call from an AS197769 prefix |
| Network | Outbound TCP or UDP 21116 from your hosts to any AS197769 prefix (self-hosted RustDesk relay traffic) |

---

## 9. Cross-reference with four checkouts

| Signal from Exaforce/ThreatDefence | BaaRai e9d4217 | panda0x123 48adc7f | icebergn2026 f89a374 | bdg9412 556495c |
| --- | --- | --- | --- | --- |
| `artex-update-check` UA in `server/update_check.go` | present | absent | absent | absent |
| `[[ARTEX_DATA nonce=` envelope in `agent/data_envelope.go` | present | absent | absent | absent |
| `<<<UNTRUSTED_OUTPUT` framing in `agent/antipoll.go` | present | absent | absent | absent |
| `Untrusted data rule (code-owned):` in `agent/untrusted_prompt.go` | present | absent | absent | absent |
| `artex-data-marker-removed` neutraliser | present | absent | absent | absent |
| `save_task_credential` tool | present | absent | absent | absent |
| `record_fact` tool | present | present | present | present |
| `insert_assets` tool | present | present | present | present |
| `graph_overview` tool | present | present | present | present |
| `add_intent` tool | present | present | present | present |
| `prove_goal` tool | present | present | present | present |
| `steer_work` tool | present | present | present | present |
| `shell_open` / `shell_send` tools | present | present | present | present |
| `proxyEnv` (five CA variables) | present | present | present | present |
| `noise_profile.go` (nmap/nuclei/httpx/katana/ffuf/dalfox/sqlmap flags) | present | absent | absent | absent |
| katana in Dockerfile | present | absent | absent | present |
| dalfox in Dockerfile | present | absent | absent | absent |
| `php2shell` skill | absent (removed) | absent | absent | absent |

The `ARTEX_DATA` envelope, `UNTRUSTED_OUTPUT` framing, `artex-update-check` UA,
`noise_profile.go` rate-limiting flags are all specific
to BaaRai; the `shell_open` and `shell_send` tool names stand in all four. They serve as network-level detection signals in model traffic only when the
operator uses a BaaRai-based fork, not when they use one of the three other forks examined
here.

---

## 10. Comparison with existing research

### Agreements

- The planner-and-worker loop, graph structure, and constraint model match `framework.md`
  sections 1-2.
- The noise profiles and their rates match `framework.md` section 2.3.
- The user agents listed from ThreatDefence overlap with `indicators.md` section 2.
- The host-side indicators (paths, database tables, ports, process environment) match
  `framework.md` sections 2.1-2.2 and 3.1.
- The edr-bypass-re skill details match `skills.md`.

### New information

- **katana** (v1.8.0) and **dalfox** (v3.2.4): two tools shipped in the BaaRai Dockerfile not
  previously listed in `tools.md` or `stages.md`.
- **jwt_tool** and **kiterunner**: named as tools in the api-security skill.
- **`artex-update-check`** as a strong indicator: documented here for the first time with its
  exact source location.
- **Noise-profile exact flags** for nmap, nuclei, httpx, katana, ffuf, dalfox and sqlmap:
  documented here for the first time from `agent/noise_profile.go`.
- **Five CA environment variables** (`SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`,
  `GIT_SSL_CAINFO`, `NODE_EXTRA_CA_CERTS`) as the strongest single operator-host indicator.
- **`[[ARTEX_DATA nonce=`** and **`<<<UNTRUSTED_OUTPUT`** as network-level detection signals
  in model traffic, confirmed BaaRai only.
- **Tool function names** in model traffic (`record_fact`, `insert_assets`, etc.) as detection
  signals, confirmed in all four checkouts.
- **`artex-data-marker-removed`** as a fixed replacement string.
- **Behavioural detection patterns** (eight patterns in combination): a systematic framework
  for identifying ARTEX traffic without relying on string indicators.
- **SILENT CLAIMANT** (EXA-2026-001): a new threat actor tracked by Exaforce, operating from
  AS197769 `102.220.160.0/22` with ARTEX-style artifacts, targeting AWS environments.
- **New AntiFox/ScopeWeaver user agents** from ThreatDefence: `antifox-enrich/1.0`,
  `antifox-selfupdate`, `scopeweaver`.
- **api-recon scripts**: detailed parameter lists for `runtime_harvest.js`, `preload.js`,
  `build_perm_tree.py` and other scripts.
- **Session-name pattern** `^i\d{3}[a-z0-9-]*$` for CloudTrail role-session-name detection.
- **RustDesk relay traffic** on TCP/UDP 21116 from hosts to AS197769 prefixes.
- **FBI FLASH-20261113-001** ("Threat Overview of ARTEX Autonomous Penetration Testing
  Framework", 13 November 2026) referenced by Exaforce; not read.
- **LLM judge classifying password testing** confirmed in source:
  `intercept/closed_judge.go:40` reads "password testing at a regular rate" as a normal
  penetration-test technique (**read in source**, BaaRai e9d4217).

### Differences

- Exaforce read commit `8e6acb0` and lists 10 skills; this repository's BaaRai checkout at
  e9d4217 has 16 skills and no longer carries `php2shell`.
- Exaforce states the enrichment probe sets "no User-Agent" (relying on Go default
  `Go-http-client/1.1`); `framework.md` section 2.4 documents that BaaRai at e9d4217 uses
  `intercept.ApplyAssessmentUserAgent(req)` to set `ARTEX-Assessment/1.0` when configured.
  This difference is explained by the commit gap: 8e6acb0 is earlier.
- Exaforce describes the guard's LLM judge and per-target approval gate as "off by default";
  `framework.md` section 1 does not describe the judge in detail. The judge source is at
  `intercept/closed_judge.go` (read in source: BaaRai e9d4217).

---

## 11. What slopMop reads now and what it holds nothing for

Checked against the data tables at the current commit.

### What slopMop reads that the Exaforce reports describe

| Artefact | slopMop coverage | File checked |
| --- | --- | --- |
| nmap, ffuf, nuclei, httpx, subfinder, sqlmap commands in scripts | `internal/tactic/tactics.json` files `ffuf` under `T1595.003` and `nuclei` under `T1595.002`, Reconnaissance, names `nmap`, `httpx` and `subfinder` under Discovery, and `sqlmap` under Execution | `internal/tactic/tactics.json` |
| dalfox as a command | `internal/tactic/tactics.json` files `dalfox` under `T1595.002`, Reconnaissance | `internal/tactic/tactics.json` |
| katana as a command | `internal/tactic/tactics.json` names `katana` under Discovery | `internal/tactic/tactics.json` |
| jwt_tool as a command | `internal/tactic/tactics.json` names `jwt_tool` under Credential Access | `internal/tactic/tactics.json` |
| kiterunner as a command | `internal/tactic/tactics.json` files `kiterunner` under `T1595.003`, Reconnaissance | `internal/tactic/tactics.json` |
| `tasks/<task>/i<N>/` run folder in paths | `internal/intent/paths.json` rules match the run-folder convention | `internal/intent/paths.json` |
| `exp<E>-worker-i<N>` session name in paths | `internal/intent/paths.json` rules match the session-name convention | `internal/intent/paths.json` |
| Base64-encoded commands | `parse.Decoded` reads base64 | `internal/parse/decode.go` |
| Secret-file reads (`.aws/credentials`, `.kube/config`, `.git-credentials`, `.pgpass`) | `CredentialFileRead` activity (T1552.001) | `internal/activity/activities.json` |
| SSH key exposure | `internal/exposure/exposures.json` `sshkey` exposure | `internal/exposure/exposures.json` |
| AWS CLI commands (`aws sts get-caller-identity`, `aws s3api list-buckets`) | `CloudAccountEnumeration`, `CloudInfrastructureDiscovery` | `internal/activity/activities.json` |

### What slopMop does not read that the Exaforce reports describe

| Artefact | Gap | File checked |
| --- | --- | --- |
| `artex` process parenting bash | `internal/tactic/tactics.json` names `bash` under `T1059.004`, Execution, and holds no entry for `artex`; slopMop reads no record of a sensor by its design (`AGENTS.md`, rule 5), so it holds no parent of a process | `internal/tactic/tactics.json` |
| `artex-update-check` as a user-agent indicator | `internal/indicator/indicators.json` holds no ARTEX-specific user-agent patterns | `internal/indicator/indicators.json` |
| Go TLS fingerprint mismatch detection | Not an evidence-file artefact; slopMop reads files, not live TLS | — |
| Noise-profile pacing (metronomic request rates at 2, 5 or 20 rps) | `internal/activity/activities.json` holds no request-cadence pattern | `internal/activity/activities.json` |
| `SSL_CERT_FILE` / `CURL_CA_BUNDLE` / `REQUESTS_CA_BUNDLE` / `GIT_SSL_CAINFO` / `NODE_EXTRA_CA_CERTS` environment variables on worker processes | `internal/activity/activities.json` and `internal/indicator/indicators.json` hold no pattern for these env vars | `internal/activity/activities.json`, `internal/indicator/indicators.json` |
| `mitmproxy-ca-cert.pem` on port 8788 | `internal/indicator/indicators.json` has no mitmproxy-cert or port-8788 indicator | `internal/indicator/indicators.json` |
| `exploration_nodes`, `exploration_edges`, `exploration_anchors`, `intercept_rules`, `target_pins`, `llm_records` table names | `internal/indicator/indicators.json` has no PostgreSQL table-name pattern | `internal/indicator/indicators.json` |
| `keys/jwt.key`, `keys/secret.key` paths | No specific file-path pattern | `internal/indicator/indicators.json` |
| `data/traffic/_index/index.sqlite` path | No specific file-path pattern | `internal/indicator/indicators.json` |
| `[[ARTEX_DATA nonce=` data envelope in model traffic | Not an evidence-file artefact | — |
| `<<<UNTRUSTED_OUTPUT` framing in model traffic | Not an evidence-file artefact | — |
| Tool function names (`record_fact`, `insert_assets`, etc.) in model traffic | Not an evidence-file artefact | — |
| `artex-data-marker-removed` replacement string | `internal/indicator/indicators.json` has no such pattern | `internal/indicator/indicators.json` |
| `AssumeRoleWithWebIdentity` as a CloudTrail event | `internal/activity/activities.json` holds no pattern for STS token exchange events | `internal/activity/activities.json` |
| `GetSessionToken` as a CloudTrail event | `internal/activity/activities.json` holds no pattern for STS session-token creation | `internal/activity/activities.json` |
| Role session name pattern `^i\d{3}[a-z0-9-]*$` in CloudTrail | `internal/intent/paths.json` rules read `i<N>` in the path of a file only, never in its text, so not in a field of a CloudTrail record | `internal/intent/paths.json` |
| Docker image `artex:local` or `postgres:16-alpine` as indicators | `internal/tooling/tools.json` holds no entry for the Docker images | `internal/tooling/tools.json` |
| `[planner]`, `[work ...]` log-line prefixes | `internal/indicator/indicators.json` holds no log-prefix pattern | `internal/indicator/indicators.json` |
| `Untrusted data rule (code-owned):` as a fixed string | Not an evidence-file artefact | — |

---

## Not confirmed

| Claim | Why not confirmed |
| --- | --- |
| `zhaoxuya520/reverse-skill` as a playbook for `patch-diff` and `edr-bypass-re` | Named by Exaforce; the repository was not cloned or read |
| `ikow/php2shell-poc` as the vendored exploit in the `php2shell` skill | Named by Exaforce; the repository was not cloned; skill is removed in the checkout we have |
| SILENT CLAIMANT uses ARTEX specifically | Exaforce assesses "an agentic offensive framework such as ARTEX" based on session-naming and tempo; not definitively attributed |
| SILENT CLAIMANT's specific AWS credentials and IRSA token theft techniques | Reported by Exaforce from their own incident response; not independently confirmed |
| FBI Threat Overview of ARTEX (FLASH-20261113-001) | Referenced by Exaforce; not read |
| Nextgov/FCW "CIA, ODNI unclassified intelligence system hacked" | Referenced by Exaforce; not read |

---

## Sources

| # | Publisher | Date | URL | Read in full |
| --- | --- | --- | --- | --- |
| 1 | Exaforce (Bleon Proko) | 26 Nov 2026 | `https://www.exaforce.com/blogs/inside-artex-technical-teardown` | Yes |
| 2 | Exaforce (Devesh Mittal, Ariful Huq) | 19 Nov 2026 | `https://www.exaforce.com/blogs/silent-claimant-artex-aws-data-exfiltration` | Yes |
| 3 | ThreatDefence | undated | `https://threatdefence.com/article/artex-source-code-signals-deep-hunting` | Yes (recorded in `threatdefence.md`) |
| 4 | FBI | 13 Nov 2026 | FLASH-20261113-001, referenced in source 1 | No (not read; referenced by Exaforce) |
| 5 | Nextgov/FCW | undated | "CIA, ODNI unclassified intelligence system hacked", referenced in source 1 | No (not read; referenced by Exaforce) |
| 6 | BaaRai/ARTEX at e9d4217 | — | `agent/data_envelope.go`, `agent/untrusted_prompt.go`, `agent/noise_profile.go`, `agent/worker.go`, `agent/tools.go`, `agent/sandbox_shell.go`, `agent/tools_creds.go`, `agent/tools_insert.go`, `intercept/closed_judge.go`, `server/update_check.go`, `db/schema.sql`, `db/migrations/0001_llm_records.sql`, `db/target_pins.go`, `Dockerfile`, `CHANGELOG.md` | Read in source |
| 7 | panda0x123/artex-ymh at 48adc7f | — | grepped for signals | Read in source |
| 8 | icebergn2026/artex-ld at f89a374 | — | grepped for signals | Read in source |
| 9 | bdg9412/artex-ko-plus at 556495c | — | grepped for signals | Read in source |
| 10 | slopMop | — | `internal/activity/activities.json`, `internal/tactic/tactics.json`, `internal/tooling/tools.json`, `internal/indicator/indicators.json`, `internal/intent/paths.json`, `internal/structured/formats.json`, `internal/exposure/exposures.json` | Read in source |
