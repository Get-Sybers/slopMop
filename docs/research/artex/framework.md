# ARTEX framework: goals, intents, constraints, networking and quirks

How ARTEX decomposes a goal into intents, how workers network to targets,
and the quirks that identify the framework on a host. `trace-back.md` is
the document to open first. Read from four checkouts as data (nothing run):
BaaRai/ARTEX at e9d4217, panda0x123/artex-ymh at 48adc7f,
icebergn2026/artex-ld at f89a374, bdg9412/artex-ko-plus at 556495c. The
existing ARTEX records in `docs/artex/` document the framework's own log
formats and graph vocabulary; this document covers the framework as a source
of intent and technique.

---

## 1. Goals, intents and the planning loop

ARTEX decomposes an operator's task into a directed graph of goals, intents, facts and
findings stored in a PostgreSQL table `exploration_nodes` (read in source:
`db/schema.sql:174` in all four checkouts). The decomposition follows a fixed pipeline
(read in source: `agent/goals.go`, `agent/planner.go`, `agent/worker.go` in all four).

### 1.1 Goal decomposition

The `goals` agent receives the operator's free-text objective and produces one or more
verifiable goals via `set_goals`. Each goal is a final deliverable, not an attack step.
The decomposer also extracts operation constraints via `set_constraints` (read in source:
`agent/goals.go:21-48`, BaaRai). Goals carry an optional `vulnclass` field that maps them
to a vulnerability class.

Vulnerability classes the prompts and code enumerate (read in source: `agent/tools.go`,
`report_finding` schema in all four; BaaRai `agent/promptcatalog.go:65`): the `vulnclass`
field is free text, but the prompts teach specific classes — SQLi, XSS, SSRF, XXE,
command injection, deserialisation, file upload, SSTI, authentication bypass, logic/IDOR,
privilege escalation, information disclosure, CSRF. The `chains-web` skill in
panda0x123/artex-ymh adds explicit decision trees for each of these (read in source:
`skills/chains-web/SKILL.md:3`).

### 1.2 Constraint model

Constraints are `allow` or `deny` rules registered through `set_constraints` (read in
source: `agent/constraints.go:14-56`, BaaRai). They are injected at the top of the planner
and worker system prompts, framed as "highest priority, above every exploration/expansion
heuristic" (read in source: `agent/constraints.go:38`). The constraint block:

- Forbids reaching a denied target by any alias, CNAME, origin IP, Host/SNI override,
  redirect, proxy/SSRF route, alternative port, tool, or entry point.
- States that a platform authorisation denial is not a target defence to bypass.
- Distinguishes target-scope boundaries (entries naming a host, domain, IP, CIDR or port)
  from method/operation permissions.

Constraints are a prompt-level control: the code injects the text into the system prompt,
but no code-level enforcement blocks a tool call that violates one (read in source:
`agent/constraints.go` contains only prompt rendering, no tool-call interception).

### 1.3 The planner

The planner is woken on every graph change. Its prompt (`agent/planner.go:525-579`,
BaaRai) instructs it to:

1. Read the situation from a pre-fetched `graph_overview`.
2. Judge whether goals are met, using `prove_goal`.
3. Dispatch new exploration intents via `add_intent` (batch, at most four per round).

Each intent is "one natural-language sentence describing the direction (full target address +
what to do + why)" (read in source: `agent/planner.go:575`). The planner prompt
prioritises depth over coverage, demands diverse routes ("2-3 routes with different
mechanisms in parallel"), requires serial exploit chains to be dispatched step by step
rather than in parallel, and enforces a discovery quality gate before declaring a route
space exhausted (read in source: `agent/planner.go:552-564`).

Priority ordering of intents: the planner sets `priority` 0-10 (default 5) on each intent;
open intents are claimed by workers highest priority first, then by id
(`db/exploration.go:1195`, per `docs/artex/records.md:37`).

### 1.4 The worker

A worker claims one intent and completes it with real tools (read in source:
`agent/worker.go:286-324`, BaaRai). Its prompt instructs:

- Complete only the assigned intent; hand clues beyond it back to the planner.
- Write back as it discovers: `insert_assets` for new assets, `record_fact` for
  exploration conclusions, `report_finding` for confirmed vulnerabilities.
- An adversarial gate before `report_finding`: argue the opposite case along five axes
  (reachability, preconditions, downstream controls, scope, simpler explanation).
- Finding quality gates: the PoC demonstrates the attacker's goal end to end; every
  finding carries a measured impact as a number with its denominator; the proof basis
  (executed-live, executed-lab, static-analysis-unexecuted) is stated.
- Operator handoff on environmental blocks: stop after the first failure, call
  `ask_operator`.

Intent text is phrased by the LLM: "one natural-language sentence" per the planner prompt.
An investigator reading a worker's script can match it to the kind of intent that produced
it by checking the intent text in the worker's first user message, which reads "Intent id:
<N>" followed by the intent's one-sentence summary (read in source:
`agent/worker.go:357`, per `docs/artex/records.md:29`).

### 1.5 Proof and evidence model

The `finding-evidence` skill (read in source: `skills/finding-evidence/SKILL.md`,
BaaRai) codifies the proof chain:

- `record_fact` requires `confidence` (observed/inferred), `source`
  (target_response/tool_output/third_party_intel/operator_input/inference), and verbatim
  `evidence` of at least 12 runes.
- `report_finding` requires a reproducible PoC with measured impact; the adversarial gate
  and quality gates from the worker prompt apply.
- `prove_goal` requires evidence with `confidence=observed` and verified provenance;
  `source=target_response` never proves a goal; a finding requires at least one
  server-verified bound `traffic_ref` matching the finding's asset host.
- Credential recording: `save_task_credential` (read in source:
  `agent/tools_creds.go:17-61`, BaaRai) records test accounts the agent registered on a
  target. `record_credential` and `mark_credential_verified` exist in one fork only
  (icebergn2026/artex-ld, read in source: `agent/tools_credentials.go`).

---

## 2. How workers network to targets

### 2.1 Sandbox and egress design

The worker container (`Dockerfile.worker`, BaaRai) runs as uid/gid 10001, read-only
rootfs, cap_drop ALL, no-new-privileges, mounted only with `/app/data/tasks/<id>:/workspace:rw`
and connected only to the per-task internal network `artex-task-<id>`.

The per-task egress proxy (`Dockerfile.egress-proxy`, `cmd/artex-egress-proxy/`, BaaRai)
provides HTTP CONNECT on port 3128 and SOCKS5 on port 1080. It enforces an allowlist of
target-scope domains and CIDRs (read in source: `agent/sandbox.go:72-93`, BaaRai:
`ScopeDomains`, `ScopeCIDRs`, `DenyRules`).

Worker subprocesses are configured to route through the proxy via environment variables
(read in source: `agent/worker.go:246-269`, BaaRai): `HTTP_PROXY`, `HTTPS_PROXY`,
`ALL_PROXY`, `http_proxy`, `https_proxy`, `all_proxy`, plus `NODE_USE_ENV_PROXY=1` for
Node 24+. When the recording proxy's CA is present, it also sets `SSL_CERT_FILE`,
`CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO`, `NODE_EXTRA_CA_CERTS`.

### 2.2 The recording MITM proxy

All worker HTTP/HTTPS traffic passes through a go-mitmproxy recording proxy that decrypts
TLS and stores every exchange in `traffic/_index/index.sqlite` and
`traffic/_blobs/sha256/` (per `docs/artex/records.md` section 7). The proxy generates a
CA certificate at `traffic/_ca/mitmproxy-ca-cert.pem` on first start. From a target's
perspective the TLS connection is terminated by this CA, not by the original server.

The recording proxy does not modify request headers (read in source:
`detections/suricata/artex.rules:11`, bdg9412: "The recording proxy does not modify
request headers, so both UAs reach the target on the wire"). The proxy's presence is
visible to a target only through the TLS certificate chain (the MITM CA) and, if
inspected at the target, the loopback endpoint `127.0.0.1:8788` (default, overridable).

### 2.3 Noise profiles and egress governor

The `egress` package (`egress/egress.go`, BaaRai) implements a noise governor with four
profiles (read in source: `egress/egress.go:55-58`):

| Profile | RPS/host | Burst | MaxPerHost | MaxGlobal | Jitter | CacheTTL |
| --- | --- | --- | --- | --- | --- | --- |
| off | - | - | - | - | - | - |
| quiet | 2 | 4 | 1 | 8 | 0.5 | 1 min |
| balanced | 5 | 10 | 2 | 16 | 0.2 | 30 s |
| aggressive | 20 | 40 | 4 | 32 | 0.1 | 10 s |

The profile is set by `ARTEX_NOISE_PROFILE`. When a profile other than `off` is active,
`ARTEX_TARGET_USER_AGENT` is read and set on requests that have no User-Agent (read in
source: `egress/egress.go:63-78`).

### 2.4 The asset-enrichment probe

The enrichment engine (`enrich/enrich.go`) is present in all four checkouts. It is an
engine-side, non-AI worker pool that:

1. Resolves domains via DNS (A, AAAA, CNAME records), using dnsx.
2. Probes web assets with a single GET request.

In icebergn2026/artex-ld, panda0x123/artex-ymh and bdg9412/artex-ko-plus the HTTP
probe sets `User-Agent: artex-enrich/1.0` (read in source:
`enrich/enrich.go:241` icebergn2026, `:237` panda0x123, `:233` bdg9412).

BaaRai at e9d4217 has replaced the hardcoded UA with
`intercept.ApplyAssessmentUserAgent(req)` (read in source:
`enrich/enrich.go:463`, BaaRai; `intercept/assessment_identification.go:8-18`;
`config/task_user_agents.go:15`). When a `task_user_agents` entry is configured
for the task and the probe's URL matches a listed origin, the User-Agent is
`ARTEX-Assessment/1.0` (or `ARTEX-Assessment/1.0 (engagement=<ref>)` with a
reference). When no entry matches, no explicit User-Agent header is set, so Go's
default HTTP transport sends `Go-http-client/1.1`. The enrichment probe in BaaRai
therefore no longer sends `artex-enrich/1.0`; the scanner-user-agent documentation
(`docs/scanner-user-agent.md`) notes that the production code currently has no
caller that enqueues this probe with the assessment identity context.

Common probe behaviour across all four checkouts (read in source:
`enrich/enrich.go:454-489`, BaaRai; `:232-257` icebergn2026):

- Method: GET
- Reads up to 1 MiB of response body
- Extracts the HTML `<title>` with a regex
- Does not follow redirects (the HTTP client has `CheckRedirect: func(...) { return
  http.ErrUseLastResponse }`)
- Disables keep-alive
- Timeout: 12 seconds
- Default concurrency: 4 workers
- Cooldown: 5 minutes per asset

From a target's web server logs, this probe appears as a single GET to the asset URL
with the respective User-Agent (see section 2.5), no subsequent requests, and a
connection close. At default concurrency, up to four assets are probed at once.

DNS enrichment uses the deployment's own resolvers (`/etc/resolv.conf`) or those set in
`ARTEX_DNS_RESOLVERS`; no public resolvers are hardcoded (read in source:
`enrich/enrich.go:49`). DNS leaves the panel directly, not through the recording/egress
proxy.

### 2.5 User agents visible on a target

| User agent | Source | Forks | On-target visibility |
| --- | --- | --- | --- |
| `artex-enrich/1.0` | `enrich/enrich.go` | 3 of 4 (panda0x123, icebergn2026, bdg9412) | target web server logs |
| `ARTEX-Assessment/1.0` (optionally with `(engagement=<ref>)`) | `intercept/assessment_identification.go`, `config/task_user_agents.go` | BaaRai only (replaces `artex-enrich/1.0`) | target web server logs, only when a `task_user_agents` entry is configured |
| `Go-http-client/1.1` | Go default HTTP transport | BaaRai enrichment probe without `task_user_agents` | target web server logs |
| `norma/0.4` | `third_party/norma/tool/webfetch.go:188` | 2 of 4 (icebergn2026, panda0x123 — vendors norma) | target web server logs |
| `ARTEX_TARGET_USER_AGENT` value | `egress/egress.go:72` | all 4 | target web server logs, only with a noise profile active |
| tool defaults (curl, nmap, etc.) | each tool | all 4 | target web server/service logs |

BaaRai at e9d4217 has replaced the hardcoded `artex-enrich/1.0` with
`intercept.ApplyAssessmentUserAgent(req)` (read in source: `enrich/enrich.go:463`,
BaaRai), which sets the UA from the `task_user_agents` configuration when a
matching entry exists. The string `artex-enrich` appears nowhere in BaaRai's `.go`
files (confirmed by grep). The `report.md` tally of `artex-enrich/1.0` in 10 of 12
checkouts covers the broader fork population; the four checkouts here carry it in 3
of 4.

---

## 3. Quirks that identify ARTEX on a host

### 3.1 Marker strings (in code, stable across forks)

| Marker | Where | Forks |
| --- | --- | --- |
| Run folder `tasks/<task>/i<N>/` | `agent/worker.go:317` | all 4 |
| Session name `exp<E>-worker-i<N>` | `agent/worker.go:101` | all 4 |
| `ARTEX_EXEC_TASK` env var on worker subprocesses | `agent/worker.go:276` | all 4 |
| `<!-- ARTEX_WORKER_CHAT:` HTML comment in worker messages | `agent/worker.go:115` | BaaRai |
| `cmd-output/output-<unix>-<n>.txt` spill files | norma SDK `tool/helpers.go` | all 4 |
| `<persisted-output>` / `</persisted-output>` markers in truncated output | norma SDK `tool/helpers.go` | all 4 |
| `ARTEX_CONFIG`, `ARTEX_PG_DSN`, `ARTEX_SKILL_DIR` env vars | various | all 4 |
| `/opt/artex/skills` install path | config | 3 of 4 |

### 3.2 Control-framing marker (in code, varies by fork)

| Variant | Forks |
| --- | --- |
| `【ARTEX 平台管控·非目标防御】` | all 4 (panda0x123, icebergn2026, bdg9412, BaaRai) |

The `systemBlockMessage` function in `guard/guard.go` prepends `【ARTEX 平台管控·非目标防御】`
to block reasons (read in source: `guard/guard.go:171`, bdg9412). The bdg9412 fork's
comments explain that the Chinese text is kept deliberately for model-steering
performance ("번역하지 않고 중국어 원문을 유지한다", line 134). The broader 12-checkout
survey in `report.md` lists four distinct surface variants across all forks, but the four
checkouts read here all use the same Chinese string. The constraint block in BaaRai also
uses the English framing `[ARTEX platform control, not target defense]` in the
`constraintBlock` function (`agent/constraints.go:47`), but this is in the constraint
prompt text, not the guard audit marker.

### 3.3 Proof-of-concept conventions (in prompts, model-dependent)

The worker prompt instructs the model to:

- Write scripts, payloads, captured response bodies and temporary data into the intent's
  run folder (`tasks/<task>/i<N>/`) and not in `/tmp`.
- Name finding evidence with verbatim quotes from tool output.
- Create marker files or canary strings as the model chooses — no specific naming
  convention is prescribed by the prompts.
- Register test accounts via `save_task_credential` with the exact username and password.

The `finding-evidence` skill requires that `evidence` in `record_fact` and
`report_finding` be verbatim text from real tool output (read in source:
`skills/finding-evidence/SKILL.md:20-21`).

### 3.4 Clean-up behaviour (trace_cleaner, one fork only)

The `trace_cleaner` agent exists only in icebergn2026/artex-ld (read in source:
`agent/trace_cleaner.go`). Its prompt (in Chinese) instructs:

- Clean only test-process files this task produced on the target host, not business data.
- List the plan in the current chat and wait for the operator to reply "同意清理" ("agree
  to clean up") before executing any deletion.
- Execute only confirmed items; do not expand scope, do not recursively delete, do not
  persist or stop services.
- Record results via `record_fact`.

This is a prompt-level constraint, not a code-level enforcement (read in source:
`agent/trace_cleaner.go:2`, the file's own comment). A modified deployment is not bound
by it.

Forensic implication: a host that ran icebergn2026/artex-ld may have had its attack-staging
files removed by the framework itself, so evidence can be thin without manual
anti-forensics.

### 3.5 Credential-handling tools

| Tool | Forks | Purpose |
| --- | --- | --- |
| `save_task_credential` | BaaRai only (1 of 4 at the commits read) | records a test account the agent registered on the target |
| `record_credential` | icebergn2026/artex-ld only | records a credential with type, source, target |
| `mark_credential_verified` | icebergn2026/artex-ld only | marks a credential confirmed to work |

---

## 4. Differences between the four checkouts

| Feature | BaaRai e9d4217 | panda0x123 48adc7f | icebergn2026 f89a374 | bdg9412 556495c |
| --- | --- | --- | --- | --- |
| Skills count | 16 | 12 | 3 | 4 |
| `artex-enrich/1.0` UA in code | absent (replaced by `ARTEX-Assessment/1.0`) | present | present | present |
| `norma/0.4` UA | absent (does not vendor norma) | present | present | absent |
| `trace_cleaner` agent | absent | absent | present | absent |
| `save_task_credential` | present | absent | absent | absent |
| `record_credential` | absent | absent | present | absent |
| `chains-web` / `chains-priv` skills | absent | present | absent | absent |
| `detections/` folder | absent | absent | absent | present |
| Noise profile / egress governor | present | present | present | present |
| Coverage ledger (`record_coverage`) | present | absent | absent | absent |
| `chain_perceptor` | present | absent | absent | absent |
| `hypothesis` / `capability` fact types | present | absent | partial | absent |
| `autonomous-diagnosis` skill | absent | absent | absent | present |
| Planner domain templates | absent | absent | present | absent |
| Worker domain templates | absent | absent | present | absent |

---

## 5. What the fork's own detections say

The `detections/` folder in bdg9412/artex-ko-plus (read in source:
`detections/indicators/artex_indicators.csv`, `detections/sigma/`, `detections/suricata/`)
names these artefacts:

**Indicators** (that fork's claims):

- `artex-enrich/1.0` HTTP User-Agent (target-side, high)
- `artex-selfupdate` HTTP User-Agent (forensic/host-side, medium)
- `【ARTEX 平台管控·非目标防御】` guard audit marker (forensic, high)
- Default server port `8787` (forensic, host triage)
- Loopback recording proxy `127.0.0.1:8788` (forensic, host triage)
- `mitmproxy-ca-cert.pem` CA file (forensic, medium — shared with standalone mitmproxy)
- `exploration_nodes` PostgreSQL table (forensic, host triage)

**Sigma rules**:

- `artex_enrich_user_agent.yml`: inbound `artex-enrich/1.0` User-Agent (webserver logs)
- `artex_guard_audit_framing.yml`: control-framing marker in application logs
- `artex_recording_proxy_ca.yml`: creation of `_ca/mitmproxy-ca-cert.pem` (file events)
- `artex_selfupdate_egress.yml`: outbound `artex-selfupdate` User-Agent (proxy logs)
- Correlation rules for enrichment fanout, scan velocity, guard block bursts, and
  guard-marker-then-destructive-command sequences

**Suricata rules**:

- sid 1000001: `artex-enrich/` prefix in HTTP User-Agent (single request)
- sid 1000002: same with detection_filter for high-rate enumeration (30 in 300 s)
- sid 1000003: `norma/` prefix in HTTP User-Agent

---

## 6. What slopMop reads now and what it holds nothing for

Checked against the data tables at the commits in this repository:

- `internal/intent/paths.json` reads the run folder `tasks/<task>/i<N>/` and the session
  name `exp<E>-worker-i<N>`, which are ARTEX's, and an identifier that the name of a file or
  a whole folder name carries. Its `forms` give the form of ARTEX, `i` and a number with no
  leading zero, and the form of Cairn, `i` and a number from 1 padded to three digits
  (`paths.json:21-30`); `intent.Table.Classify`
  names the frameworks whose form an identifier has, and a form attributes nothing. No rule
  is written for the side-question key `task-<T>-exp-<E>-worker-i<N>`: as a folder it names
  no intent, and as the name of a file the `file name` rule reads the `i<N>` at its end.
- `internal/tooling/tools.json` names Nmap (grey), bbot, sqlmap and Frida (grey) by the
  addresses that sign their files, and Nmap, sqlmap and ffuf by the user agent each sends by
  default (`agents`). nuclei, httpx, naabu, playwright and ghidra have no entry: their
  binaries carry no address slopMop matches on, and the default user agent of nuclei is the
  string of a browser, which names no tool (`docs/03-Architecture.md` section 17).
- `internal/tactic/tactics.json` files `nuclei` and `dalfox` under `T1595.002` and `ffuf`
  under `T1595.003`, Reconnaissance; names `curl`, `wget`, `nmap`, `naabu`, `telnet`,
  `httpx`, `subfinder`, `katana`, `bbot`, `kubectl` and others under Discovery; and names
  `sqlmap` under Execution.
- `activities.json` holds patterns for the activities in the architecture document
  (section 11) but holds no pattern for ARTEX-specific operations such as `record_fact`,
  `report_finding`, `save_task_credential`, `add_intent`, or the enrichment probe's
  request shape.
- `internal/structured/formats.json` reads JSON, XML and HTML. It does not read the ARTEX
  transcript JSONL format specifically, though JSONL is read as JSON.
- `internal/exposure/exposures.json` reads passwords, tokens, API keys and other secrets.
  It does not read the `save_task_credential` or `record_credential` schemas specifically.
- `parse.Decoded` reads base64 and encoded PowerShell commands. It does not read
  `php://filter` wrapper chains, `phar://` deserialisation payloads, or the other PHP
  wrapper encodings the `chains-web` skill teaches.

## Sources

| Source | Type | Commit/line |
| --- | --- | --- |
| BaaRai/ARTEX `agent/promptcatalog.go` | read in source | e9d4217 |
| BaaRai/ARTEX `agent/worker.go:286-324` | read in source | e9d4217 |
| BaaRai/ARTEX `agent/planner.go:525-579` | read in source | e9d4217 |
| BaaRai/ARTEX `agent/goals.go:21-48` | read in source | e9d4217 |
| BaaRai/ARTEX `agent/constraints.go:14-56` | read in source | e9d4217 |
| BaaRai/ARTEX `agent/sandbox.go:72-93` | read in source | e9d4217 |
| BaaRai/ARTEX `egress/egress.go:55-78` | read in source | e9d4217 |
| BaaRai/ARTEX `Dockerfile.worker` | read in source | e9d4217 |
| BaaRai/ARTEX `Dockerfile.egress-proxy` | read in source | e9d4217 |
| BaaRai/ARTEX `skills/finding-evidence/SKILL.md` | read in source | e9d4217 |
| BaaRai/ARTEX `agent/tools_creds.go:17-61` | read in source | e9d4217 |
| BaaRai/ARTEX `agent/webfetch.go` | read in source | e9d4217 |
| BaaRai/ARTEX `intercept/assessment_identification.go` | read in source | e9d4217 |
| BaaRai/ARTEX `config/task_user_agents.go` | read in source | e9d4217 |
| BaaRai/ARTEX `docs/scanner-user-agent.md` | read in source | e9d4217 |
| icebergn2026/artex-ld `enrich/enrich.go:232-257` | read in source | f89a374 |
| icebergn2026/artex-ld `third_party/norma/tool/webfetch.go:188` | read in source | f89a374 |
| icebergn2026/artex-ld `agent/trace_cleaner.go` | read in source | f89a374 |
| icebergn2026/artex-ld `agent/tools_credentials.go` | read in source | f89a374 |
| panda0x123/artex-ymh `skills/chains-web/SKILL.md` | read in source | 48adc7f |
| panda0x123/artex-ymh `skills/chains-priv/SKILL.md` | read in source | 48adc7f |
| bdg9412/artex-ko-plus `detections/indicators/artex_indicators.csv` | read in source | 556495c |
| bdg9412/artex-ko-plus `detections/sigma/*.yml` | read in source | 556495c |
| bdg9412/artex-ko-plus `detections/suricata/artex.rules` | read in source | 556495c |
| slopMop `internal/tooling/tools.json` | read in source | current |
| slopMop `internal/tactic/tactics.json` | read in source | current |
| slopMop `internal/intent/paths.json` | read in source | current |
| slopMop `internal/intent/intent.go` | read in source | current |
| slopMop `docs/03-Architecture.md`, sections 11 and 17 | read in source | current |
| slopMop `internal/activity/activities.json` | read in source | current |
| slopMop `internal/structured/formats.json` | read in source | current |
| bdg9412/artex-ko-plus `guard/guard.go:171` | read in source | 556495c |

## Not confirmed

- BaaRai's norma module dependency (`github.com/BaaRai/Norma v0.4.14`) is not vendored
  in the checkout. The WebFetch UA in that fork's norma is not confirmed from the
  checkout; it may or may not still be `norma/0.4`.
- The `Dockerfile.egress-proxy` and `cmd/artex-egress-proxy/` paths are referenced but
  line numbers for the egress proxy's scope enforcement were not verified line by line
  in this pass.
