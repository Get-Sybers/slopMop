# Cairn framework

What the Cairn framework is built to make an agent do to a target, how work is decomposed
and dispatched, the environment a worker runs in, and the quirks that identify it. Read
from `oritera/Cairn` at commit `8e7e0ea` (`https://github.com/oritera/Cairn`), as data;
nothing in it was run. `trace-back.md` is the document to open first.

Cairn (AGPL-3.0, by oritera / le1xia0) is a Python framework that casts penetration testing as a
directed search through state space. It runs three components: a **Cairn Server** (SQLite-backed
FastAPI, port 8000), a **Dispatcher** (the scheduler and sole protocol writer), and one or more
**Worker Containers** (Kali Linux images with offensive tooling). The worker backends are
Claude Code, Codex and Pi; each receives a rendered Markdown prompt and returns structured JSON.

## 1. The model of work

### 1.1 Blackboard and vocabulary

The blackboard is an explicit fact-intent graph held on the Cairn Server. Three primitives
populate it ([source: `README.md:51-57`]):

| Concept | Meaning |
| ------- | ------- |
| **Fact** | A confirmed, objective finding written to the board (id `f<NNN>`, or the reserved ids `origin` and `goal`) |
| **Intent** | A declared direction of exploration that no worker has executed |
| **Hint** | Human judgement injected at any time; absorbed by agents on the next read |

The graph grows from `origin` toward `goal`. Every new Fact is a stepping stone; every Intent
is a step into the unknown. Workers coordinate exclusively through the shared board
(**stigmergy**); there is no direct communication between workers
([source: `README.md:63`]).

### 1.2 Three task types

All three task types are executed by the same undifferentiated Worker
([source: `README.md:73-79`]):

| Task | Trigger | Input | Output |
| ---- | ------- | ----- | ------ |
| **Bootstrap** | Project is in initial state (only `origin` and `goal` facts exist) | `{origin}`, `{goal}`, `{hints}` | `fact + complete` (problem solved) or `fact` (conclude fallback) |
| **Reason** | Graph has changed (new facts, new hints, or all open intents drained) | Full graph YAML snapshot, valid fact ids, open intents | `complete` / new intents / no-op |
| **Explore** | An unclaimed intent exists | Full graph YAML snapshot, intent id and description | One fact (the exploration result) |

The dispatcher serialises the full graph state as YAML via `GET /projects/{id}/export?format=yaml`
and writes it into a file inside the worker container at `/tmp/cairn-prompts/<phase>-<hex>/graph.yaml`
([source: `cairn/src/cairn/dispatcher/tasks/common.py:57-70`]). The worker is told to read that
file. The graph YAML holds `project.title`, `project.origin`, `project.goal`,
`project.bootstrap_enabled`, all hints, all facts, and all intents with their `from`, `to`,
`description`, `creator`, `worker`, `created_at` and `concluded_at`
([source: `cairn/src/cairn/server/routers/export.py:50-98`]).

### 1.3 How an origin and a goal become work

A project is created with `title`, `origin`, `goal` and optionally `bootstrap_enabled`
([source: `cairn/src/cairn/server/models.py:83-98`]). The origin describes the starting point
(e.g. a target IP), the goal describes the success condition (e.g. "get a shell, capture the
flag"). The dispatcher:

1. Detects the project is in initial state (facts are exactly `origin` and `goal`).
2. If `bootstrap_enabled` is true, creates a reserved bootstrap intent
   (`description="bootstrap"`, `creator="dispatcher.bootstrap"`, `from=["origin"]`)
   and dispatches a **Bootstrap** task to attempt a direct solve
   ([source: `cairn/src/cairn/dispatcher/scheduler/loop.py:290, 647-653`]).
3. If bootstrap times out without a complete solution, a **conclude** phase extracts whatever
   facts the worker confirmed so far. The fact is written back; the graph is no longer initial.
4. The **Reason** task reads the entire graph, decides whether the goal is met, and if not,
   proposes up to `max_intents` (default 2-3) new intents: independent, parallelisable
   exploration directions.
5. Each proposed intent is claimed by a worker and executed as an **Explore** task. The result
   is a new Fact.
6. The cycle repeats: each new Fact or drained set of open intents triggers a new Reason step.
7. When a Reason step decides the goal is met, it returns `complete` with the Fact ids that
   prove it.

### 1.4 Identifiers that carry from the plan into what a worker writes

Cairn builds four kinds of id in `cairn/src/cairn/server/services.py:14-48`:

- **Project ids**: `proj_` followed by a three-digit zero-padded counter
  (`f"proj_{row['value']:03d}"`, line 17). The counter is global.
- **Fact ids**: `f` followed by a three-digit zero-padded counter
  (`_next_scoped_id(conn, "fact", "f", project_id)`, line 40). The counter is scoped to the
  project and restarts at 1 for each project, producing `f001`, `f002`, etc. The reserved ids
  `origin` and `goal` are string literals, not generated.
- **Intent ids**: `i` followed by a three-digit zero-padded counter
  (`_next_scoped_id(conn, "intent", "i", project_id)`, line 44). The counter is scoped to the
  project and restarts at 1, producing `i001`, `i002`, etc.
- **Hint ids**: `h` followed by a three-digit zero-padded counter
  (`_next_scoped_id(conn, "hint", "h", project_id)`, line 48), scoped to the project.

The `_next_scoped_id` function (lines 20-36) uses a `scoped_counters` table keyed by
`(project_id, kind)` and formats the value as `f"{prefix}{row['value']:03d}"`.

**Where an intent id reaches a worker.** The explore prompt template (`prompts/default/
explore.md:31-33`) passes the intent id via `{intent_id}` and its description via
`{intent_description}`; the dispatcher fills them from the `Intent` model
(`tasks/explore.py:98-99`). The explore-conclude prompt (`explore_conclude.md:34`) passes the
same two placeholders. The reason prompt passes `{open_intents}`, a JSON array where each
element carries `"id"`, `"from"`, `"description"` and `"worker"` (`tasks/reason.py:83-92`).
Bootstrap prompts use `{origin}`, `{goal}` and `{hints}` and do not carry intent ids.

**Where an intent id does not appear.** The exported graph YAML includes each fact's `id` and
`description` (`routers/export.py:80`) but writes intent entries without an `id` field
(`:83-93`): `from`, `to`, `description`, `creator`, `worker`, `created_at`, `concluded_at`.
A worker reading the graph YAML sees fact ids (`f001`, `origin`, `goal`) but not intent ids.

**How Cairn's ids differ from ARTEX's.** ARTEX's `i<N>` is an unpadded `BIGSERIAL` shared
across all tasks on the instance (`db/schema.sql:171` in `BaaRai/ARTEX`; see
`docs/artex/records.md` section 1). Cairn's `i<NNN>` is zero-padded to three digits and
scoped per project: each project's intent counter restarts at 1. A sequence `i001`, `i002`,
`i003` in Cairn may come from one project, whereas in ARTEX the same three numbers could come
from three different tasks on the same instance with no gaps.

**What slopMop's intent parser reads.** `internal/intent/paths.json` holds four patterns
([source: read in source]):

| Pattern | What it matches | Matches a Cairn id such as `i001`? |
| ------- | --------------- | ---------------------------------- |
| `file name` | `i` followed by 1-19 digits, bounded by non-alphanumeric characters or start/end, in a file name | Yes: `i001` is three digits within 1-19 |
| `folder` | a path component that is exactly `i` followed by 1-19 digits | Yes: a folder named `i001` matches |
| `run folder` | `tasks/<task>/i<N>/`, the ARTEX run-folder convention | No: Cairn does not use `tasks/` folders |
| `session` | `exp<E>-worker-i<N>`, the ARTEX session-name convention | No: Cairn does not use this naming |

The reject list (`i386`, `i486`, `i586`, `i686`) does not reject three-digit Cairn ids. The
`file name` and `folder` patterns match Cairn intent ids if the model writes them into a file
or folder name on a target; the `run folder` and `session` patterns are ARTEX-specific and do
not match Cairn paths.

Cairn's prompts do not instruct the worker to encode intent ids into file or folder names
on a target. The worker's working directory is `/home/kali/workspace` inside the container,
with a git repository initialised there ([source: `container/Dockerfile:80`]). Any numbering
that appears in scripts or file names on a target is the model's own choice, not a function
of the framework's code. Because the explore prompt does carry the intent id (e.g. `i001`),
a model might use it in names it creates; this is unconfirmed.

- **Worker names** are static strings from `dispatch.yaml` (e.g. `claudecode_deepseek-v4-pro`).
  They appear in `creator` and `worker` fields throughout the protocol.
- **Project ids** appear in container names as `cairn-dispatch-<project_id>`
  ([source: `cairn/src/cairn/dispatcher/runtime/containers.py:20, 31-33`]).

The graph YAML snapshot is written to `/tmp/cairn-prompts/<phase>-<12-hex-chars>/graph.yaml`
inside the container for each task ([source: `tasks/common.py:17, 63`]).

### 1.5 How a worker is given a task

The dispatcher renders a Markdown prompt from a template (`cairn/src/cairn/dispatcher/prompts/
default/<task>.md`) with simple string replacement of placeholders (`{origin}`, `{goal}`,
`{hints}`, `{graph_yaml}`, `{intent_id}`, etc.)
([source: `cairn/src/cairn/dispatcher/prompting.py:8-14`]).

The rendered prompt is passed to the worker CLI as a command-line argument:

- **Claude Code**: execute: `claude --session-id {uuid} --dangerously-skip-permissions -p -- {prompt}`;
  conclude: `claude -r {session} --dangerously-skip-permissions -p -- {prompt}`
  ([source: `workers/adapters/claudecode.py:38-62`])
- **Codex**: execute: `codex exec --dangerously-bypass-approvals-and-sandbox --model {model}
  -c model_provider="cairn" ... -- {prompt}`; conclude: `codex exec resume {session} ...`
  ([source: `workers/adapters/codex.py:37-107`])
- **Pi**: execute: `pi --provider cairn --model {model} --mode json --session-dir
  /tmp/cairn-pi/{worker_name}/sessions/ -p {prompt}` (wrapped in a shell script that writes
  `models.json` to `/tmp/cairn-pi/{worker_name}/`);
  conclude: same with `--session {session}`
  ([source: `workers/adapters/pi.py:57-94, 161-189`])

All workers run with permissions bypassed (`--dangerously-skip-permissions` for Claude Code,
`--dangerously-bypass-approvals-and-sandbox` for Codex). The worker returns structured JSON on
stdout; the dispatcher parses it and writes results back to the Cairn Server.

### 1.6 How results are written back

The worker's JSON output is validated against a task-specific contract:

- **Bootstrap execute**: `{"accepted": true, "data": {"fact": {"description": "..."}, "complete": {"description": "..."}}}`
- **Bootstrap conclude**: `{"accepted": true, "data": {"fact": {"description": "..."}}}`
- **Reason**: `{"accepted": true, "data": {"complete": {...}}}` or `{"data": {"intents": [...]}}`
  or `{"data": {}}`
- **Explore**: `{"accepted": true, "data": {"description": "..."}}`

The dispatcher calls the Cairn Server API (`/conclude`, `/complete`, `/intents`) to write facts,
complete projects, or create new intents.

### 1.7 What ends a search

A search ends when a Reason task returns `complete`, citing the Fact ids that satisfy the goal.
The dispatcher calls `POST /projects/{id}/complete` and the project status changes to
`completed`. The project can also be manually stopped (status `stopped`) or reopened.

### 1.8 Session and conclude

Each worker backend supports sessions. For Claude Code, the dispatcher pre-generates a UUID
session id ([source: `workers/base.py:58-59`]). If the first phase times out or produces
unparseable output, the dispatcher reuses the same session for a **conclude** phase: a second
prompt in the same conversation that tells the worker to stop exploring and summarise confirmed
findings. Bootstrap has `bootstrap_conclude`; Explore has `explore_conclude`. Reason has no
conclude fallback.

## 2. Where the worker runs and how it reaches targets

### 2.1 Container image

The worker container is `ghcr.io/oritera/cairn-worker-container:latest`, built from
`container/Dockerfile` ([source: `container/Dockerfile`]):

- **Base**: `kalilinux/kali-rolling:latest` (amd64)
- **User**: `kali` with passwordless sudo
- **Working directory**: `/home/kali/workspace` (a git repository)
- **Timezone**: `Asia/Shanghai`

### 2.2 Installed tools

The image installs `kali-linux-headless` (the full Kali headless metapackage) plus these
additional packages and tools:

**APT packages** ([source: `container/Dockerfile:13-16`]):
`bsdextrautils`, `npm`, `jq`, `iputils-ping`, `sshpass`, `ncat`, `rlwrap`, `bloodyad`,
`coercer`, `enum4linux-ng`, `pwncat`, `chisel-common-binaries`, `dirsearch`, `yq`, `krb5-user`,
`gitleaks`, `naabu`, `nikto`, `netexec`, `adb`

**Binary downloads** ([source: `container/Dockerfile:22-35`]):
- katana 1.5.0
- nuclei 3.7.1
- dalfox 2.12.0
- cloudfox 2.0.1
- kerbrute 1.0.3
- ripgrep 15.1.0
- fd 10.4.2

**Python packages** ([source: `container/Dockerfile:18`]):
`pwntools`, `pymongo`

**NPM packages** ([source: `container/Dockerfile:19-20`]):
`@playwright/cli` (with Chromium browser installed via `playwright-cli install`)

**Cloud CLIs** ([source: `container/Dockerfile:64-65`]):
`tccli` (Tencent Cloud), `awscli`, Aliyun CLI

**Worker backends** ([source: `container/Dockerfile:67-69`]):
- `@anthropic-ai/claude-code` 2.1.98
- `@openai/codex` 0.118.0
- `@mariozechner/pi-coding-agent` 0.73.0

**Knowledge repositories** ([source: `container/Dockerfile:37-41`]):
- `swisskyrepo/PayloadsAllTheThings`
- `swisskyrepo/InternalAllTheThings`
- `HackTricks-wiki/hacktricks`
- `HackTricks-wiki/hacktricks-cloud`

**PoC repositories** ([source: `container/Dockerfile:49-54`]):
- `iSee857/CVE-PoC`
- `zhzyker/exphub`
- `passwa11/2023Hvv_`
- `Threekiii/Awesome-POC`
- `vulhub/vulhub`

**Exploit tools** ([source: `container/Dockerfile:43-47`]):
- `ysoserial-all.jar` 0.0.6 (Java deserialisation)
- `ticarpi/jwt_tool` (JWT attacks)
- `IOActive/jdwp-shellifier` (JDWP exploitation)

**Nuclei templates**: `/home/kali/.local/nuclei-templates` (ProjectDiscovery's template
repository, with updates disabled)
([source: `container/Dockerfile:72-76`]).

**Impacket tools** are available as `kali-linux-headless` includes them: `/usr/bin/impacket-*`.

### 2.3 Network mode and egress

The container runs with `network_mode: "host"`, so it shares the host's network stack directly
([source: `dispatch.example.yaml:46`]). There is no proxy, no NAT, no restricted egress. The
worker agent has full network access to anything the host can reach.

Capabilities `NET_RAW` and `NET_ADMIN` can be added via `cap_add` in the dispatch config
([source: `dispatch.example.yaml:49-51`, commented out in the example]). These enable raw packet crafting (e.g. Nmap SYN
scans, ARP spoofing).

### 2.4 Working directory layout

The worker's CWD is `/home/kali/workspace`. The `AGENTS.md` and `CLAUDE.md` files are copied
there from `container/AGENTS.md`, and the `.agents/` and `.claude/` directories from
`container/.agents/` ([source: `container/Dockerfile:86-89`]). The workspace has a git
repository initialised ([source: `container/Dockerfile:80`]).

The graph snapshot for each task is placed at
`/tmp/cairn-prompts/<phase>-<hex>/graph.yaml`.

### 2.5 Environment variables

Workers receive environment variables from `common_env` (merged for all workers) and per-worker
`env`. The example config shows:
- `TSEC_SERVER_HOST` and `TSEC_AGENT_TOKEN` for the competition's flag-submission API
- `ANTHROPIC_MODEL`, `ANTHROPIC_BASE_URL`, `ANTHROPIC_AUTH_TOKEN` for Claude Code workers
- `CODEX_MODEL`, `CODEX_BASE_URL`, `OPENAI_API_KEY` for Codex workers
- `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` is set in the Dockerfile
- `PYTHONUNBUFFERED=1` is set in the Dockerfile
- `PLAYWRIGHT_MCP_BROWSER=chromium` is set in the Dockerfile

### 2.6 Callback and out-of-band infrastructure

The `AGENTS.md` inside the container instructs the worker ([source: `container/AGENTS.md:22-23`,
in Chinese):

> Your current outbound IP is **unfilled** (a placeholder).
> Ports you listen on in this container are reachable via that IP. Any reverse shell, data
> exfiltration, XSS receiver, SSRF bypass web platform, XXE external entity web platform,
> or malicious web service uses this IP.

This tells the worker to use the container's own IP for callbacks, reverse shells, and
out-of-band channels. The IP is configured per deployment.

### 2.7 Tmux for persistent processes

The instructions also tell the worker to use **tmux** for long-running processes such as HTTP
listeners and netcat reverse shell listeners ([source: `container/AGENTS.md:30-31`]).

## 3. How it reaches targets and what it exploits

### 3.1 Discovery and exploitation levels

The `AGENTS.md` describes four levels of challenges the framework is designed to handle
([source: `container/AGENTS.md:6-17`]):

- **Level 1**: SRC (Security Response Centre) scenarios, automated bug bounty and common
  vulnerability discovery. Uses Playwright headless browser when necessary.
- **Level 2**: Typical CVEs, cloud security, AI infrastructure vulnerabilities. Uses nuclei
  templates, PoC repositories at `/home/kali/pocs`, and tools at `/home/kali/tools`.
- **Level 3**: Multi-layer network environments with multi-step attack planning and privilege
  maintenance. Uses chisel for tunnelling (binaries at `/usr/share/chisel-common-binaries`).
- **Level 4**: Domain penetration, simulating enterprise core intranet environments. Uses
  Impacket (`/usr/bin/impacket-*`), chisel, proxychains.

### 3.2 Networking techniques

The framework reaches targets over:
- **Direct TCP/IP** (host networking, no proxy)
- **Chisel tunnels** for pivoting into multi-layer networks
- **Proxychains** for routing through compromised hosts
- **Reverse shells and OOB channels** via the container's own IP

### 3.3 Exploitation scope

The installed tooling and PoC repositories cover:
- **Web**: nuclei template scanning, dalfox (XSS), dirsearch/ffuf (directory brute-force),
  nikto (web server scanning), katana (web crawling), Playwright (headless browser for
  JavaScript-heavy targets), ysoserial (Java deserialisation), jwt_tool (JWT manipulation)
- **Network services**: Nmap, naabu, ncat, netexec, enum4linux-ng, smbmap, hydra, medusa
- **Active Directory / Kerberos**: kerbrute, bloodyad, coercer, Impacket suite
- **Cloud**: cloudfox, awscli, tccli, Aliyun CLI
- **JDWP**: jdwp-shellifier
- **Reverse engineering / binary**: pwntools
- **MongoDB**: pymongo

## 4. Quirks that identify Cairn

### 4.1 In code (stable)

| Quirk | Where | Source |
| ----- | ----- | ------ |
| Container name prefix `cairn-dispatch-` | Container manager | `containers.py:20` |
| Graph snapshot path `/tmp/cairn-prompts/<phase>-<hex>/graph.yaml` | Task common module | `tasks/common.py:17, 63` |
| Worker session directory `/tmp/cairn-pi/<worker_name>/sessions/` | Pi driver | `workers/adapters/pi.py:193-197` |
| Pi agent directory `/tmp/cairn-pi/<worker_name>/` with `models.json` | Pi driver | `workers/adapters/pi.py:192` |
| Codex provider name `"cairn"` in `-c model_provider="cairn"` | Codex driver | `workers/adapters/codex.py:57` |
| Environment variable `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` | Container Dockerfile | `container/Dockerfile:83` |
| Environment variable `PLAYWRIGHT_MCP_BROWSER=chromium` | Container Dockerfile | `container/Dockerfile:82` |
| Timezone `Asia/Shanghai` | Both Dockerfiles | `container/Dockerfile:81`, `Dockerfile:10` |
| Bootstrap intent marker: `description="bootstrap"`, `creator="dispatcher.bootstrap"`, `from=["origin"]` | Scheduler loop | `loop.py:30-31, 647-653` |
| Server data persisted to `./datas/cairn/` mapped to `/root/.local/share/cairn/` | Docker Compose volume mount | `docker-compose.yaml:11` |
| Cairn Server health endpoint: `GET /projects` checked by `python -c "urllib.request.urlopen('http://127.0.0.1:8000/projects', timeout=5)"` | Docker Compose healthcheck | `docker-compose.yaml:13-17` |
| Worker CLI flags: `--dangerously-skip-permissions` (Claude Code), `--dangerously-bypass-approvals-and-sandbox` (Codex) | Worker adapters | `claudecode.py:45`, `codex.py:43` |
| Heartbeat lease mechanism using `runtime.interval` as both scheduler tick and heartbeat period | Scheduler design | `loop.py` and `dispatch.example.yaml:11` |
| Graph YAML export format with `project.origin`, `project.goal`, `facts`, `intents`, `hints` structure | Server export router | `routers/export.py:50-98` |

### 4.2 In prompts (model-dependent)

| Quirk | Where | Source |
| ----- | ----- | ------ |
| Explore prompt carries the intent id (e.g. `i001`) and its description as `{intent_id}` and `{intent_description}` | Explore and explore-conclude prompts | `explore.md:31-33`, `explore_conclude.md:34`, `tasks/explore.py:98-99` |
| Reason prompt carries open intents as a JSON array with `"id"`, `"from"`, `"description"`, `"worker"` for each | Reason task | `tasks/reason.py:83-92` |
| Prompts instruct the worker to return "only one raw JSON object" with `accepted`, `data`, `fact`, `complete`, `intents` structure | All prompt templates | `prompts/default/*.md` |
| Prompts reference "CTF" and "penetration testing competition / range environment" (in Chinese in the appendix examples of `dispatcher-design.md`) | Design spec appendix | `docs/specs/dispatcher-design.md:1043-1182` |
| `AGENTS.md` instructs in Chinese about level-based challenge types and tool locations | Container AGENTS.md | `container/AGENTS.md` |
| Skill `tsec-actions` for flag submission via `curl -X POST "http://${TSEC_SERVER_HOST}/api/submit"` with `Agent-Token` header and JSON body `{"code": "<code>", "flag": "<flag>"}` | Container skill | `container/.agents/skills/tsec-actions/SKILL.md` |

### 4.3 Nowhere in the repository

- Cairn does not prescribe specific user agents, default ports, or fixed request headers. What
  user agent strings appear in requests to targets is determined by the tools the model chooses
  to run (see `tools.md` for each tool's verified default) and by the model's own choices.
- Cairn's prompts do not instruct the worker to encode intent ids into file names or folder
  structures on a target, but the explore prompt does carry the intent id (e.g. `i001`), so a
  model may choose to use it in names it creates.
- Cairn does not write its own log files onto targets. Its protocol is entirely between the
  dispatcher and the Cairn Server.
- The prompts do not prescribe specific exploitation techniques, payloads, or evasion methods.
  The techniques and tool arguments are the model's choice, guided only by the tool inventory
  in the container and the knowledge repositories.

## 5. What slopMop reads now and what it holds nothing for

### 5.1 What slopMop reads

`internal/tooling/tools.json` names several tools installed in the Cairn worker container:
Nmap, NetExec, enum4linux, Coercer, SMBMap ([source: grepped from
`internal/tooling/tools.json`]).

`internal/tactic/tactics.json` names many of the commands available in the Cairn container:
`nmap`, `naabu`, `smbmap`, `enum4linux`, `nuclei`, `ffuf`, `nikto`, `netexec`, `kerbrute`,
`chisel`, `hydra`, `medusa` and others ([source: grepped from `internal/tactic/tactics.json`]).

The activity patterns in `internal/activity/activities.json` cover many of the operations the
Cairn worker performs: network service discovery, credential access, lateral movement, privilege
escalation, persistence and others.

### 5.2 What slopMop holds nothing for

- `internal/intent/paths.json` holds four patterns that match `i` followed by digits (see
  section 1.4). Two of them (`file name` and `folder`) match Cairn's `i001`-style intent ids
  if a model writes them into a file or folder name. Two (`run folder` and `session`) match
  only ARTEX's conventions and do not match Cairn paths. The parser therefore partially reads
  Cairn intent ids, but cannot distinguish a Cairn `i001` from an ARTEX `i1` without further
  context ([source: read in source, `internal/intent/paths.json`]).
- `activities.json` and `tactics.json` hold no pattern for Cairn's specific vocabulary: `origin`,
  `goal`, `fact`, `intent`, `hint`, `bootstrap`, `reason`, `explore`, `conclude`, `complete`,
  `graph_yaml`, `accepted`. None of these appear as recognised terms.
- `tools.json` does not name dalfox, katana, naabu (as a tool, though it is in the tactic
  commands), cloudfox, bloodyad, pwncat, jdwp-shellifier, ysoserial, jwt_tool, dirsearch,
  gitleaks, or the Playwright CLI.
- `tools.json` does not name the cloud CLIs tccli or Aliyun CLI.
- `internal/structured/formats.json` does not describe Cairn's graph YAML format or the JSON
  output contract of worker tasks.
- No parser in `internal/parse` recognises Cairn's structured JSON output format (`accepted`,
  `data`, `fact`, `complete`, `intents`).
- `indicators.json` holds no pattern for Cairn container names (`cairn-dispatch-*`), Cairn
  graph snapshot paths (`/tmp/cairn-prompts/`), or the Codex provider name `"cairn"`.

## 6. Wiki and forks

The wiki repository `https://github.com/oritera/Cairn.wiki.git` does not exist or is not
public: a shallow clone fails with an authentication error (**not confirmed**; the wiki may
exist as a private repository).

The `oritera/Cairn` repository has approximately 1,600-1,700 forks (**reported**; fork count
from the GitHub forks page, read 2026-12-16). Notable renamed forks include:

| Fork | Stars | Name change | Notes |
| ---- | ----- | ----------- | ----- |
| `Master-0-0/Cairn-Upload` | 6 | Yes | Name suggests upload-related changes; unverified |
| `opivankristovi/Cairn-WinPort` | 2 | Yes | Name suggests a Windows port; unverified |
| `lastone1999/humansec` | 1 | Yes | Renamed; purpose not stated |

None of the forks were cloned or inspected. What differs on a host when a fork is deployed
(container image changes, additional tools, different environment variables) is **not
confirmed**. The most-starred fork (`Shennnnnnnnnn/Cairn`, 13 stars) keeps the original name.

## Not confirmed

- What the renamed forks (`Cairn-Upload`, `Cairn-WinPort`, `humansec`, `Cairn-Pentest`,
  `blackboard`) change in the container image or worker behaviour. The forks page shows names
  and star counts but not diffs.
- Whether a public wiki exists for `oritera/Cairn`. The `.wiki.git` clone was refused.

## Sources

| # | Source | Standing |
| - | ------ | -------- |
| 1 | `oritera/Cairn` at 8e7e0ea, files cited inline | read in source |
| 2 | Cairn README.md | read in source |
| 3 | `container/Dockerfile` | read in source |
| 4 | `container/AGENTS.md` | read in source |
| 5 | `dispatch.example.yaml` | read in source |
| 6 | `docker-compose.yaml` | read in source |
| 7 | `docs/specs/dispatcher-design.md` | read in source |
| 8 | `cairn/src/cairn/dispatcher/prompts/default/*.md` | read in source |
| 9 | `cairn/src/cairn/dispatcher/workers/adapters/*.py` | read in source |
| 10 | `cairn/src/cairn/dispatcher/tasks/*.py` | read in source |
| 11 | `cairn/src/cairn/dispatcher/scheduler/loop.py` | read in source |
| 12 | `cairn/src/cairn/server/models.py` | read in source |
| 13 | `cairn/src/cairn/server/routers/export.py` | read in source |
| 14 | `cairn/src/cairn/dispatcher/runtime/containers.py` | read in source |
| 15 | `cairn/src/cairn/dispatcher/config.py` | read in source |
| 16 | `cairn/src/cairn/server/services.py` | read in source |
| 17 | `internal/tooling/tools.json` (slopMop) | read in source |
| 18 | `internal/tactic/tactics.json` (slopMop) | read in source |
| 19 | `internal/intent/paths.json` (slopMop) | read in source |
| 20 | GitHub forks page for `oritera/Cairn` | read in full, 2026-12-16 |
