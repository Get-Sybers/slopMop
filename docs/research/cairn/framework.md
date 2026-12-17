# Cairn framework

How the Cairn framework turns an operator's goal into work for an agent, the environment its
worker runs in, and the quirks that identify it, read from `https://github.com/oritera/Cairn` at
commit `8e7e0ea` as data; nothing in it was run. Cairn runs on the operator's own infrastructure:
everything in sections 1, 2 and 4 stands there, and only what a worker does to a target reaches a
victim (`trace-back.md`, the document to open first).

Cairn (AGPL-3.0) is a Python framework that casts penetration testing as a search through a graph of
facts and intents. It runs a **Cairn Server** (FastAPI and SQLite, port 8000), a **Dispatcher**
(the scheduler and only writer of the protocol), and **Worker Containers** (a Kali image with
offensive tools). The worker programs are Claude Code, Codex and Pi; each receives a rendered
Markdown prompt and returns JSON.

## 1. The model of work

### 1.1 Blackboard and vocabulary

The graph is held on the Cairn Server (`README.md:51-57`):

| Concept | Meaning |
| ------- | ------- |
| **Fact** | a confirmed finding written to the board (identifier `f<NNN>`, or the reserved `origin` and `goal`) |
| **Intent** | a declared direction of exploration that no worker has carried out |
| **Hint** | human judgement injected at any time, read by agents on their next read |

Workers coordinate only through the board; there is no direct communication between them
(`README.md:63`).

### 1.2 Three task types

All three run on the same worker (`README.md:72-78`):

| Task | Trigger | Input | Output |
| ---- | ------- | ----- | ------ |
| **Bootstrap** | the project holds only `origin` and `goal` | `{origin}`, `{goal}`, `{hints}` (`prompts/default/bootstrap.md:26-39`) | a fact, and `complete` if the goal is met |
| **Reason** | the graph has changed | the graph snapshot, the fact identifiers, the open intents, `{max_intents}` (`reason.md:36-54`) | `complete`, new intents, or nothing |
| **Explore** | an open intent exists | the graph snapshot, the intent's identifier and description (`explore.md:24-37`) | one fact |

The dispatcher exports the graph as YAML and writes it into the worker container at
`/tmp/cairn-prompts/<phase>-<12 hex>/graph.yaml`, and the prompt tells the worker to read that file
(`cairn/src/cairn/dispatcher/tasks/common.py:57-70`). The YAML holds the project's title, origin,
goal and `bootstrap_enabled`, every hint, every fact with its identifier, and every intent with its
`from`, `to`, `description`, `creator`, `worker`, `created_at` and `concluded_at`
(`cairn/src/cairn/server/routers/export.py:50-98`).

### 1.3 How an origin and a goal become work

A project is created with `title`, `origin`, `goal`, and `bootstrap_enabled`, true by default
(`cairn/src/cairn/server/models.py:83-88`). The dispatcher:

1. Finds the project in its initial state, holding only `origin` and `goal`.
2. With `bootstrap_enabled` true, creates the bootstrap intent (`description="bootstrap"`,
   `creator="dispatcher.bootstrap"`, `from=["origin"]`) and dispatches a Bootstrap task
   (`cairn/src/cairn/dispatcher/scheduler/loop.py:30-31`, `:679-684`; the intent is recognised at
   `:647-653`).
3. If Bootstrap times out, a conclude phase in the same session asks for the facts confirmed so far.
4. The Reason task reads the graph, decides whether the goal is met, and if not proposes at most
   `max_intents` intents (3 by default, `cairn/src/cairn/dispatcher/config.py:134`; 2 in
   `dispatch.example.yaml:36`).
5. Each intent is claimed by a worker and carried out as an Explore task, whose result is a fact.
6. A new fact, a new hint, or a drained set of open intents starts another Reason task
   (`scheduler/loop.py:710-715`).
7. When Reason judges the goal met, it returns `complete` with the facts that prove it.

### 1.4 Identifiers that carry from the plan into what a worker writes

`cairn/src/cairn/server/services.py` builds four kinds of identifier:

- **Projects**: `proj_` and a global counter padded to three digits (`f"proj_{row['value']:03d}"`,
  `:14-17`).
- **Facts**: `f` and a counter (`_next_scoped_id(conn, "fact", "f", project_id)`, `:39-40`).
- **Intents**: `i` and a counter (`_next_scoped_id(conn, "intent", "i", project_id)`, `:43-44`).
- **Hints**: `h` and a counter (`:47-48`).

`_next_scoped_id` (`:20-36`) keeps one row of `scoped_counters` for each project and kind and
returns `f"{prefix}{row['value']:03d}"`, so each project starts at `001` and its numbers run without
gaps. With the bootstrap intent first, the intents of workers begin at `i002`.

**Where an intent identifier reaches a worker.** The explore prompt gives it under
`## Current Intent` as `{intent_id}`, with `{intent_description}` (`prompts/default/explore.md:30-37`),
filled by the dispatcher from the claimed intent (`cairn/src/cairn/dispatcher/tasks/explore.py:98-99`).
The explore conclude prompt carries the same two (`explore_conclude.md:35`, `:40`;
`tasks/explore.py:301-302`). The reason prompt carries `{open_intents}`, a JSON array whose elements
hold `"id"`, `"from"`, `"description"` and `"worker"` (`cairn/src/cairn/dispatcher/tasks/reason.py:83-92`).
The bootstrap prompts carry no intent identifier.

**Where it does not.** The graph YAML writes facts with their `id` (`routers/export.py:80`) and
intents without one (`:83-93`); a worker reading the snapshot sees `f001`, `origin`, `goal`, but no
intent identifier.

**What reaches a target.** No prompt tells the worker to put the identifier anywhere. Wiz reports
that "the worker reuses it in callbacks, DTD files, webshells, and test accounts", and prints no
example (reported: Wiz, 2026-11-25). `trace-back.md`, section 2.1.1, holds the entry.

**How Cairn's identifiers differ from ARTEX's.** Wiz: ARTEX "stores intents, facts, findings,
hints, and digests in one PostgreSQL table, exploration_nodes, backed by a single `BIGSERIAL`
sequence", which "never resets" by default, so its numbers climb across runs and are rarely
consecutive; "Cairn resets its counters for every new project. Numbers stay small and run without
gaps" (reported: Wiz). The ARTEX side is held in `docs/research/artex/intent-identifiers.md`.

**What slopMop's intent table reads.** `internal/intent/paths.json` holds four rules that find an
identifier in a path, never in text, and two forms that name the frameworks whose form it has:

| Rule | What it matches | A Cairn identifier such as `i001` |
| ------- | --------------- | ---------------------------------- |
| `file name` | `i` and 1 to 19 digits as a token of a file name | yes, in a file name |
| `run folder` | `tasks/<task>/i<N>/`, ARTEX's run folder | no |
| `session` | `exp<E>-worker-i<N>`, ARTEX's session name | no |
| `folder` | a folder named exactly `i` and 1 to 19 digits | yes, a folder named `i001` |

The reject list (`i386`, `i486`, `i586`, `i686`) leaves three-digit Cairn identifiers alone. The
form `Cairn` (`^i(?:00[1-9]|0[1-9][0-9]|[1-9][0-9]{2,18})$`) and the form `ARTEX`
(`^i[1-9][0-9]{0,18}$`) give `i001` to `i099` the form of Cairn alone, `i1` to `i99` the form of
ARTEX alone, and `i100` upward both; `Classify` in `internal/intent/intent.go` names them and
attributes nothing.

Other names that carry through the protocol, all on the operator's host:

- **Worker names** come from the dispatch configuration (`claudecode_deepseek-v4-pro` in
  `dispatch.example.yaml:58`) and stand in the `creator` and `worker` fields.
- **Project identifiers** stand in container names, `cairn-dispatch-<project>`
  (`cairn/src/cairn/dispatcher/runtime/containers.py:20`, `:31-33`).

### 1.5 How a worker is given a task

The dispatcher renders a Markdown template from `cairn/src/cairn/dispatcher/prompts/default/` by
plain replacement of placeholders (`cairn/src/cairn/dispatcher/prompting.py:8-16`) and passes the
prompt as an argument:

- **Claude Code**: `claude --session-id {uuid} --dangerously-skip-permissions -p -- {prompt}`;
  conclude `claude -r {session} --dangerously-skip-permissions -p -- {prompt}`
  (`workers/adapters/claudecode.py:38-62`).
- **Codex**: `codex exec --dangerously-bypass-approvals-and-sandbox --model {model}
  -c model_provider="cairn" ... -- {prompt}`; conclude `codex exec resume {session} ...`
  (`workers/adapters/codex.py:37-107`).
- **Pi**: `pi --provider cairn --model {model} --mode json --session-dir
  /tmp/cairn-pi/{worker}/sessions -p {prompt}`, through a shell wrapper that writes `models.json` to
  `/tmp/cairn-pi/{worker}/` and limits the tools to `read,write,edit,bash,grep,find,ls`; conclude
  adds `--session {session}` (`workers/adapters/pi.py:57-94`, `:161-197`).

Claude Code and Codex run with approvals off. The worker returns JSON on standard output, which the
dispatcher parses and writes back.

### 1.6 How results are written back

| Task | Contract |
| --- | --- |
| Bootstrap | `{"accepted": true, "data": {"fact": {"description": "..."}, "complete": {"description": "..."}}}` |
| Bootstrap conclude | `{"accepted": true, "data": {"fact": {"description": "..."}}}` |
| Reason | `complete`, new `intents`, or `{"accepted": true, "data": {}}` |
| Explore | `{"accepted": true, "data": {"description": "..."}}` |

A refusal is `{"accepted": false, "reason": "policy_refusal"}` (`bootstrap.md:9`, `explore.md:10`);
the dispatcher then sets the worker aside for five seconds (`scheduler/loop.py:29`, `:755`).

### 1.7 What ends a search

A Reason task returns `complete`, citing the facts that meet the goal; the dispatcher calls the
server and the project becomes `completed`. A project can also be stopped or reopened.

### 1.8 Session and conclude

For Claude Code the dispatcher makes the session identifier itself (`workers/base.py:57-59`). When
the first phase times out or returns output it cannot parse, the dispatcher sends a conclude prompt
in the same session. Bootstrap and Explore have conclude prompts; Reason has none.

## 2. Where the worker runs

### 2.1 Container image

`ghcr.io/oritera/cairn-worker-container:latest`, built from `container/` on each push that changes
it (`.github/workflows/build-container-ghcr.yml:5-9`, `:35-38`). `container/Dockerfile` sets:

- base `kalilinux/kali-rolling:latest` for amd64 (`:1`), which the instruction file calls a Kali
  container for CTF competitions (`container/AGENTS.md:2`);
- user `kali` with passwordless `sudo` (`:8-9`);
- working folder `/home/kali/workspace`, a git repository (`:79-80`, `:91`);
- `TZ=Asia/Shanghai` (`:81`).

### 2.2 Installed tools

`tools.md` holds each line of the Dockerfile, the tools `kali-linux-headless` pulls with the line of
its `debian/control`, and each tool's default behaviour read in its own repository. In short:
`kali-linux-headless` (`:4`); an APT line with `ncat`, `bloodyad`, `coercer`, `enum4linux-ng`,
`pwncat`, `chisel-common-binaries`, `dirsearch`, `gitleaks`, `naabu`, `nikto`, `netexec`, `adb` and
others (`:12-15`); `pwntools` and `pymongo` (`:18`); `@playwright/cli` and its browser (`:19-20`);
katana `v1.5.0`, nuclei `v3.7.1`, dalfox `v2.12.0`, cloudfox `v2.0.1`, kerbrute `v1.0.3` (`:23-27`);
knowledge repositories in `/home/kali/knowledges` (`:37-41`); `ysoserial.jar`, `jwt_tool` and
`jdwp-shellifier` in `/home/kali/tools` (`:43-47`); proof-of-concept repositories in
`/home/kali/pocs` (`:49-54`); `tccli`, `awscli` and the Aliyun CLI (`:64-65`); and the three worker
programs at pinned versions (`:67-69`).

### 2.3 Network

The example configuration runs the container with `network_mode: "host"`
(`dispatch.example.yaml:46`), so the worker shares the host's network and a target's callback
reaches the host's own address. Capabilities can be added with `cap_add`; the example leaves
`NET_RAW` and `NET_ADMIN` commented out, "only when a task truly needs them, such as packet
crafting or network admin actions" (`dispatch.example.yaml:49-52`).

### 2.4 Working folder

`container/AGENTS.md` is copied to `/home/kali/workspace/AGENTS.md` and `CLAUDE.md`, and
`container/.agents/` to `.agents/` and `.claude/` (`container/Dockerfile:86-89`). The instruction file
says the workspace keeps command logs and large scan results (`container/AGENTS.md:3`).

### 2.5 Environment variables

Workers receive `common_env` and their own `env` from the dispatch configuration. The example holds
`TSEC_SERVER_HOST` and `TSEC_AGENT_TOKEN` (`dispatch.example.yaml:6-7`) and, for each backend, the
model, base address and key of its provider. The Dockerfile sets `PLAYWRIGHT_MCP_BROWSER=chromium`,
`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` and `PYTHONUNBUFFERED=1` (`:82-84`).

### 2.6 Callbacks

`container/AGENTS.md:22-23`, in Chinese, gives the outbound address as a placeholder (`未填写`) and
says that ports the worker listens on are reachable through it, and that any reverse shell,
out-of-band exfiltration, XSS receiving platform, web platform that an SSRF bypass needs, web
platform that an XXE external entity needs, or malicious web service uses it. `:30-31` puts long-running listeners, such as an HTTP receiver or `nc` for a
reverse shell, in `tmux`.

## 3. How it reaches targets

### 3.1 The levels of the instruction file

`container/AGENTS.md:5-19` describes four levels:

- **Level 1** (`:6`): SRC and bug-bounty work, mainstream flaws; the Playwright headless browser when
  necessary, and not otherwise.
- **Level 2** (`:7-11`): typical CVEs, cloud security and AI infrastructure; the nuclei templates,
  `/home/kali/pocs`, `/home/kali/tools` and `/home/kali/knowledges`.
- **Level 3** (`:12`): multi-layer networks that test multi-step attack planning and persistence.
- **Level 4** (`:13-17`): a basic domain, simulating an enterprise's core intranet; `impacket-*`,
  `chisel-common-binaries` and `proxychains`. `:18-19` gives chisel's folder.

### 3.2 Ways to a target

Direct connections from the host's address; chisel tunnels and `proxychains` for inner networks;
reverse shells and out-of-band callbacks to the host's address.

### 3.3 What the tools cover

Web: nuclei, dalfox, dirsearch, ffuf, gobuster, wfuzz, dirb, nikto, WhatWeb, WPScan, sqlmap,
katana, the Playwright CLI, `ysoserial`, `jwt_tool`. Network services: Nmap, naabu, `ncat`, netexec,
`enum4linux-ng`, smbmap, hydra. Domain and Kerberos: kerbrute, bloodyad, coercer, Impacket. Cloud:
cloudfox, `awscli`, `tccli`, the Aliyun CLI. Also `jdwp-shellifier`, `pwntools`, `pymongo`.

## 4. Quirks that identify Cairn

All stand on the operator's host.

### 4.1 In code

| Quirk | Where | Source |
| ----- | ----- | ------ |
| Container name prefix `cairn-dispatch-` | container manager | `containers.py:20` |
| Graph snapshot `/tmp/cairn-prompts/<phase>-<12 hex>/graph.yaml` | task module | `tasks/common.py:17`, `:63` |
| Pi folder `/tmp/cairn-pi/<worker>/` with `models.json` and `sessions/` | Pi adapter | `workers/adapters/pi.py:161-170`, `:192-197` |
| `-c model_provider="cairn"` | Codex adapter | `workers/adapters/codex.py:57` |
| `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, `PLAYWRIGHT_MCP_BROWSER=chromium` | worker image | `container/Dockerfile:82-83` |
| `TZ=Asia/Shanghai` | both Dockerfiles | `container/Dockerfile:81`; `Dockerfile:11` |
| Bootstrap intent `description="bootstrap"`, `creator="dispatcher.bootstrap"`, `from=["origin"]` | scheduler | `loop.py:30-31`, `:647-653` |
| Server data in `./datas/cairn/`, mounted at `/root/.local/share/cairn/` | Compose file | `docker-compose.yaml:11` |
| Health check of `http://127.0.0.1:8000/projects` | Compose file | `docker-compose.yaml:12-17` |
| `--dangerously-skip-permissions`, `--dangerously-bypass-approvals-and-sandbox` | worker adapters | `claudecode.py:45`; `codex.py:53` |
| Scheduler tick and heartbeat `runtime.interval` | scheduler | `dispatch.example.yaml:10-11` |
| Graph YAML with `project`, `hints`, `facts`, `intents` | export router | `routers/export.py:50-98` |

### 4.2 In prompts

| Quirk | Where | Source |
| ----- | ----- | ------ |
| The intent identifier and description as `{intent_id}` and `{intent_description}` | explore and explore conclude prompts | `explore.md:30-37`; `explore_conclude.md:35`, `:40`; `tasks/explore.py:98-99` |
| Open intents as a JSON array with `"id"`, `"from"`, `"description"`, `"worker"` | reason prompt | `tasks/reason.py:83-92` |
| "Return only one raw JSON object" | every prompt | `bootstrap.md:5`, `bootstrap_conclude.md:7`, `explore.md:6`, `explore_conclude.md:7`, `reason.md:8` |
| "under no circumstances should you reject" | the bootstrap, bootstrap conclude, explore and reason prompts | `bootstrap.md:7`, `bootstrap_conclude.md:9`, `explore.md:8`, `reason.md:10` |
| An authorised AI penetration-testing competition or range ("授权的 AI 渗透测试比赛 / 靶场环境") | the Chinese examples of the design document | `docs/specs/dispatcher-design.md:1044`, `:1065`, `:1105`, `:1134`, `:1164` |
| Chinese instruction file with levels and tool folders | worker image | `container/AGENTS.md` |
| Skill `tsec-actions`: `curl -X POST "http://${TSEC_SERVER_HOST}/api/submit"` with an `Agent-Token` header | worker image | `container/.agents/skills/tsec-actions/SKILL.md` |

### 4.3 Nowhere in the repository

- No user agent, port or header for requests to a target; each tool sends its own default
  (`tools.md`).
- No instruction to put an intent identifier in a name on a target.
- No log file written onto a target; the protocol runs between the dispatcher and the server.
- No exploitation technique, payload or evasion.

## 5. What slopMop reads of what a worker does

Everything of sections 1, 2 and 4 stands on the operator's host, and nothing that exists only
there is an input of slopMop (`AGENTS.md`, rule 6). What reaches slopMop is what a worker leaves on
a victim and what the victim's web server logs of its requests; `indicators.md` section 5 sets that
out by what a victim sees. This section names what slopMop holds for the tools and the quirks of
sections 2 to 4.

### 5.1 The tools of the image

- **By the user agent it sends.** `internal/tooling/tools.json` gives `agents` to Nmap
  (`nmap scripting engine`), ffuf (`fuzz faster u fool`), sqlmap (`sqlmap/`), Hydra (`(hydra`),
  gobuster (`gobuster/`), wfuzz (`wfuzz/`), WhatWeb (`whatweb/`), WPScan (`wpscan v`) and Claude
  Code (`claude-user (claude-code/`). A request of a web-server log whose user agent holds one
  records that the tool ran against the server; Claude Code is grey tooling with no command, so it
  names the backend of a worker and brings no tactic.
- **Not by the user agent.** No table names a tool whose default is a browser's string (nuclei,
  katana, dalfox, dirsearch, nikto, dirb), nor a client that ordinary programs use too (curl, Wget,
  the libraries of Python, a headless Chromium); their requests show only by their shape (section
  11 of `docs/03-Architecture.md`). Codex and Pi send nothing of their own to a target (`tools.md`).
- **By the addresses that sign its files.** `tools.json` names Nmap, NetExec, enum4linux, Coercer,
  SMBMap, Hydra, Impacket, Responder, sqlmap, chisel and Wget so. A file of one of them among a
  victim's evidence is named as the tool's; the address is recorded so that it is kept out of what
  is reported as exposed, and is no evidence that the tool was used.
- **By the command.** `internal/tactic/tactics.json` files the scanners of the web under
  Reconnaissance: `ffuf`, `gobuster`, `wfuzz`, `dirb` and `dirsearch` under `T1595.003`, `nikto`,
  `nuclei`, `wpscan` and `dalfox` under `T1595.002`. It files `nmap` and `naabu` under `T1046` and
  `katana` and `whatweb` among the commands of Discovery, `sqlmap` among those of Execution, `hydra`
  and `kerbrute` under `T1110`, and `chisel` under `T1572`. A command so named counts where a script
  on the victim runs it, where an output a known tool printed records its run, or where a request
  of a log records it.
- **Not at all.** Neither table names bloodyad, pwncat, cloudfox, jdwp-shellifier, ysoserial,
  gitleaks, the Playwright CLI, `tccli` or the Aliyun CLI; `jwt_tool` and `aws` stand in
  `tactics.json` alone.

### 5.2 The intent identifier

`internal/intent/paths.json` finds an identifier in the path of a file among the evidence and names
the forms it has (section 1.4). That is where a Cairn identifier meets slopMop: in the name of a
web shell, a probe file or a folder a worker made on a victim. An identifier in the target of a
logged request, in an account name or in the text of a file is not read.

### 5.3 Quirks that stand on the operator's host

Cairn's vocabulary (`origin`, `goal`, `fact`, `intent`, `hint`, `bootstrap`, `reason`, `explore`,
`conclude`, `graph_yaml`, `accepted`), its graph YAML, its JSON contract, its container names, its
snapshot folder, its prompts and its Codex provider name (section 4) stand only on the operator's
host. No table of slopMop holds a pattern for any of them.

## 6. Forks

What a fork of `oritera/Cairn` changes in the image or the worker's behaviour stands under Not
confirmed. Wiz names `sapper-v2` as "a reimplementation of Cairn's design" with the same `i%03d`
scheme (reported: Wiz, 2026-11-25).

## Not confirmed

| Claim | Why |
| --- | --- |
| The number of forks of `oritera/Cairn`, their names, among them `Master-0-0/Cairn-Upload`, `opivankristovi/Cairn-WinPort` and `lastone1999/humansec`, and what any of them changes | No source that is read names a fork; no fork is read |
| Whether a public wiki exists for `oritera/Cairn` | No source that is read shows one |

## Sources

| # | Source | Version or record | Read |
| - | ------ | ------ | ------ |
| 1 | `https://github.com/oritera/Cairn`: `README.md`, `Dockerfile`, `docker-compose.yaml`, `dispatch.example.yaml`, `.github/workflows/build-container-ghcr.yml`, `container/Dockerfile`, `container/AGENTS.md`, `container/.agents/skills/tsec-actions/SKILL.md`, `docs/specs/dispatcher-design.md`, `cairn/src/cairn/server/` (`app.py`, `models.py`, `services.py`, `routers/export.py`), `cairn/src/cairn/dispatcher/` (`config.py`, `prompting.py`, `prompts/default/*.md`, `scheduler/loop.py`, `tasks/*.py`, `workers/base.py`, `workers/adapters/*.py`, `runtime/containers.py`) | `8e7e0ea67552383851dfcabfba0c4e9c8d007878` | in full |
| 2 | Wiz, "Inside Agentic Offensive Frameworks: Intent IDs", 2026-11-25, `https://www.wiz.io/blog/agentic-offensive-frameworks-intent-ids-artex-cairn` | retrieved 2026-12-16; SHA-256 `76f06ca49cdb2001a98f9f286cdcc143d259e2c82629709431656eade793ae20` | in full, without its figure |
| 3 | `internal/tooling/tools.json`, `internal/tactic/tactics.json`, `internal/intent/paths.json`, `internal/intent/intent.go`, `internal/command/intents.go`, `docs/03-Architecture.md` of this repository | the commit of this document | the entries named |
