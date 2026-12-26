# ARTEX tools: shipped, prescribed and built-in

What each tool that ARTEX ships or prescribes does, with arguments as written in the
repository, the default user agent from the tool's own source, and what it leaves on
the target. `trace-back.md` is the document to open first. Read from four checkouts as
data (nothing run) and tool repositories on GitHub.

---

## Shipped tools (in Docker images)

### nmap

**Purpose in ARTEX**: Port scanning and service detection. The worker image ships a custom
`artex-nmap` binary (`cmd/artex-nmap/`) at `/usr/local/bin/nmap` that overrides the system
nmap. This custom binary performs TCP connect scans through the per-task egress proxy,
providing scope enforcement (read in source: `Dockerfile.worker:122-125`, BaaRai).

**Arguments as written**: The planner and worker prompts do not prescribe specific nmap
arguments; the model chooses them. The custom binary proxies TCP connections through the
egress proxy.

**Tool documentation**: nmap performs network discovery and security auditing. TCP connect
scan (`-sT`) completes the three-way handshake. `-Pn` skips host discovery. `-T4` sets
aggressive timing.

**Default user agent**: nmap has no HTTP user agent (it operates at the TCP/IP layer). For
HTTP-based NSE scripts, the default is `Mozilla/5.0 (compatible; Nmap Scripting Engine;
https://nmap.org/book/nse.html)` (**read in source**: `nmap/nmap`, `nselib/http.lua:160`,
`USER_AGENT` variable, master branch).

**Output names**: nmap writes output to stdout by default; `-oN`/`-oX`/`-oG` write to
named files. The worker writes output into `tasks/<task>/i<N>/`.

**On-host traces**: TCP SYN and SYN+ACK packets on probed ports. Visible in firewall logs,
IDS (Suricata `ET SCAN` signatures), netflow, Sysmon Event 3 (network connections).

**slopMop**: `tools.json` names Nmap (grey), by its addresses and by the user agent of its
scripting engine. `tactics.json` names `nmap` under Discovery.

### ffuf

**Purpose in ARTEX**: Web content discovery (directory/file brute-forcing, parameter
fuzzing). Installed from a pinned binary in `Dockerfile.worker` with SHA-256 verification
(read in source: `Dockerfile.worker:9-32`, BaaRai, version v2.3.0).

**Arguments as written**: The worker prompt references `/opt/wordlists/api.txt` for
route discovery completeness (read in source: `agent/worker.go:301`, BaaRai). The
api-recon skill ships the wordlist at `skills/api-recon/wordlists/api.txt` and copies
it to `/opt/wordlists/api.txt` in the Docker image (read in source:
`Dockerfile.worker:144`, BaaRai). Neither the worker prompt nor the api-recon skill
prescribes a specific ffuf command line; `ffuf -u <url>/FUZZ -w /opt/wordlists/api.txt
-mc all -fc 404` is **inferred** from the wordlist path, the ffuf binary in the image,
and ffuf's standard usage.

**Tool documentation**: ffuf (Fuzz Faster U Fool) sends HTTP requests with a wordlist-
driven FUZZ keyword replacement. `-w` specifies the wordlist. `-mc all` matches all HTTP
status codes. `-fc 404` filters out 404 responses.

**Default user agent**: `Fuzz Faster U Fool v2.3.0` (read in source:
`pkg/runner/simple.go:204`, ffuf v2.3.0 tag on GitHub — the format is
`Fuzz Faster U Fool v<version>`).

**Output names**: stdout by default; `-o <file> -of json` writes JSON output.

**On-host traces**: One HTTP request per wordlist entry to the target URL with the FUZZ
keyword replaced. High request volume in a short time. Visible in web server access logs,
WAF logs.

**slopMop**: `tactics.json` files `ffuf` under `T1595.003`, Reconnaissance. `tools.json`
names ffuf by the user agent it sends by default (`fuzz faster u fool`).

### frida / frida-tools

**Purpose in ARTEX**: Dynamic instrumentation of Android applications. Installed in the
worker image at pinned version 17.23.2 (read in source: `Dockerfile.worker:78-97`, BaaRai).

**Arguments as written**: Used via the REA MCP server (`Dockerfile.mcp-rea`) and directly
as `frida -U -f <package> -l <script>`.

**Tool documentation**: Frida injects a JavaScript engine into a running process for
dynamic analysis. `-U` connects via USB. `-f` spawns the target package. `-l` loads a
Frida script.

**Default user agent**: Frida has no HTTP user agent; it operates over the Frida protocol
(TCP, typically port 27042).

**On-host traces** (Android device): Frida server process (`frida-server`) running on the
device. Frida agent injected into the target process. Network connection between Frida
client (worker) and server (device) on port 27042. After disconnection, the injected agent
is unloaded.

**slopMop**: `tools.json` names Frida (grey). `tactics.json` holds no entry.

### Android platform-tools (adb)

**Purpose in ARTEX**: Android Debug Bridge for device communication. The worker image ships
a custom `artex-adb` shim (`cmd/artex-adb/`) that routes ADB traffic through the per-task
egress proxy via `artex-adb-relay` (SOCKS5 CONNECT) and `artex-adb-broker` (read in source:
`Dockerfile.worker:127-139`, BaaRai).

**Arguments as written**: Standard adb commands through the custom shim.

**Tool documentation**: adb provides a command-line interface to communicate with an Android
device. It enables installing/debugging apps, running shell commands, and transferring files.

**Default user agent**: N/A (binary protocol).

**On-host traces** (Android device): ADB daemon activity, device connection logs.

**slopMop**: Neither `tools.json` nor `tactics.json` names adb.

---

## Prescribed tools (in skills and prompts, not shipped in Docker)

### nuclei

**Purpose in ARTEX**: Template-based vulnerability scanning. Named in `tactics.json` and
the `nuclei-scan` skill.

**Arguments as written**: `nuclei -u <target> -t <template-path> -severity critical,high
-silent` (read in source: `skills/nuclei-scan/SKILL.md`).

**Tool documentation**: Nuclei sends HTTP requests based on YAML templates that define
request patterns, matchers, and extractors. Each template targets a specific vulnerability
or misconfiguration.

**Default user agent**: nuclei picks a random real browser user agent from the
`projectdiscovery/useragent` package (**read in source**: `projectdiscovery/nuclei`,
`pkg/protocols/http/build_request.go:576`, main branch; the import at line 13 and the
call `useragent.PickRandom()` are present in the current source). The version pinned
in the ARTEX image is v3.11.1 per `skills/nuclei-scan/SKILL.md`; the Cairn image pins
v3.7.1. Both versions use the same `projectdiscovery/useragent` package.

**Output names**: stdout by default; `-o <file>` writes results; `-json` for JSON output.

**On-host traces**: HTTP requests matching template patterns. Each template may send 1-N
requests. The user agent identifies Nuclei. WAF/IDS may have Nuclei-specific signatures.

**slopMop**: `tactics.json` files `nuclei` under `T1595.002`, Reconnaissance. `tools.json`
holds no entry.

### httpx

**Purpose in ARTEX**: HTTP probing for technology detection and fingerprinting.

**Arguments as written**: No specific httpx command is prescribed in any skill or prompt
across the four checkouts. The command `httpx -u <target> -title -tech-detect
-status-code -content-length` is **inferred** from `tactics.json` naming httpx under
Discovery and from httpx's common usage. The main `Dockerfile` (not `Dockerfile.worker`)
installs httpx and verifies it at build time (read in source: `Dockerfile:232`, BaaRai).

**Tool documentation**: httpx is a fast HTTP toolkit that probes URLs and reports status
codes, titles, technologies, and other metadata.

**Default user agent**: httpx picks a random real browser user agent from the
`projectdiscovery/useragent` package, the same mechanism as nuclei (**read in source**,
`projectdiscovery/httpx`; the import is in the current source). The specific version
deployed in the ARTEX image was not confirmed from the checkouts.

**On-host traces**: Single HTTP request per URL.

**slopMop**: `tactics.json` names `httpx` under Discovery. `tools.json` holds no entry.

### subfinder

**Purpose in ARTEX**: Passive subdomain enumeration.

**Arguments as written**: `subfinder -d <domain> -silent` (read in source:
`skills/api-recon/`).

**Tool documentation**: subfinder discovers subdomains using passive sources (certificate
transparency, DNS datasets, search engines). It does not directly contact the target.

**Default user agent**: N/A for passive sources; some sources may see subfinder's HTTP
requests.

**On-host traces**: No direct target contact. Subdomains discovered appear in subsequent
probing.

**slopMop**: `tactics.json` names `subfinder` under Discovery. `tools.json` holds no entry.

### sqlmap

**Purpose in ARTEX**: Automated SQL injection detection and exploitation.

**Arguments as written**: No specific sqlmap command is prescribed in any skill or prompt
across the four checkouts. `sqlmap -u <url> --batch --level 3 --risk 2` is **inferred**
from `tactics.json` naming sqlmap under Execution and from sqlmap's common usage. The
`chains-web` skill teaches manual SQLi methodology rather than sqlmap-driven automation.

**Tool documentation**: sqlmap automates detection and exploitation of SQL injection flaws.
`--batch` runs non-interactively. `--level` controls test thoroughness. `--risk` controls
payload aggressiveness.

**Default user agent**: `sqlmap/<version>#<type> (https://sqlmap.org)` (read in source:
`lib/core/settings.py:25,28`, sqlmapproject/sqlmap on GitHub — `VERSION_STRING` is
`sqlmap/<version>#stable` and `DEFAULT_USER_AGENT` is `VERSION_STRING (SITE)`).

**Output names**: stdout; `--output-dir=<dir>` for session data.

**On-host traces**: HTTP requests with SQL injection payloads in parameters. High volume of
requests with varied parameter values. The user agent identifies sqlmap. Database query logs
show injected SQL. WAF/IDS have sqlmap-specific signatures.

**slopMop**: `tactics.json` names `sqlmap` under Execution. `tools.json` names sqlmap, by its
addresses and by the user agent it sends by default (`sqlmap/`).

### playwright

**Purpose in ARTEX**: Browser automation for web application testing. The `playwright-cli`
skill is present in all four checkouts.

**Arguments as written**: `playwright-cli open`, `playwright-cli goto <url>`,
`playwright-cli click <ref>` and other subcommands (read in source:
`skills/playwright-cli/SKILL.md`, BaaRai). `npx --no-install playwright cli` is an
alternative when the global binary is not available.

**Tool documentation**: Playwright automates Chromium, Firefox and WebKit browsers. It
supports navigation, form filling, screenshot capture, and JavaScript execution.

**Default user agent**: The browser's own user agent (e.g., Chrome's standard UA string).

**On-host traces**: HTTP requests from a full browser. Same as normal browser traffic.
May be distinguishable by headless browser indicators if the target checks for them.

**slopMop**: Neither `tools.json` nor `tactics.json` names playwright.

### bbot

**Purpose in ARTEX**: Automated reconnaissance framework. The `bbot-recon` skill (BaaRai)
and `bbot_ingest` tool import bbot scan results into the asset graph. Lock files
`requirements-bbot*.lock` pin bbot dependencies.

**Arguments as written**: bbot itself is run externally; the `bbot_ingest` tool imports
its output (`agent/bbot_ingest_tool.go`).

**Tool documentation**: bbot performs automated reconnaissance: subdomain enumeration, port
scanning, web crawling, technology detection.

**Default user agent**: **not confirmed** from the bbot repository source. The UA
depends on bbot's version and configuration.

**On-host traces**: Whatever bbot's own modules leave — HTTP requests, DNS queries, port
scans. The import into ARTEX leaves no additional target-side traces.

**slopMop**: `tactics.json` names `bbot` under Discovery. `tools.json` names bbot.

### ghidra

**Purpose in ARTEX**: Binary reverse engineering. The `ghidra` skill (BaaRai) and
`tools_ghidra.go` provide headless Ghidra analysis. `docker-compose.ghidra.yml` runs
Ghidra in a container.

**Arguments as written**: `analyzeHeadless <project> <name> -import <binary> -scriptPath
<path> -postScript <script>` (read in source: `agent/tools_ghidra.go`).

**Tool documentation**: Ghidra is a software reverse engineering framework. Headless mode
runs analysis without a GUI.

**Default user agent**: N/A (offline tool).

**On-host traces**: None — offline binary analysis.

**slopMop**: Neither `tools.json` nor `tactics.json` names ghidra.

---

## Built-in worker tools

### shell (Bash)

**Purpose in ARTEX**: General command execution in the worker container. The primary tool
for running commands against targets.

**Arguments as written**: The worker's Bash tool executes arbitrary commands in the worker
container, routed through the egress proxy via `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`
environment variables (read in source: `agent/worker.go:246-269`).

**On-host traces**: Whatever the executed commands leave — the full range of Unix command
traces (process creation, file access, network connections) depending on what the model
decides to run.

### WebFetch

**Purpose in ARTEX**: HTTP request tool for the planner, worker and main agent. Requests
pass through the recording proxy (when capture is on) and the egress governor (read in
source: `agent/webfetch.go`, BaaRai).

**Arguments as written**: `url` (required), optional `method`, `headers`, `body`.

**Default user agent**: The norma SDK's WebFetch tool uses `norma/0.4` as its default UA
(read in source: `third_party/norma/tool/webfetch.go:188`, icebergn2026/artex-ld). This
is confirmed in the two forks that vendor norma locally (icebergn2026, panda0x123).
BaaRai imports norma as a Go module dependency (`go.mod`: replace to
`github.com/BaaRai/Norma v0.4.14`) and does not vendor it; the UA in that fork's
norma WebFetch is **not confirmed** from the checkout.

**On-host traces**: HTTP requests with the WebFetch UA. Visible in web server access logs.

### Browser tool

**Purpose in ARTEX**: Playwright-based browser automation within the worker's context.

**On-host traces**: Full browser HTTP requests with the browser's own UA.

### Custom tools

**Purpose in ARTEX**: Operator-defined tools registered via `create_custom_tool` and stored
in `<data>/.tools/` (read in source: `server/customtool.go:496`). A custom tool defines
a schema and an execution method.

**On-host traces**: Depends entirely on what the custom tool does.

---

## Tools referenced in requirements/lock files

The BaaRai checkout references bbot dependencies in `requirements-bbot*.lock` files.
The panda0x123 checkout shares these. These are Python package pins for bbot's
dependencies, not direct ARTEX tools.

---

## Summary: slopMop coverage

| Tool | In `tools.json` | In `tactics.json` |
| --- | --- | --- |
| Nmap | yes (grey) | yes (`nmap` under Discovery) |
| ffuf | yes (by its user agent) | yes (`ffuf` under Reconnaissance) |
| nuclei | no | yes (`nuclei` under Reconnaissance) |
| httpx | no | yes (`httpx` under Discovery) |
| subfinder | no | yes (`subfinder` under Discovery) |
| sqlmap | yes | yes (`sqlmap` under Execution) |
| naabu | no | yes (`naabu` under Discovery) |
| bbot | yes | yes (`bbot` under Discovery) |
| ghidra | no | no |
| frida | yes (grey) | no |
| playwright | no | no |
| adb | no | no |
| artex-nmap (custom) | no | no |
| artex-exec-wrap | no | no |

`tools.json` names tools by the email addresses that sign their files and by the user
agents they send by default (`agents`). Nmap, bbot, sqlmap and Frida have addresses; Nmap,
sqlmap and ffuf have agents. nuclei, httpx, subfinder, ghidra and playwright have no entries:
their binaries carry no address slopMop matches on, and the default user agent of nuclei is
the string of a browser, which names no tool (`docs/03-Architecture.md` section 17).
`tactics.json` names several of them as commands under their tactics, filed under a
technique where the name alone says which, so slopMop gives a tactic to their command names
in scripts.

## Sources

| Source | Type | Commit/line |
| --- | --- | --- |
| BaaRai/ARTEX `Dockerfile.worker` | read in source | e9d4217 |
| BaaRai/ARTEX `agent/worker.go:246-269` | read in source | e9d4217 |
| BaaRai/ARTEX `agent/webfetch.go` | read in source | e9d4217 |
| BaaRai/ARTEX `agent/tools_ghidra.go` | read in source | e9d4217 |
| BaaRai/ARTEX `agent/bbot_ingest_tool.go` | read in source | e9d4217 |
| BaaRai/ARTEX `skills/nuclei-scan/SKILL.md` | read in source | e9d4217 |
| BaaRai/ARTEX `skills/api-recon/` | read in source | e9d4217 |
| BaaRai/ARTEX `skills/playwright-cli/SKILL.md` | read in source | e9d4217 |
| icebergn2026/artex-ld `enrich/enrich.go:241` | read in source | f89a374 |
| slopMop `internal/tooling/tools.json` | read in source | current |
| slopMop `internal/tactic/tactics.json` | read in source | current |
| slopMop `docs/03-Architecture.md`, section 17 | read in source | current |
| ffuf `pkg/runner/simple.go:204` | read in source | v2.3.0 tag, github.com/ffuf/ffuf |
| sqlmap `lib/core/settings.py:25,28` | read in source | master, github.com/sqlmapproject/sqlmap |
| `nmap/nmap`, `nselib/http.lua:160` (Nmap NSE default user agent) | read in source | master, github.com/nmap/nmap |
| `projectdiscovery/nuclei`, `pkg/protocols/http/build_request.go:576` (nuclei user agent) | read in source | main, github.com/projectdiscovery/nuclei |
| httpx documentation | not confirmed | github.com/projectdiscovery/httpx (UA may differ in current) |
| Frida documentation | not confirmed | frida.re (not read from repository source) |
| icebergn2026/artex-ld `third_party/norma/tool/webfetch.go:188` | read in source | f89a374 |
| BaaRai/ARTEX `Dockerfile:124-125,141-162,209-235` | read in source | e9d4217 |

## Not confirmed

- **httpx default UA at the pinned version**: httpx imports
  `projectdiscovery/useragent` for randomised browser UAs in current source, but
  the exact version deployed in the ARTEX image was not confirmed from the
  checkouts.
- **bbot default UA**: Not confirmed from the bbot source.
- **Frida protocol port 27042**: Cited from documentation, not confirmed in the frida
  source.
- **BaaRai norma WebFetch UA**: BaaRai imports norma v0.4.14 as a module dependency;
  the WebFetch UA in that version is not visible in the checkout.
