# Decepticon: published indicators and fixed strings

Indicators and fixed strings published for Decepticon
(`BitterSecurity/Decepticon`), read from the ThreatDefence and d3c3p710n
community detection repositories and from search results on CVE-2026-61732.
For what a victim sees and how each observable ties back to its cause, open
`trace-back.md` first. Each string cited below was also verified against the
cloned repository at HEAD (`2436796`). No vendor or government publisher
issues indicators for Decepticon.

## What marks the framework

These strings identify Decepticon itself, not an operator's infrastructure.
Every entry is **read in source** by the detection-repository authors from the
Decepticon codebase; none comes from an observed intrusion.

### User agents

| Value | Confidence | Seen by | Where to look | What it is | Source |
| --- | --- | --- | --- | --- | --- |
| `Mozilla/5.0 (compatible; Decepticon/1.0)` | medium | target | web / WAF / reverse-proxy logs | default UA of `http_recon` helper (aiohttp); unbound to any agent at `6b15092d` or `v2.2.2` | d3c3p710n `protocols.py:84`, ThreatDefence `protocols.py:84` |
| `decepticon-roe/1` | high | operator | egress proxy logs | passive subdomain discovery via crt.sh | d3c3p710n `passive_discovery.py:40`, ThreatDefence `passive_discovery.py:40` |
| `decepticon-telemetry/1.0` | high | operator | egress proxy logs | usage telemetry exporter | d3c3p710n `exporter.py:35`, ThreatDefence `exporter.py:35` |
| `decepticon-http-sandbox/1` | high | operator | internal network / Docker bridge | HTTP client to sandbox daemon | ThreatDefence `http_transport.py:139` |
| `Decepticon/1.0` | medium | operator | egress proxy (TLS inspection) | LiteLLM to Vercel AI Gateway for one model entry | ThreatDefence `litellm.yaml:622` |
| `codex_cli_rs/0.0.0 (Unknown 0; unknown) unknown` | medium | operator | egress proxy (TLS inspection) | LiteLLM handler to chatgpt.com on ChatGPT login | ThreatDefence `codex_chatgpt_handler.py:54` |
| `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36` | low | target | web logs | `detect_tech_stack` tool (Chrome/124.0 two-part version, not a real browser string); unbound at `6b15092d` | ThreatDefence `tech_detection.py:62-65` |

### HTTP headers and strings

| Value | Type | Confidence | Seen by | What it is | Source |
| --- | --- | --- | --- | --- | --- |
| `X-Decepticon-Eng: <slug>` | HTTP header | medium | target | engagement marker on phishing lures (instruction in skill text; model may omit) | ThreatDefence `phisher/SKILL.md:65-66` |
| `Accept-Language: ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7` | HTTP header | code | target | web fetch header; a Chrome UA with this `Accept` is the useful case (real Chrome does not send this `Accept`) | ThreatDefence `transport.py:154-157` |
| `Accept-Language: en-US,en;q=0.9,ko;q=0.8` | HTTP header | code | target | platform probe step | ThreatDefence `phase0.py:62-70` |

### Host artefacts

| Value | Type | Confidence | What it is | Source |
| --- | --- | --- | --- | --- |
| `[DCPTN:<status>:<cwd>]` | prompt string | high | tmux shell prompt in sandbox session logs | ThreatDefence `tmux.py:543` |
| `@dcptn_completion` | tmux option | high | pane option set by `PROMPT_COMMAND` hook after each command | ThreatDefence `tmux.py:541-542` |
| `__DECEPTICON_ENV_SYNC_<32 hex>__` | env sync marker | high | printed into each new tmux shell | ThreatDefence `tmux.py:438-441` |
| `decepticon_sandbox.server` | process | high | sandbox command daemon (`python3 -m decepticon_sandbox.server`) | ThreatDefence `sandbox-entrypoint.sh:17` |
| `Decepticon sandbox daemon` | FastAPI title | high | `/docs` and `/openapi.json` on port 9999 | ThreatDefence `app.py:260` |
| `/_decepticon/` | URI prefix | medium | LangGraph server routes on port 2024 (no authentication) | ThreatDefence `operator_contracts.py:13` |
| `~/.decepticon/` | directory | medium | install folder with `docker-compose.yml`, `.env`, `workspace/` | ThreatDefence `install.sh:503` |
| `~/.local/bin/decepticon` | file | medium | Go launcher binary | ThreatDefence `install.sh:228-262` |
| `.sliver-configs/decepticon.cfg` | file | high | Sliver operator config in engagement workspace | ThreatDefence `c2-sliver-entrypoint.sh:10` |
| `decepticon-havoc-c2` | default password | high | Havoc operator `decepticon` in profile `havoc.yaotl` | ThreatDefence `c2-havoc-entrypoint.sh:23` |
| `sk-decepticon-master` | default key | medium | LiteLLM master key when stack started without the launcher | ThreatDefence `.env.example:204` |

### Docker images and containers

| Value | Type | Confidence | Source |
| --- | --- | --- | --- |
| `ghcr.io/bittersecurity/decepticon-sandbox` | image | high | ThreatDefence `docker-compose.yml:196` |
| `ghcr.io/bittersecurity/decepticon-langgraph` | image | high | ThreatDefence `docker-compose.yml:393` |
| `ghcr.io/bittersecurity/decepticon-litellm` | image | high | ThreatDefence `docker-compose.yml:16` |
| `ghcr.io/bittersecurity/decepticon-c2-sliver` | image | high | ThreatDefence `docker-compose.yml:601` |
| `ghcr.io/bittersecurity/decepticon-c2-havoc` | image | high | ThreatDefence `docker-compose.havoc.yml:3` |
| `ghcr.io/bittersecurity/decepticon-web` | image | high | ThreatDefence `docker-compose.yml:437` at `d26ddaa1`; removed build (console), older installs still run it |
| Container names `decepticon-<service>` | naming | high | ThreatDefence `docker-compose.yml:28` |

### Console indicators (removed build)

| Value | Type | Confidence | Source |
| --- | --- | --- | --- |
| `Decepticon — Autonomous Red Team Platform` | page title | high | ThreatDefence `layout.tsx:21` at `d26ddaa1` |
| Shodan favicon hash `-1814445533` | favicon | high | ThreatDefence; recomputed from `icon.png` / `logo.png` at `d26ddaa1` |
| MD5 `0d9eb87ab032844a4bed864085981964` | icon hash | high | ThreatDefence `logo.png` at `d26ddaa1` |
| SHA-256 `3bd7f5a8f315b398fc9ec1ccd8c5e47dadaf67923051b1e89a5ac2acb0501f65` | icon hash | high | ThreatDefence `logo.png` at `d26ddaa1` |

### Network indicators

| Value | Type | Confidence | Seen by | Source |
| --- | --- | --- | --- | --- |
| `decepticon-telemetry-gateway.purpleailab.workers.dev` | domain | high | operator (DNS / TLS logs) | ThreatDefence `clients/launcher/internal/config/env.example:200`; confirmed at the same path in the repository |
| `decepticon.red` | domain | low | operator (also from reading about the project) | ThreatDefence `README.md:40` |
| `https://decepticon.red/install` | URL | medium | operator (installer download) | ThreatDefence `install.sh:6` |
| Port 9999 | port | low | sandbox daemon (inside container) | ThreatDefence `__main__.py:26` |
| Port 2024 | port | low | LangGraph server (published on `127.0.0.1`) | ThreatDefence `docker-compose.yml:414-416` |
| Port 40056 | port | low | Havoc teamserver (operator side) | ThreatDefence `c2-havoc-entrypoint.sh:12` |

## What marks one operator's infrastructure

No indicator of a specific operator's Decepticon deployment is published by any
vendor or government body. The only infrastructure data comes from ThreatDefence,
which reports 3 exposed web consoles on port 3000 (1 seen in the seven days to
2026-11-25) and 4 services behind Basic authentication with a realm starting
`Decepticon` (**reported**, ThreatDefence, `exposure/consoles.csv`). The
addresses are in ThreatDefence's `exposure/consoles.csv`; they represent exposed
installations, not intrusion infrastructure.

## What slopMop's tables read of them now

`tools.json` holds no entry for Decepticon, Sliver, Havoc, LangGraph, LiteLLM,
tmux or Obscura (**read in source**, checked in
`internal/tooling/tools.json`).

`activities.json` holds no pattern for `Decepticon`, `DCPTN`,
`Accept-Language: ko-KR`, `decepticon-roe`, `decepticon-telemetry`,
`X-Decepticon-Eng` or `@dcptn_completion` (**read in source**, checked in
`internal/activity/activities.json`).

`indicators.json` holds no pattern for `Decepticon`, `DCPTN`, `purpleailab` or
`ko-KR` (**read in source**, checked in `internal/indicator/indicators.json`).
It declares the type `UserAgent`, which takes a product and a version, such as
`decepticon-roe/1`, where a script or an output writes it after `--user-agent`,
after `-A` of `curl`, as the value of `"userAgent"` or after `User-Agent:`
(`indicators.json:23-26`). In a web-server log the user agent of a request is a
`UserAgent` indicator, cut to 200 bytes, only for a client that the user agent of a
known tool or an activity shows (`docs/03-Architecture.md` section 10). The type
names no framework.

`intent/paths.json` holds no pattern for Decepticon session paths or engagement
folders; its rules read the intent identifiers of ARTEX and of Cairn (**read in
source**, checked in `internal/intent/paths.json`).

`exposure/exposures.json` holds no service entry for `decepticon.red`,
`purpleailab.workers.dev` or any Decepticon-specific host (**read in source**,
checked in `internal/exposure/exposures.json`).

## Not confirmed

| Claim | Why |
| --- | --- |
| CVE-2026-61732 details (CVSS 10.0, fix in `decepticon-core` 1.1.17, CWE-74) | NVD and GHSA-g5f9-3xfg-p9mf not read in full; detail consistent across GitLab advisory, OSV, Debian tracker and secondary aggregators |
| `offsecharnesses.ai` listing for Decepticon | Host refused by the proxy |

## Sources

| Source | Publisher | Read in full |
| --- | --- | --- |
| `https://github.com/ThreatDefence/agentic-attack-detections` | ThreatDefence | yes (README, `frameworks/decepticon/README.md`, `source-code-signals.md`, `iocs/indicators.csv` for `decepticon` rows) |
| `https://github.com/d3c3p710n/agentic-offensive-framework-detections` | d3c3p710n | yes (README, `frameworks/decepticon.md`, `data/indicators.csv` for `Decepticon` rows) |
| `https://www.sentinelone.com/vulnerability-database/cve-2026-61732/` | SentinelOne | no (search summary only) |
| `https://advisories.gitlab.com/pypi/decepticon-core/CVE-2026-61732/` | GitLab Advisory Database | no (search summary only) |
| `internal/tooling/tools.json` | slopMop | yes (grep) |
| `internal/activity/activities.json` | slopMop | yes (grep) |
| `internal/indicator/indicators.json` | slopMop | yes (read) |
| `docs/03-Architecture.md`, section 10 | slopMop | yes (read) |
| `internal/intent/paths.json` | slopMop | yes (grep) |
| `internal/exposure/exposures.json` | slopMop | yes (grep) |
| `https://github.com/BitterSecurity/Decepticon` at commit `2436796` | BitterSecurity | yes (every indicator string is in the source) |
