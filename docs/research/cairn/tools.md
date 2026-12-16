# Cairn tools

The tools the Cairn worker image installs, how each gets there, and what each sends a target by
default, read in the tool's own repository at the tag or commit given, and what slopMop holds for
each. The image is the one `container/Dockerfile` of `https://github.com/oritera/Cairn` builds at
commit `8e7e0ea`. Cairn's prompts prescribe no tool and no argument; the instruction file the image
copies into the workspace names some tools, `playwright-cli` (`container/AGENTS.md:6`), the nuclei
templates (`:8`), `impacket-*`, chisel and proxychains (`:14-16`), and nuclei and ffuf (`:27-28`),
and writes no command line for a scan. `trace-back.md` is the document to open first.

## 1. How the image installs its tools

`container/Dockerfile` at `8e7e0ea`:

| Line | Installs | Version |
| --- | --- | --- |
| 1 | base `kalilinux/kali-rolling:latest` | the Kali rolling archive on the day of the build |
| 4 | `kali-linux-headless` | unpinned |
| 13-15 | APT: `bsdextrautils npm jq iputils-ping sshpass ncat rlwrap bloodyad coercer enum4linux-ng pwncat chisel-common-binaries dirsearch yq krb5-user gitleaks naabu nikto netexec adb` | unpinned |
| 18 | pip: `pwntools`, `pymongo` | unpinned |
| 19-20 | NPM `@playwright/cli@latest`, then `playwright-cli install` | unpinned |
| 23-27 | katana `v1.5.0`, nuclei `v3.7.1`, dalfox `v2.12.0`, cloudfox `v2.0.1`, kerbrute `v1.0.3` | pinned |
| 28 | `projectdiscovery/nuclei-templates` into `/home/kali/.local/nuclei-templates` | the default branch on the day of the build |
| 37-41 | `PayloadsAllTheThings`, `InternalAllTheThings`, `hacktricks`, `hacktricks-cloud` into `/home/kali/knowledges` | the default branch |
| 43-47 | `ysoserial-all.jar` `v0.0.6` as `/home/kali/tools/ysoserial.jar`, `jwt_tool`, `jdwp-shellifier` | jar pinned; clones unpinned |
| 49-54 | `CVE-PoC`, `exphub`, `2023Hvv_`, `Awesome-POC`, `vulhub` into `/home/kali/pocs` | the default branch |
| 56-59 | ripgrep `15.1.0`, fd `10.4.2` | pinned |
| 64-65 | pip `tccli`, `awscli`; the Aliyun CLI by its install script | unpinned |
| 67-69 | `@openai/codex@0.118.0`, `@anthropic-ai/claude-code@2.1.98`, `@mariozechner/pi-coding-agent@0.73.0` | pinned |
| 72-76 | nuclei configured with `disable-update-check: true` | |
| 82 | `ENV PLAYWRIGHT_MCP_BROWSER=chromium` | |

### `kali-linux-headless`

Read in `debian/control` of `https://gitlab.com/kalilinux/packages/kali-meta` at tag `kali/2026.3.4`
(commit `9182c01`; SHA-256 of the file
`a9384a918958b866df337ceb598aaeea1caab1a8348b86afa70175572682c90a`). The stanza begins at line 206;
its `Depends` run to line 403 and its `Recommends` begin at line 404.

| Tool | How the metapackage pulls it | Line |
| --- | --- | --- |
| amass | direct | 214 |
| dirb | direct | 232 |
| enum4linux | direct | 238 |
| ffuf | direct | 243 |
| gobuster | direct | 246 |
| hashcat | direct | 249 |
| hydra | direct | 253 |
| impacket-scripts | direct | 256 |
| john | direct | 259 |
| metasploit-framework | direct | 267 |
| netexec | direct, and named in the Dockerfile | 276 |
| nikto | direct, and named in the Dockerfile | 278 |
| nmap | direct | 279 |
| proxychains4 | direct | 290 |
| python3-impacket | direct | 293 |
| responder | direct | 301 |
| smbmap | direct | 311 |
| sqlmap | direct | 316 |
| socat | direct | 384 |
| wfuzz | direct | 332 |
| whatweb | direct | 333 |
| wpscan | direct | 337 |
| curl, wget | through `kali-linux-core` (210) and `kali-system-cli` (211) to `kali-system-core`, which lists them | 111, 130 |
| python3-requests | a `Recommends`; the Dockerfile passes no `--no-install-recommends` (`container/Dockerfile:4`), and whether APT in the base image installs recommendations is not confirmed | 406 |

dirsearch, naabu, nuclei, katana, dalfox and medusa are not in the stanza; the first two come from
the Dockerfile's own APT line, the next three from its downloads, and medusa from neither.

## 2. Tools that speak HTTP to a target

Each entry gives the source read, what the tool sends by default, how that is replaced, what an
access log shows, and what slopMop holds for it. Standing: read in source, unless the entry says
otherwise.

What slopMop holds is read in `internal/tooling/tools.json`, `internal/tactic/tactics.json` and
`internal/activity/activities.json`. `tools.json` names a tool by the texts that its default user
agent holds (`agents`), by the addresses that sign its files, or by both. A request of a
web-server log whose user agent holds a text of `agents` records that the tool ran against the
server, and the tactics `tactics.json` files its command under follow. An address that signs a tool
is recorded so that it is kept out of what is reported as exposed, and so that a file of the tool
among the evidence is named as the tool's; it is no evidence that the tool was used. No table names
a tool whose default user agent is a browser's string, nor a client that ordinary programs use
too.

### Nmap

- **Installed by**: `kali-linux-headless` (`debian/control:279`).
- **Read**: Kali's package `https://gitlab.com/kalilinux/packages/nmap`, tag `kali/7.99+dfsg-1kali1`,
  commit `30865eaf650bdd69ff78bc6cebe2f747a08bcfaf`.
- **Default**: `nselib/http.lua:160` sets
  `Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)` for every
  request of the NSE HTTP library (`:1235-1247`); an empty `http.useragent` sends none (`:99-102`).
  Version detection sends `GET / HTTP/1.0` (`nmap-service-probes:6422`), `OPTIONS / HTTP/1.0`
  (`:12087`) and `GET /nice%20ports%2C/Tri%6Eity.txt%2ebak HTTP/1.0` (`:14604`), with no headers.
- **Replaced by**: `--script-args http.useragent=...`.
- **In an access log**: `Nmap Scripting Engine` on NSE requests; the `-sV` probes with no user
  agent and, for the third, its path.
- **slopMop**: `tools.json` names Nmap (grey, command `nmap`) by its signing addresses and by the
  agent `nmap scripting engine`; `tactics.json` files `nmap` under `T1046`, Discovery; the request
  for `/nice ports,/Trinity.txt.bak`, the third probe decoded once, is `ServiceProbe` in
  `activities.json`, `T1595` under Reconnaissance.

### ffuf

- **Installed by**: `kali-linux-headless` (`debian/control:243`).
- **Read**: `https://gitlab.com/kalilinux/packages/ffuf`, tag `kali/2.1.0-0kali1`, commit
  `657136786731a65b55d9dbc42ae7d2dc7dacad2c`.
- **Default**: `pkg/runner/simple.go:128-131` sets `fmt.Sprintf("%s v%s", "Fuzz Faster U Fool",
  ffuf.Version())` when the request holds no `User-Agent`; `pkg/ffuf/util.go:81-82` joins
  `VERSION = "2.1.0"` and `VERSION_APPENDIX = "-dev"` (`pkg/ffuf/constants.go:10-12`). The string
  is `Fuzz Faster U Fool v2.1.0-dev`.
- **Replaced by**: `-H "User-Agent: ..."`.
- **In an access log**: `Fuzz Faster U Fool` on every request by default. ThreatDefence lists the
  same string for Cairn, citing Scutum (`iocs/indicators.csv:247` at `e442c32`).
- **slopMop**: `tools.json` names ffuf (command `ffuf`) by the agent `fuzz faster u fool`;
  `tactics.json` files `ffuf` under `T1595.003`, Reconnaissance; one client answered 404 at thirty
  paths or more within one ten-minute window of the clock is `WordlistScan` in `activities.json`,
  whatever its user agent.

### sqlmap

- **Installed by**: `kali-linux-headless` (`debian/control:316`).
- **Read**: `https://github.com/sqlmapproject/sqlmap`, tag `1.10.12`, commit `0e3c137`; the version
  Kali ships near the Cairn commit is not confirmed.
- **Default**: `lib/core/settings.py:22-28`, `DEFAULT_USER_AGENT = "%s (%s)" % (VERSION_STRING, SITE)`,
  which gives `sqlmap/<version>#stable (https://sqlmap.org)` for a release; added when no
  `User-Agent` is given (`lib/core/option.py:1700-1709`).
- **Replaced by**: `--user-agent`, `-H`, `--random-agent`, `--mobile`.
- **In an access log**: `sqlmap/` on every request by default.
- **slopMop**: `tools.json` names sqlmap (command `sqlmap`) by its signing addresses and by the
  agent `sqlmap/`; `tactics.json` lists `sqlmap` among the commands of Execution;
  `SqlInjectionRequest` in `activities.json` reads in a logged target the shapes of query this tag
  writes, whatever the user agent.

### Hydra (HTTP modules)

- **Installed by**: `kali-linux-headless` (`debian/control:253`).
- **Read**: `https://github.com/vanhauser-thc/thc-hydra`, tag `v9.9`, commit `bcd14dc`; the version
  Kali ships is not confirmed.
- **Default**: `Mozilla/4.0 (Hydra)` for `http-get`, `http-post` and `http-head`, which share one
  function (`hydra-http.c:541-545`): `:120-123` for a request straight to the server, and the same
  string at `:110` through an authenticating proxy and at `:116-117` through any other proxy,
  written into the request text so that no user header replaces it; `Mozilla/5.0 (Hydra)` for the form
  modules (`hydra-http-form.c:1685`); `Mozilla/4.0 (Hydra)` for `http-proxy`
  (`hydra-http-proxy.c:36`).
- **Replaced by**: `H=User-Agent\: ...` in a form module's options.
- **In an access log**: `(Hydra` on every request of the HTTP modules by default.
- **slopMop**: `tools.json` names Hydra (command `hydra`) by its signing addresses and by the agent
  `(hydra`, which both strings hold; `tactics.json` files `hydra` under `T1110`, Credential Access.

### gobuster, wfuzz, WhatWeb, WPScan, dirb

All from `kali-linux-headless` (`debian/control:246`, `:332`, `:333`, `:337`, `:232`).

| Tool | Read | Default user agent | Replaced by |
| --- | --- | --- | --- |
| gobuster | Kali `kali/3.6.0-0kali1` (`a385f2e`), `libgobuster/helpers.go:91-92`, `version.go:5` | `gobuster/3.6` | `-a`, `--random-agent` |
| wfuzz | `xmendez/wfuzz` `v3.1.0` (`02a809d`), `src/wfuzz/facade.py:43` | `Wfuzz/3.1.0` | `-H`, its configuration file |
| WhatWeb | `urbanadventurer/WhatWeb` `v0.6.4` (`d279d93`), `lib/whatweb.rb:68` | `WhatWeb/0.6.4` | `-U`, `--header` |
| WPScan | Kali `kali/4.1.0-0kali1` (`6103a0b`), `lib/wpscan/browser.rb:31-33` | `WPScan v4.1.0 (https://wpscan.com/wordpress-security-scanner)` | `--ua`, `--rua` |
| dirb | Kali `kali/master` (`2db1375`), `src/global.h:29` | `Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)` | `-a` |

The versions of wfuzz and WhatWeb that Kali ships are not confirmed. **slopMop**: `tools.json` names
gobuster, wfuzz, WhatWeb and WPScan by the agents `gobuster/`, `wfuzz/`, `whatweb/` and `wpscan v`,
WhatWeb and WPScan as grey tooling, and does not name dirb, whose string is a browser's.
`tactics.json` files `gobuster`, `wfuzz` and `dirb` under `T1595.003` and `wpscan` under
`T1595.002`, Reconnaissance, and lists `whatweb` among the commands of Discovery.

### nikto

- **Installed by**: `container/Dockerfile:15` and `kali-linux-headless` (`debian/control:278`).
- **Read**: `https://gitlab.com/kalilinux/packages/nikto`, tag `kali/1%2.6.1-0kali1`, commit
  `0ccdd82245e8d628c874d70f8f5a12146ae88e6e`; nikto `2.6.1`.
- **Default**: `program/plugins/nikto_core.plugin:3035-3055` takes `-useragent`, or else the first
  line of `program/databases/db_useragents`, line 14:
  `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.6280.45 Safari/537.36`.
  `Nikto/2.6.1` (`nikto_core.plugin:3788`) goes only to nikto's update check, never to a target.
  The Shellshock test, in the default plugin set (`program/nikto.conf.default:65`), puts the
  marker `93e4r0-cve-2014-6271` in the user agent of each of its requests
  (`program/plugins/nikto_shellshock.plugin:29`), and `93e4r0-cve-2014-6278` in the `Referer`
  (`:30`): one `GET /` (`:36-37`), then `/` and each of the 59 names of `@SHELLSHOCK`
  (`program/databases/db_variables:32`) under `/` and under each CGI directory found (`:31-32`,
  `:78-85`), so at least 61 requests by default.
- **Replaced by**: `-useragent`; `-evasion R` for a random entry. Neither replaces the Shellshock
  test's user agent, which the plugin sets on each request.
- **In an access log**: a Chrome 142 string on every request but those of the Shellshock test,
  which carry the marker.
- **slopMop**: `tactics.json` files `nikto` under `T1595.002`, Reconnaissance; `tools.json` does not
  name nikto, whose default is a browser's string, and the Shellshock marker stands in no table.

### dirsearch

- **Installed by**: `container/Dockerfile:15`.
- **Read**: Kali's package `https://gitlab.com/kalilinux/packages/dirsearch`, branch `kali/master`,
  commit `a3d913f`, version `0.4.1~alpha2+git20210505+ds-0kali1`; and upstream
  `https://github.com/maurosoria/dirsearch`, tag `v0.5.0`, commit `b08e8b4`. Which one Kali rolling
  installs near the Cairn commit is not confirmed.
- **Default**: in Kali's package, `lib/controller/controller.py:71-77` sets
  `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/87.0.4280.88 Safari/537.36`;
  `--user-agent` takes effect only with `--cookie` (`:85-86`). Upstream `v0.5.0` holds the same
  string in `lib/core/settings.py:124-125`.
- **Replaced by**: `-H "User-Agent: ..."` in both; `--random-agent`.
- **In an access log**: a Chrome 87 string on every request.
- **slopMop**: `tactics.json` files `dirsearch` under `T1595.003`, Reconnaissance; `tools.json` does
  not name it, its default being a browser's string.

### katana

- **Installed by**: download of `v1.5.0` (`container/Dockerfile:23`).
- **Read**: `https://github.com/projectdiscovery/katana`, tag `v1.5.0`, commit `3d6e1d1`.
- **Default**: `pkg/utils/utils.go:67-70`, `WebUserAgent()` returns
  `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Safari/537.36`.
  In `-headless` mode the browser's own string stands.
- **Replaced by**: `-H`.
- **In an access log**: a Chrome 113 string on every request.
- **slopMop**: `tactics.json` lists `katana` among the commands of Discovery; `tools.json` does not
  name it, its default being a browser's string.

### nuclei

- **Installed by**: download of `v3.7.1` (`container/Dockerfile:24`); templates cloned at `:28`;
  update checks off (`:72-76`).
- **Read**: `https://github.com/projectdiscovery/nuclei`, tag `v3.7.1`, commit `d7dea30`; and
  `https://github.com/projectdiscovery/useragent` `v0.0.107` (`bd71291`).
- **Default**: `pkg/protocols/http/build_request.go:472-475` fills `User-Agent` with
  `useragent.PickRandom()` unless the template is `unsafe`; the list holds 874 browser strings, none
  naming nuclei.
- **Replaced by**: `-H "User-Agent: ..."`; a template's own header wins over the draw.
- **In an access log**: no text common to every request; the paths and parameters of its templates.
- **slopMop**: `tactics.json` files `nuclei` under `T1595.002`, Reconnaissance; `activities.json`
  holds `NucleiVulnerabilityScan`, Discovery, `T1046`, for a `nuclei` command with `-u` or `-l`;
  `tools.json` does not name it, as it sends browser strings.

### dalfox

- **Installed by**: download of `v2.12.0` (`container/Dockerfile:25`).
- **Read**: `https://github.com/hahwul/dalfox`, tag `v2.12.0`, commit `dc65c06`.
- **Default**: `internal/optimization/optimization.go:43-47` sets
  `Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:75.0) Gecko/20100101 Firefox/75.0` when no
  `--user-agent` is given; it overwrites a `-H` user agent.
- **Replaced by**: `--user-agent`.
- **In an access log**: a Firefox 75 string, and payloads in parameters.
- **slopMop**: `tactics.json` files `dalfox` under `T1595.002`, Reconnaissance; `tools.json` does not
  name it, its default being a browser's string.

### Playwright CLI and Chromium

- **Installed by**: `container/Dockerfile:19-20`; `PLAYWRIGHT_MCP_BROWSER=chromium` at `:82`.
- **Read**: `https://github.com/microsoft/playwright-cli` `v0.1.19` (`397ee39`), the release before
  the Cairn commit, which depends on `playwright` and `playwright-core`
  `1.63.0-alpha-2026-08-31` (`package.json:25-26`); `https://github.com/microsoft/playwright` at the
  release tag `v1.63.0` (`1b025d7`), not at that alpha build;
  `https://github.com/chromium/chromium` tag `153.0.8010.12`.
- **Default**: headless (`README.md:69`; `packages/playwright-core/src/tools/mcp/config.ts:195-196`);
  `chromium` means the channel `chrome-for-testing` (`config.ts:281-282`), launched with `--headless`
  (`packages/playwright-core/src/server/chromium/chromium.ts:380-381`), version `153.0.8010.12`
  (`packages/playwright-core/browsers.json:5-9`).
  Chromium prefixes its product with `Headless` under that switch
  (`components/embedder_support/user_agent_utils.cc:218-219`) and writes Linux as
  `X11; Linux x86_64` (`:326-327`), giving
  `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/<version> Safari/537.36`.
- **Replaced by**: `PLAYWRIGHT_MCP_USER_AGENT` (`config.ts:455`), a `userAgent` option, Chromium's
  `--user-agent`.
- **In an access log**: `HeadlessChrome/` on every request; the full or reduced version is not
  confirmed.
- **slopMop**: neither `tactics.json` nor `tools.json` names it; a headless Chromium shows nothing
  by its user agent.

### Plain clients

| Client | How it gets there | Read | Default user agent |
| --- | --- | --- | --- |
| curl | `kali-system-core` (`debian/control:111`) | `curl/curl` `curl-8_24_0` (`e84766b`), `src/config2setopts.c:974-975` | `curl/<version>` |
| Wget | `kali-system-core` (`:130`) | `gnuwget/wget` `v1.25.0` (`abb9891`), `src/http.c:1786-1794`; `gnuwget/wget2` `v2.3.0` (`6eb6a65`), `src/options.c:1306` | `Wget/<version>` |
| Python `requests` | `Recommends` (`:406`), installed as far as APT in the base image installs recommendations | `psf/requests` `v2.34.2` (`6e83187`), `src/requests/utils.py:942-948` | `python-requests/<version>` |
| Python `urllib` | Python itself | `python/cpython` `v3.13.18` (`0d4bd51`), `Lib/urllib/request.py:398-399` | `Python-urllib/<version>` |

Which Wget Kali installs, and the versions of each, are not confirmed. **slopMop**: `tactics.json`
files `curl` under `T1016.001` and `T1046` and `wget` under `T1016.001`, Discovery; `tools.json`
names Wget (grey) by its signing addresses and gives no client of this table `agents`, so none of
these strings names a tool.

### The worker backends

| Backend | Read | What reaches a target |
| --- | --- | --- |
| Claude Code `2.1.98` | the npm package (SHA-256 `a536437ce8a79c1908bc73a197fa9c86497fa2757121a6f6236cd439228c0b7b`), `cli.js:491` for both strings and `:3478` for the page fetch that sends the first; no source repository is published; read in the published package | its WebFetch page fetch sends `Claude-User (claude-code/2.1.98; +https://support.anthropic.com/)` over HTTPS to the page's own server; `claude-cli/2.1.98 (external, ...)` goes only to the model API |
| Codex `0.118.0` | `https://github.com/openai/codex` `rust-v0.118.0` (`b630ce9`), `codex-rs/exec/src/lib.rs:178`, `codex-rs/login/src/auth/default_client.rs:131-150`; tool handlers in `codex-rs/core/src/tools/handlers/`; `codex-rs/core/src/tools/spec.rs:715-753` | nothing of its own: `codex_exec/0.118.0 (...)` goes to the model endpoint. It registers a hosted `web_search` tool when its search mode is cached or live (`spec.rs:715-753`), with no handler among its own, so a search is carried out by the model's provider and not by the worker (inferred); Cairn's adapter sets no search mode (`cairn/src/cairn/dispatcher/workers/adapters/codex.py:49-70`) |
| Pi `0.73.0` | `https://github.com/badlogic/pi-mono` `v0.73.0` (`dbcb473`), `packages/coding-agent/src/utils/pi-user-agent.ts:1-4`, `src/utils/version-check.ts:56-58`, `src/main.ts:102` | nothing of its own: `pi/0.73.0 (...)` goes only to `pi.dev` in interactive mode, and Cairn runs `--mode json`; its tools are `read,write,edit,bash,grep,find,ls` (`cairn/src/cairn/dispatcher/workers/adapters/pi.py:179`) |

**slopMop**: `tools.json` names Claude Code as grey tooling with no command, by the agent
`claude-user (claude-code/`; it names the backend of a worker, for every user of Claude Code, and
brings no tactic. Neither table names Codex or Pi.

## 3. Tools that speak other protocols

### naabu

- **Installed by**: `container/Dockerfile:15`.
- **Read**: `https://gitlab.com/kalilinux/packages/naabu`, tag `kali/2.6.1-0kali1`, commit `1ed9536`.
- **To a target**: TCP probes only. Its HTTP requests go to `https://api.ipify.org`
  (`pkg/scan/externalip.go:11`) and, in passive mode, to Shodan's InternetDB
  (`pkg/runner/runner.go:460-461`); `-nmap-cli` hands ports to Nmap.
- **slopMop**: `tactics.json` files `naabu` under `T1046`, Discovery; `tools.json` holds no entry.

### NetExec

- **Installed by**: `container/Dockerfile:15` and `kali-linux-headless` (`debian/control:276`).
- **Read**: `https://gitlab.com/kalilinux/packages/netexec`, tag `kali/1.5.1-0kali2`, commit `aa87447`;
  protocols in `nxc/protocols/`: ftp, ldap, mssql, nfs, rdp, smb, ssh, vnc, winrm, wmi.
- **Over HTTP**: the `winrm` protocol posts to `/wsman` on port 5985 or 5986 with
  `User-Agent: Microsoft WinRM Client` (`nxc/protocols/winrm.py:94-117`, the header at `:99`), then
  calls `pypsrp`, whose `v0.10.0` (`b3e7ff1`) sets `Python PSRP Client`
  (`src/pypsrp/wsman.py:1156`); the installed pypsrp version is not confirmed.
- **slopMop**: `tools.json` names NetExec (command `netexec`) by its signing addresses and gives it
  no `agents`, so `Microsoft WinRM Client` names no tool; `tactics.json` lists `netexec` and `nxc`
  among the commands of Credential Access.

### Other tools of the image

Their default behaviour toward a target is not read here, and nothing is said of it.

| Tool | Installed by | slopMop |
| --- | --- | --- |
| ncat | `container/Dockerfile:13` | `tactics.json`: `ncat` under Discovery, `T1046`, and among the commands of Exfiltration |
| enum4linux-ng | `:14`; `enum4linux` from `debian/control:238` | `tools.json`: enum4linux (command `enum4linux`), by its signing address; `tactics.json`: `enum4linux`, `enum4linux-ng` among the commands of Discovery |
| bloodyad | `:14` | neither `tools.json` nor `tactics.json` |
| coercer | `:14` | `tools.json`: Coercer, by its signing address, with no command |
| pwncat | `:14` | neither |
| chisel | `:14`, binaries in `/usr/share/chisel-common-binaries` | `tools.json`: chisel (grey, command `chisel`), by its signing address; `tactics.json`: `chisel` under Command and Control, `T1572` |
| kerbrute | `:27` | `tactics.json`: `kerbrute` under Credential Access, `T1110` |
| Impacket | `debian/control:256`, `:293` | `tools.json`: Impacket, by its signing addresses, with no command; `tactics.json` lists several Impacket commands, such as `impacket-secretsdump` and `secretsdump.py` under `T1003` |
| smbmap | `debian/control:311` | `tools.json`: SMBMap (command `smbmap`), by its signing address; `tactics.json`: `smbmap` under Discovery, `T1135` |
| proxychains4 | `debian/control:290` | neither names `proxychains` |
| sshpass | `container/Dockerfile:13` | `tactics.json`: `sshpass` under Lateral Movement, `T1021.004` |
| cloudfox | `:26` | neither |
| awscli, tccli, Aliyun CLI | `:64-65` | `tactics.json` lists `aws` among the commands of Discovery; `tccli` and `aliyun` in neither |
| ysoserial, jdwp-shellifier | `:43-47` | neither |
| jwt_tool | `:45` | `tactics.json` lists `jwt_tool` among the commands of Credential Access |
| gitleaks, adb | `:15` | neither |
| pwntools, pymongo | `:18` | neither |

## Not confirmed

| Claim | Why |
| --- | --- |
| The version of each unpinned package in an image built from the Dockerfile | The day of a build is not in the repository; the Kali archive hosts refused the connection, so the tags above are the Kali packaging tags near the Cairn commit, or upstream tags |
| The versions Kali ships of sqlmap, hydra, wfuzz, WhatWeb, curl, Wget and requests, and which dirsearch it installs | Debian's packaging hosts refused the connection; upstream tags were read instead |
| The `@playwright/cli` version, the Chromium version, and whether that Chromium reduces the version in its user agent | `@latest` is resolved on the day of the build |
| What `playwright-core` `1.63.0-alpha-2026-08-31` changes from the tag `v1.63.0` in the lines cited | The alpha build is not read |
| Whether APT in the worker image installs `python3-requests` | It is a `Recommends`; APT's handling of recommendations in the base image is not read |
| Whether a Codex worker of Cairn is offered the hosted `web_search` tool | Cairn's adapter sets no search mode, and the mode Codex resolves from its configuration and features (`codex-rs/core/src/config/mod.rs:1892-1906`, `:1930-1964`) is not traced for a Cairn worker |
| What ncat, bloodyad, coercer, pwncat, kerbrute, Impacket, smbmap, proxychains4, cloudfox, the cloud CLIs, ysoserial, jdwp-shellifier, jwt_tool, gitleaks, adb, pwntools and pymongo send by default | Their repositories were not read for this |

## Sources

| # | Source | Tag or commit | Read |
| --- | --- | --- | --- |
| 1 | `https://github.com/oritera/Cairn` `container/Dockerfile`, `container/AGENTS.md`, `cairn/src/cairn/dispatcher/workers/adapters/pi.py`, `cairn/src/cairn/dispatcher/workers/adapters/codex.py` | `8e7e0ea67552383851dfcabfba0c4e9c8d007878` | in full |
| 2 | `https://gitlab.com/kalilinux/packages/kali-meta` `debian/control` | `kali/2026.3.4` (`9182c01`) | the stanzas cited |
| 3 | `https://gitlab.com/kalilinux/packages/nmap` | `kali/7.99+dfsg-1kali1` (`30865ea`) | the lines cited |
| 4 | `https://gitlab.com/kalilinux/packages/ffuf` | `kali/2.1.0-0kali1` (`6571367`) | the files cited |
| 5 | `https://github.com/sqlmapproject/sqlmap` | `1.10.12` (`0e3c137`) | the files cited |
| 6 | `https://github.com/vanhauser-thc/thc-hydra` | `v9.9` (`bcd14dc`) | the files cited |
| 7 | `https://gitlab.com/kalilinux/packages/gobuster` | `kali/3.6.0-0kali1` (`a385f2e`) | the files cited |
| 8 | `https://github.com/xmendez/wfuzz` | `v3.1.0` (`02a809d`) | the files cited |
| 9 | `https://github.com/urbanadventurer/WhatWeb` | `v0.6.4` (`d279d93`) | the files cited |
| 10 | `https://gitlab.com/kalilinux/packages/wpscan` | `kali/4.1.0-0kali1` (`6103a0b`) | the files cited |
| 11 | `https://gitlab.com/kalilinux/packages/dirb` | `kali/master` (`2db1375`) | the files cited |
| 12 | `https://gitlab.com/kalilinux/packages/nikto` | `kali/1%2.6.1-0kali1` (`0ccdd82`) | the files cited |
| 13 | `https://gitlab.com/kalilinux/packages/dirsearch`; `https://github.com/maurosoria/dirsearch` | `kali/master` (`a3d913f`); `v0.5.0` (`b08e8b4`) | the files cited |
| 14 | `https://github.com/projectdiscovery/katana` | `v1.5.0` (`3d6e1d1`) | the files cited |
| 15 | `https://github.com/projectdiscovery/nuclei`; `https://github.com/projectdiscovery/useragent` | `v3.7.1` (`d7dea30`); `v0.0.107` (`bd71291`) | the files cited |
| 16 | `https://github.com/hahwul/dalfox` | `v2.12.0` (`dc65c06`) | the files cited |
| 17 | `https://github.com/microsoft/playwright-cli`; `https://github.com/microsoft/playwright` | `v0.1.19` (`397ee39`); `v1.63.0` (`1b025d7`) | the files cited |
| 18 | `https://github.com/chromium/chromium` `components/embedder_support/user_agent_utils.cc` | `153.0.8010.12`; SHA-256 of the file `e5b88b682f0f18585ceee08244146fb67ce383932bb41dbca44c065aaa930860` | the functions cited |
| 19 | `https://github.com/curl/curl` | `curl-8_24_0` (`e84766b`) | the lines cited |
| 20 | `https://gitlab.com/gnuwget/wget`; `https://gitlab.com/gnuwget/wget2` | `v1.25.0` (`abb9891`); `v2.3.0` (`6eb6a65`) | the lines cited |
| 21 | `https://github.com/psf/requests`; `https://github.com/python/cpython` | `v2.34.2` (`6e83187`); `v3.13.18` (`0d4bd51`) | the lines cited |
| 22 | `https://gitlab.com/kalilinux/packages/naabu` | `kali/2.6.1-0kali1` (`1ed9536`) | the files cited |
| 23 | `https://gitlab.com/kalilinux/packages/netexec`; `https://github.com/jborean93/pypsrp` | `kali/1.5.1-0kali2` (`aa87447`); `v0.10.0` (`b3e7ff1`) | the files cited |
| 24 | `@anthropic-ai/claude-code` `2.1.98`, npm package | SHA-256 `a536437ce8a79c1908bc73a197fa9c86497fa2757121a6f6236cd439228c0b7b` | searched, not read in full (one minified bundle) |
| 25 | `https://github.com/openai/codex`; `https://github.com/badlogic/pi-mono` | `rust-v0.118.0` (`b630ce9`); `v0.73.0` (`dbcb473`) | the files cited |
| 26 | `https://github.com/ThreatDefence/agentic-attack-detections` `iocs/indicators.csv` | `e442c326c34e39e79a8e9d7ac1d089be1b9694ac` | the lines naming Cairn |
| 27 | `internal/tooling/tools.json`, `internal/tactic/tactics.json`, `internal/activity/activities.json` of this repository | the commit of this document | the entries named |
