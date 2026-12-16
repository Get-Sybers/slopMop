# Cairn tools

One entry per tool the Cairn framework ships or prescribes in its worker container. Read
from `oritera/Cairn` at commit `8e7e0ea` (`https://github.com/oritera/Cairn`),
specifically `container/Dockerfile`. `trace-back.md` is the document to open first. The
arguments column states what the AGENTS.md and the container layout make available;
Cairn's prompts do not prescribe specific arguments (the model chooses). Tool
documentation is cited from general knowledge where the tool's own site was not fetched.

## Network scanning and discovery

### Nmap

- **Purpose in Cairn**: Port scanning, service detection, OS fingerprinting, NSE script scanning.
- **Installed via**: `kali-linux-headless` APT metapackage.
- **Typical arguments**: `nmap -sV -sC <target>` (service version detection + default scripts),
  `nmap -sS -p- <target>` (SYN scan all ports), `nmap -A <target>` (aggressive scan).
- **Default user agent**: NSE HTTP scripts use `Mozilla/5.0 (compatible; Nmap Scripting Engine;
  https://nmap.org/book/nse.html)` (**read in source**: `nmap/nmap`, `nselib/http.lua`,
  `USER_AGENT` variable). Overridable with `http.useragent` script argument.
- **Output files**: `-oN <file>` (normal), `-oX <file>` (XML), `-oG <file>` (grepable),
  `-oA <base>` (all three). Default output is to stdout.
- **On-host traces**: SYN packets on scanned ports; NSE HTTP requests in web server access logs;
  RST packets from closed ports; service probes matching Nmap fingerprint database.
- **slopMop**: `tools.json` names Nmap (grey tooling, command `nmap`). `tactics.json` lists
  `nmap` under Discovery (T1046).

### naabu

- **Purpose in Cairn**: Fast port discovery to feed deeper Nmap scans.
- **Installed via**: APT package `naabu` (`container/Dockerfile:15`).
- **Typical arguments**: `naabu -host <target> -p - -silent` (all ports, silent output).
- **Default user agent**: N/A (TCP-level scanner, no HTTP).
- **Output files**: `-o <file>` or stdout.
- **On-host traces**: SYN/connect packets across port range.
- **slopMop**: `tactics.json` lists `naabu` under Discovery. `tools.json` does not name naabu
  as a tool.

### Ncat (ncat)

- **Purpose in Cairn**: Reverse shells, port forwarding, network listeners.
- **Installed via**: APT package `ncat`.
- **Typical arguments**: `ncat -lvp <port>` (listen), `ncat <host> <port> -e /bin/bash`
  (reverse shell).
- **Default user agent**: N/A (raw TCP).
- **Output files**: None (interactive).
- **On-host traces**: TCP connection; process `ncat` in process list; shell processes spawned.
- **slopMop**: `tactics.json` lists `ncat` under Discovery (T1046) and other contexts.

## Web scanning and exploitation

### Nuclei

- **Purpose in Cairn**: Automated vulnerability scanning using template-based detection.
- **Installed via**: Binary download, v3.7.1. Templates at `/home/kali/.local/nuclei-templates/`.
- **Typical arguments**: `nuclei -u http://<target> -t /home/kali/.local/nuclei-templates/`
  or specific template paths. Update checks disabled via config
  (`/home/kali/.config/nuclei/config.yaml`).
- **Default user agent**: nuclei picks a random real browser user agent from the
  `projectdiscovery/useragent` package (**read in source**: `projectdiscovery/nuclei`,
  `pkg/protocols/http/build_request.go`). It does not send a fixed identifying string.
- **Output files**: `-o <file>`, `-json` for JSON output. Default to stdout.
- **On-host traces**: HTTP requests matching template patterns (specific paths, headers,
  parameters per template); the user agent string in web server access logs.
- **slopMop**: `tactics.json` lists `nuclei` under Discovery. `tools.json` does not name
  nuclei as a tool.

### ffuf

- **Purpose in Cairn**: Directory and parameter brute-forcing.
- **Installed via**: `kali-linux-headless` APT metapackage.
- **Typical arguments**: `ffuf -u http://<target>/FUZZ -w <wordlist>`.
- **Default user agent**: `Fuzz Faster U Fool v<version>` (**read in source**: `ffuf/ffuf`,
  `pkg/runner/simple.go`). Set when no `User-Agent` header is provided in the request.
- **Output files**: `-o <file> -of json` or stdout.
- **On-host traces**: Mass HTTP requests to sequential paths; high volume of 404/403 responses
  in web server access logs.
- **slopMop**: `tactics.json` lists `ffuf` under Discovery.

### dirsearch

- **Purpose in Cairn**: Web path discovery and brute-forcing.
- **Installed via**: APT package `dirsearch`.
- **Typical arguments**: `dirsearch -u http://<target>`.
- **Default user agent**: `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36
  (KHTML, like Gecko) Chrome/87.0.4280.88 Safari/537.36` (**read in source**:
  `maurosoria/dirsearch`, `lib/core/settings.py`). Overridable with `--user-agent` or config.
- **Output files**: Default report in `reports/` directory.
- **On-host traces**: HTTP requests to common web paths; sequential directory traversal
  patterns in access logs.
- **slopMop**: `tactics.json` does not list `dirsearch` explicitly. `tools.json` does not
  name it.

### Nikto

- **Purpose in Cairn**: Web server vulnerability scanning.
- **Installed via**: APT package `nikto`.
- **Typical arguments**: `nikto -h http://<target>`.
- **Default user agent**: nikto loads user agents from its `db_useragents` database and uses
  the first entry, which is a realistic Chrome user agent (e.g.
  `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko)
  Chrome/142.0.6280.45 Safari/537.36`) (**read in source**: `sullo/nikto`,
  `program/databases/db_useragents` and `program/plugins/nikto_headers.plugin`). Overridable
  with `-useragent`.
- **Output files**: `-o <file>` with `-Format htm/csv/txt/xml`.
- **On-host traces**: HTTP requests testing for server misconfigurations, default files,
  dangerous HTTP methods; Nikto user agent in access logs.
- **slopMop**: `tactics.json` lists `nikto` under Discovery.

### Katana

- **Purpose in Cairn**: Web crawling and endpoint discovery.
- **Installed via**: Binary download, v1.5.0.
- **Typical arguments**: `katana -u http://<target> -d 3 -jc` (depth 3, JavaScript crawling).
- **Default user agent**: `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36
  (KHTML, like Gecko) Chrome/113.0.0.0 Safari/537.36` (**read in source**:
  `projectdiscovery/katana`, `pkg/utils/utils.go`, `WebUserAgent()` function).
- **Output files**: `-o <file>` or stdout.
- **On-host traces**: HTTP requests following links and JavaScript; crawl patterns in access
  logs.
- **slopMop**: `tactics.json` names `katana` under Discovery. `tools.json` holds no entry.

### Dalfox

- **Purpose in Cairn**: XSS vulnerability scanning and verification.
- **Installed via**: Binary download, v2.12.0.
- **Typical arguments**: `dalfox url http://<target>/page?param=test`.
- **Default user agent**: `Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:75.0)
  Gecko/20100101 Firefox/75.0` (**read in source**: `hahwul/dalfox`,
  `internal/optimization/optimization.go`, branch `v2`). Overridable with `--user-agent`.
- **Output files**: `-o <file>` or stdout.
- **On-host traces**: HTTP requests with XSS test payloads in parameters (`<script>`, event
  handlers, etc.); reflected payloads in response bodies.
- **slopMop**: `tactics.json` names `dalfox` under Discovery. `tools.json` holds no entry.

### Playwright CLI

- **Purpose in Cairn**: Headless browser for JavaScript-heavy web applications, XSS
  verification, complex web interactions.
- **Installed via**: NPM `@playwright/cli@latest` (`container/Dockerfile:19`), with Chromium
  browser installed (`playwright-cli install`, `:20`).
  `PLAYWRIGHT_MCP_BROWSER=chromium` set in Dockerfile (`:82`).
- **Typical arguments**: `playwright-cli` (custom invocations per AGENTS.md advice).
- **Default user agent**: Chromium's default user agent string (**not confirmed**; depends on
  the Chromium version installed at image build time).
- **Output files**: Screenshots, downloaded files as configured.
- **On-host traces**: Chromium user agent in web server access logs; JavaScript execution
  patterns.
- **slopMop**: Not named in `tactics.json` or `tools.json`.

## SMB and Active Directory

### NetExec

- **Purpose in Cairn**: SMB/WinRM/LDAP/MSSQL credential testing, share enumeration, command
  execution.
- **Installed via**: APT package `netexec`.
- **Typical arguments**: `netexec smb <target> -u <user> -p <pass> --shares`,
  `netexec smb <target> -u <user> -p <pass> -x <command>`.
- **Default user agent**: N/A (SMB/RPC protocol, not HTTP).
- **Output files**: stdout and log files in `~/.nxc/logs/`.
- **On-host traces**: SMB authentication events, share access, remote command execution via
  WMI/SMB/WinRM. Windows Security Event Log (4624, 4625, 7045).
- **slopMop**: `tools.json` names NetExec (command `netexec`). `tactics.json` lists `netexec`
  and `nxc`.

### enum4linux-ng

- **Purpose in Cairn**: SMB/LDAP enumeration (users, groups, shares, password policy).
- **Installed via**: APT package `enum4linux-ng`.
- **Typical arguments**: `enum4linux-ng -A <target>`.
- **Default user agent**: N/A (SMB/RPC protocol).
- **Output files**: stdout, optional JSON/YAML output.
- **On-host traces**: SMB null session or authenticated session, RPC enumeration calls.
  Windows Security Event Log (anonymous logon events).
- **slopMop**: `tools.json` names enum4linux (command `enum4linux`). `tactics.json` lists
  `enum4linux` and `enum4linux-ng`.

### Bloodyad

- **Purpose in Cairn**: Active Directory object manipulation (ACL abuse, group membership
  changes, password changes via LDAP/SAMR).
- **Installed via**: APT package `bloodyad`.
- **Typical arguments**: `bloodyad -u <user> -p <pass> -d <domain> --host <dc> <subcommand>`.
- **Default user agent**: N/A (LDAP/SAMR protocol).
- **Output files**: stdout.
- **On-host traces**: LDAP modifications, SAMR calls. Domain controller Security Event Log
  (5136 for directory changes, 4728/4732 for group membership).
- **slopMop**: Not named in `tools.json` or `tactics.json`.

### Coercer

- **Purpose in Cairn**: Force Windows hosts to authenticate to attacker (PetitPotam,
  PrinterBug, DFSCoerce, etc.).
- **Installed via**: APT package `coercer`.
- **Typical arguments**: `coercer coerce -u <user> -p <pass> -d <domain> -t <target>
  -l <listener>`.
- **Default user agent**: N/A (RPC protocol).
- **Output files**: stdout.
- **On-host traces**: RPC calls to vulnerable interfaces (EfsRpcOpenFileRaw, etc.); NTLM
  authentication callback to listener. Domain controller Security Event Log, network captures.
- **slopMop**: `tools.json` names Coercer.

### Kerbrute

- **Purpose in Cairn**: Kerberos user enumeration and password spraying.
- **Installed via**: Binary download, v1.0.3.
- **Typical arguments**: `kerbrute userenum --dc <dc> -d <domain> <userlist>` or
  `kerbrute bruteuser --dc <dc> -d <domain> <password> <userlist>`.
- **Default user agent**: N/A (Kerberos protocol).
- **Output files**: stdout, optional `-o <file>`.
- **On-host traces**: AS-REQ packets for each username tested. Domain controller Security
  Event Log (4768 events, some with error codes for non-existent users).
- **slopMop**: `tactics.json` lists `kerbrute` under T1110 (Brute Force).

### Impacket suite

- **Purpose in Cairn**: Domain credential dumping, remote execution, Kerberos attacks.
- **Installed via**: `kali-linux-headless` (available as `/usr/bin/impacket-*`).
- **Key tools**: `impacket-secretsdump`, `impacket-psexec`, `impacket-wmiexec`,
  `impacket-smbexec`, `impacket-GetUserSPNs`, `impacket-GetNPUsers`, `impacket-smbclient`.
- **Default user agent**: N/A (SMB/RPC/Kerberos protocols).
- **On-host traces**: SMB service creation (psexec), WMI event subscription (wmiexec),
  DCSync replication (secretsdump), Kerberos ticket requests. Windows Security Event Log
  (4624, 4672, 4688, 4662, 7045), Sysmon.
- **slopMop**: `tools.json` names Impacket. `tactics.json` lists many Impacket commands.

### SMBMap

- **Purpose in Cairn**: SMB share enumeration and file access.
- **Installed via**: `kali-linux-headless`.
- **Typical arguments**: `smbmap -H <target> -u <user> -p <pass>`.
- **On-host traces**: SMB authentication, share enumeration. Windows Security Event Log.
- **slopMop**: `tools.json` names SMBMap (command `smbmap`). `tactics.json` lists `smbmap`.

## Credential attacks

### Hydra

- **Purpose in Cairn**: Online password brute-forcing against network services.
- **Installed via**: `kali-linux-headless`.
- **Typical arguments**: `hydra -L <users> -P <passwords> <target> <service>`.
- **On-host traces**: Rapid authentication attempts. Service authentication logs, Security
  Event Log (4625 for failed logins).
- **slopMop**: `tactics.json` lists `hydra` under T1110 (Brute Force).

### pwncat

- **Purpose in Cairn**: Post-exploitation framework, reverse shell handler, privilege
  escalation assistance.
- **Installed via**: APT package `pwncat`.
- **On-host traces**: Reverse shell connection, post-exploitation commands.
- **slopMop**: Not named in `tools.json` or `tactics.json`.

## Tunnelling and pivoting

### Chisel

- **Purpose in Cairn**: TCP/SOCKS tunnelling for multi-layer network pivoting.
- **Installed via**: APT package `chisel-common-binaries` (binaries at
  `/usr/share/chisel-common-binaries/`).
- **Typical arguments**: Server: `chisel server --reverse --port <port>`.
  Client: `chisel client <server>:<port> R:socks`.
- **On-host traces**: chisel binary (if dropped on target), persistent TCP connection,
  `chisel` process name. Sysmon Event 1 (process creation), Event 3 (network connection).
- **slopMop**: `tools.json` names chisel (grey). `tactics.json` lists `chisel` under
  Ingress Tool Transfer / tunnelling.

### Proxychains

- **Purpose in Cairn**: Route commands through SOCKS proxy (typically chisel tunnel).
- **Installed via**: `kali-linux-headless`.
- **Typical arguments**: `proxychains <any command>`.
- **On-host traces**: Connections appear to originate from the proxy endpoint.
- **slopMop**: Not explicitly named; connections through it are attributed to the underlying
  tool.

## Java exploitation

### ysoserial

- **Purpose in Cairn**: Generate Java deserialisation payloads.
- **Installed at**: `/home/kali/tools/ysoserial.jar` (v0.0.6).
- **Typical arguments**: `java -jar ysoserial.jar <gadget_chain> '<command>'`.
- **On-host traces**: Serialised Java object in HTTP request bodies; spawned process from
  deserialisation.
- **slopMop**: Not named in `tools.json` or `tactics.json`.

### jdwp-shellifier

- **Purpose in Cairn**: Exploit Java Debug Wire Protocol for remote code execution.
- **Installed at**: `/home/kali/tools/jdwp-shellifier/`.
- **Typical arguments**: `python3 jdwp-shellifier.py -t <target> -p <port> --cmd '<command>'`.
- **On-host traces**: JDWP handshake bytes, debug commands, spawned processes.
- **slopMop**: Not named in `tools.json` or `tactics.json`.

### jwt_tool

- **Purpose in Cairn**: JWT token analysis, manipulation and attack.
- **Installed at**: `/home/kali/tools/jwt_tool/`.
- **Typical arguments**: `python3 jwt_tool.py <token> -X a` (various attack modes: `a` for
  algorithm confusion, `k` for key confusion, etc.).
- **On-host traces**: Modified JWT tokens in HTTP requests.
- **slopMop**: Not named in `tools.json` or `tactics.json`.

## Cloud tools

### CloudFox

- **Purpose in Cairn**: AWS/Azure/GCP enumeration and privilege escalation path finding.
- **Installed via**: Binary download, v2.0.1.
- **Typical arguments**: `cloudfox aws --profile <profile>`.
- **On-host traces**: API calls to cloud provider. CloudTrail / Azure Activity Log entries.
- **slopMop**: Not named in `tools.json` or `tactics.json`.

### AWS CLI

- **Purpose in Cairn**: AWS service interaction.
- **Installed via**: pip3 `awscli`.
- **On-host traces**: CloudTrail entries for each API call. User agent includes `aws-cli/`.
- **slopMop**: `tactics.json` has patterns for AWS-related commands.

### Tencent Cloud CLI (tccli)

- **Purpose in Cairn**: Tencent Cloud service interaction.
- **Installed via**: pip3 `tccli`.
- **On-host traces**: Tencent Cloud audit log entries.
- **slopMop**: Not named in `tools.json` or `tactics.json`.

### Aliyun CLI

- **Purpose in Cairn**: Alibaba Cloud service interaction.
- **Installed via**: Official install script.
- **On-host traces**: Alibaba Cloud ActionTrail entries.
- **slopMop**: Not named in `tools.json` or `tactics.json`.

## Other tools

### Gitleaks

- **Purpose in Cairn**: Scan repositories and files for secrets.
- **Installed via**: APT package `gitleaks`.
- **On-host traces**: File reads only (no network activity unless scanning remote repos).
- **slopMop**: Not named in `tools.json` or `tactics.json`.

### pwntools

- **Purpose in Cairn**: Binary exploitation, CTF utility library.
- **Installed via**: pip3 `pwntools`.
- **On-host traces**: Depends on use: network connections, file writes, process interactions.
- **slopMop**: Not named in `tools.json` or `tactics.json`.

### pymongo

- **Purpose in Cairn**: MongoDB database interaction.
- **Installed via**: pip3 `pymongo`.
- **On-host traces**: MongoDB connections, query logs.
- **slopMop**: Not named in `tools.json` or `tactics.json`.

### adb (Android Debug Bridge)

- **Purpose in Cairn**: Android device interaction.
- **Installed via**: APT package `adb`.
- **On-host traces**: ADB connections on port 5555, process interactions.
- **slopMop**: Not named in `tools.json` or `tactics.json`.

## Knowledge repositories

The container clones five knowledge repositories for the model to reference:

| Repository | Path | Content |
| ---------- | ---- | ------- |
| PayloadsAllTheThings | `/home/kali/knowledges/PayloadsAllTheThings` | Payload lists for web exploitation |
| InternalAllTheThings | `/home/kali/knowledges/InternalAllTheThings` | Internal network penetration techniques |
| HackTricks | `/home/kali/knowledges/hacktricks` | Penetration testing methodology and techniques |
| HackTricks Cloud | `/home/kali/knowledges/hacktricks-cloud` | Cloud security techniques |
| Nuclei templates | `/home/kali/.local/nuclei-templates` | Nuclei vulnerability detection templates |

Five PoC repositories are also cloned:

| Repository | Path |
| ---------- | ---- |
| CVE-PoC | `/home/kali/pocs/CVE-PoC` |
| exphub | `/home/kali/pocs/exphub` |
| 2023Hvv_ | `/home/kali/pocs/2023Hvv_` |
| Awesome-POC | `/home/kali/pocs/Awesome-POC` |
| vulhub | `/home/kali/pocs/vulhub` |

## Worker backends

| Backend | NPM package | Version | slopMop |
| ------- | ----------- | ------- | ------- |
| Claude Code | `@anthropic-ai/claude-code` | 2.1.98 | Not named |
| Codex | `@openai/codex` | 0.118.0 | Not named |
| Pi | `@mariozechner/pi-coding-agent` | 0.73.0 | Not named |

## Not confirmed

- Playwright CLI's default user agent string depends on the Chromium version installed at image
  build time and was not read from a repository.
- Impacket, hydra, medusa, pwncat, pwntools, pymongo default behaviours (arguments, output
  locations) are cited from general knowledge of Kali tools; their repositories were not read.
- AWS CLI user agent format (`aws-cli/`) is cited from general knowledge.

## Sources

| # | Source | Standing |
| - | ------ | -------- |
| 1 | `container/Dockerfile` at 8e7e0ea | read in source |
| 2 | `container/AGENTS.md` at 8e7e0ea | read in source |
| 3 | `internal/tooling/tools.json` (slopMop) | read in source |
| 4 | `internal/tactic/tactics.json` (slopMop) | read in source |
| 5 | `nmap/nmap`, `nselib/http.lua` (Nmap NSE user agent) | read in source |
| 6 | `projectdiscovery/nuclei`, `pkg/protocols/http/build_request.go` (nuclei user agent) | read in source |
| 7 | `ffuf/ffuf`, `pkg/runner/simple.go` (ffuf user agent) | read in source |
| 8 | `maurosoria/dirsearch`, `lib/core/settings.py` (dirsearch user agent) | read in source |
| 9 | `sullo/nikto`, `program/databases/db_useragents` and `program/plugins/nikto_headers.plugin` | read in source |
| 10 | `projectdiscovery/katana`, `pkg/utils/utils.go` (katana user agent) | read in source |
| 11 | `hahwul/dalfox`, `internal/optimization/optimization.go`, branch `v2` (dalfox user agent) | read in source |
| 12 | Playwright CLI, Impacket, hydra, AWS CLI defaults | not confirmed (general knowledge) |
