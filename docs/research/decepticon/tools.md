# Decepticon tools

One entry per offensive or grey tool that Decepticon's sandbox installs, its agent
prompts prescribe, or its kill-chain reference names; and whether slopMop's
`internal/tooling/tools.json` or `internal/tactic/tactics.json` names it now.
For what a victim sees and how each observable ties back to its cause, open
`trace-back.md` first. Read from `BitterSecurity/Decepticon` at commit `2436796`
and slopMop's data files.


## Tools installed in the sandbox image

These are present in the Kali sandbox container at build time.

### Pinned Go tools (checksum-verified from GitHub releases)

| Tool | Version | Binary path in sandbox | In `tools.json` | In `killchain.yaml` |
| --- | --- | --- | --- | --- |
| subfinder | v2.17.0 | `/usr/local/bin/subfinder` | No | Yes (`recon`) |
| httpx | v1.12.0 | `/usr/local/bin/httpx-toolkit` | No | Yes (`recon`) |
| katana | v1.8.0 | `/usr/local/bin/katana` | No | Yes (`recon`) |
| nuclei | v3.11.1 | `/usr/local/bin/nuclei` | No | Yes (`exploitation`) |
| naabu | v2.6.1 | `/usr/local/bin/naabu` | No | No |
| gobuster | v3.8.2 | `/usr/local/bin/gobuster` | Yes (as `gobuster`, by its user agent) | Yes (`exploitation`) |

(**read in source**: `containers/sandbox.Dockerfile:13-18, 230-235`)

### Apt-installed tools

| Tool | Package | In `tools.json` | In `killchain.yaml` |
| --- | --- | --- | --- |
| Nmap | `nmap` | Yes (as `Nmap`, grey, by its addresses and its user agent) | Yes (`recon`) |
| dig (dnsutils) | `dnsutils` | No | No |
| whois | `whois` | No | No |
| netcat | `netcat-openbsd` | No | No |
| ping | `iputils-ping` | No | No |
| WhatWeb | `whatweb` | Yes (as `WhatWeb`, grey, by its user agent) | Yes (`recon`) |
| Masscan | `masscan` | No | Yes (`recon`) |
| Hydra | `hydra` | Yes (as `Hydra`, by its addresses and its user agent) | Yes (`credential-access`) |
| sqlmap | `sqlmap` | Yes (as `sqlmap`, by its addresses and its user agent) | Yes (`exploitation`) |
| Nikto | `nikto` | No | Yes (`exploitation`) |
| smbclient | `smbclient` | No | No |
| dirb | `dirb` | No | No |
| openssh-client | `openssh-client` | No | No |
| sshpass | `sshpass` | No | No |
| Node.js | `nodejs` | No | No |
| npm | `npm` | No | No |
| Sliver (C2 client) | `sliver` | No | Yes (`exploitation`, `command-and-control`) |
| Responder | `responder` | Yes (as `Responder`) | No |
| Impacket | `python3-impacket` | Yes (as `Impacket`) | Yes (via `impacket-Get*`, `psexec.py`, `wmiexec.py`, `smbexec.py`, `dcomexec.py`) |
| adb | `adb` | No | No |
| apktool | `apktool` | No | No |
| YARA | `yara` | No | No |
| Exploit-DB (optional) | `exploitdb` | No | No |
| curl | `curl` | No | No |
| wget | `wget` | Yes (as `Wget`, grey) | No |

(**read in source**: `containers/sandbox.Dockerfile:150-204, 216-224`)

### Pip-installed tools

| Tool | Package | In `tools.json` |
| --- | --- | --- |
| curl_cffi | `curl_cffi==0.15.0` | No |
| beautifulsoup4 | `beautifulsoup4>=4.12.0` | No |
| Playwright | `playwright>=1.48.0` | No |
| yt-dlp | `yt-dlp>=2025.1.1` | No |
| FastAPI | `fastapi>=0.115.0` | No |
| uvicorn | `uvicorn>=0.30.0` | No |
| deepagents | `deepagents>=0.5.0` | No |

(**read in source**: `containers/sandbox.Dockerfile:277-305`)

### Built-from-source tools

| Tool | Source | In `tools.json` |
| --- | --- | --- |
| Obscura (browser provider) | `h4ckf0r0day/obscura` at commit `3bae609` | No |
| Chromium | Kali apt (opt-in, `INSTALL_BROWSER=true` default) | No |

(**read in source**: `containers/sandbox.Dockerfile:104-126, 330-338`)

### Optional reversing tools (default off)

| Tool | Package / source | In `tools.json` |
| --- | --- | --- |
| Ghidra 12.1 | GitHub release, pinned build `20260513` | No |
| radare2 | Kali apt | No |
| binwalk | Kali apt | No |
| OpenJDK 21 | Kali apt | No |

(**read in source**: `containers/sandbox.Dockerfile:341-377`)


## Tools prescribed by agent prompts but not in the sandbox image

These are named in specialist agent prompts or the role roster and are expected to
be installed at runtime via `apt-get install` or `pip install`.

| Tool | Named by agent | In `tools.json` | In `killchain.yaml` |
| --- | --- | --- | --- |
| Mimikatz | `postexploit` | Yes (as `mimikatz`) | Yes (`collection`) |
| nanodump | `postexploit` | No | No |
| Rubeus | `exploit`, `postexploit` | No | Yes (`privilege-escalation`) |
| CrackMapExec | `exploit`, `ad_operator` | Yes (as `CrackMapExec`) | Yes (`credential-access`) |
| NetExec | `exploit`, `ad_operator` | Yes (as `NetExec`) | Yes (`credential-access`) |
| Evil-WinRM | `postexploit` | Yes (as `Evil-WinRM`) | Yes (`lateral-movement`) |
| Ligolo-ng | `postexploit` | No | Yes (`lateral-movement`) |
| Chisel | `postexploit` | Yes (as `chisel`, grey) | Yes (`lateral-movement`) |
| Hashcat | `postexploit`, `ad_operator` | No | Yes (`credential-access`) |
| Certipy | `ad_operator` | No | Yes (`credential-access`) |
| BloodHound.py | `ad_operator` | Yes (as `BloodHound.py`) | No |
| ldapdomaindump | `ad_operator` | Yes (as `ldapdomaindump`) | No |
| AWS CLI | `cloud_hunter` | No | No |
| az CLI | `cloud_hunter` | No | No |
| gcloud | `cloud_hunter` | No | No |
| kubectl | `cloud_hunter` | No | No |
| ScoutSuite | `cloud_hunter` | No | No |
| Prowler | `cloud_hunter` | No | No |
| CloudMapper | `cloud_hunter` | No | No |
| pacu | `cloud_hunter` | No | No |
| ysoserial | `exploit` | No | No |
| Slither | `contract_auditor` (implied) | No | No |
| Foundry | `contract_auditor` (implied) | No | No |
| semgrep | `analyst` (implied) | No | No |
| bandit | `analyst` (implied) | No | No |
| gitleaks | `analyst` (implied) | No | No |
| frida | `mobile_operator` (implied) | Yes (as `Frida`, grey) | No |
| objection | `mobile_operator` (implied) | No | No |
| jadx | `mobile_operator` (implied) | No | No |
| Volatility3 | `forensicator` (implied) | No | No |

(**read in source**: agent prompts throughout, `role_roster.json` descriptions)


## Tools in kill-chain reference only (not in sandbox image or agent prompts)

These appear in `killchain.yaml` but are not installed in the sandbox image and
are not specifically named in agent prompts (though agents may choose them).

| Tool | Kill-chain phase | In `tools.json` |
| --- | --- | --- |
| RustScan | `recon` | No |
| amass | `recon` | No |
| dnsx | `recon` | No |
| wafw00f | `recon` | No |
| theHarvester | `recon` | Yes (as `theHarvester`) |
| Shodan | `recon` | No |
| fierce | `recon` | No |
| ffuf | `exploitation` | Yes (as `ffuf`, by its user agent) |
| dirsearch | `exploitation` | No |
| testssl | `exploitation` | No |
| John the Ripper | `credential-access` | No |
| Medusa | `credential-access` | Yes (as `Medusa`) |
| patator | `credential-access` | No |
| impacket-GetNPUsers | `credential-access` | (covered by `Impacket`) |
| impacket-GetUserSPNs | `credential-access` | (covered by `Impacket`) |
| kerbrute | `credential-access` | No |
| SharpHound | `discovery` | No |
| ldapsearch | `discovery` | Yes (as `OpenLDAP`, grey) |
| enum4linux-ng | `discovery` | No (but `enum4linux` is in tools.json) |
| adidnsdump | `discovery` | No |
| linpeas | `privilege-escalation` | No |
| winpeas | `privilege-escalation` | No |
| linux-exploit-suggester | `privilege-escalation` | No |
| windows-exploit-suggester | `privilege-escalation` | No |
| ad-miner | `privilege-escalation` | No |
| SharPersist | `persistence` | No |
| pspy | `persistence` | No |
| obfuscator-llvm | `defense-evasion` | No |
| donut | `defense-evasion` | No |
| Freeze | `defense-evasion` | No |
| ThreadlessInject | `defense-evasion` | No |
| Mythic | `command-and-control` | No |
| Havoc | `command-and-control` | No |
| Villain | `command-and-control` | No |
| rclone | `exfiltration` | No |
| dnsexfil / dnsteal | `exfiltration` | No |
| msfvenom | `weaponization` | No |
| GoPhish | `delivery` | No |
| evilginx2 | `delivery` | No |
| LaZagne | `collection` | No |
| diskshadow | `impact` | No |

(**read in source**: `killchain.yaml:1-360`)


## C2 frameworks as infrastructure

| Framework | Compose service | Profile | Network | In `tools.json` |
| --- | --- | --- | --- | --- |
| Sliver | `c2-sliver` | `c2-sliver` | `sandbox-net` | No |
| Havoc | `c2-havoc` | `c2-havoc` | `sandbox-net` | No |
| BloodHound CE | `bhce` | `ad` | `decepticon-net` | (BloodHound.py is in tools.json) |

(**read in source**: `docker-compose.yml:625-854`, `docker-compose.havoc.yml:1-35`)


## Summary: slopMop coverage

`internal/tooling/tools.json` names 21 tools that overlap with Decepticon's
toolset: Nmap (grey), Hydra, mimikatz, CrackMapExec, NetExec, Impacket,
Responder, Evil-WinRM, BloodHound.py, ldapdomaindump, theHarvester, Wget (grey),
Medusa, OpenLDAP/ldapsearch (grey), enum4linux, sqlmap, gobuster, WhatWeb (grey),
ffuf, chisel (grey) and Frida (grey). A tool is named by the addresses that sign
its files, by the user agent it sends by default (`agents`), or by both: gobuster,
ffuf and WhatWeb by their user agents alone, and Nmap, Hydra and sqlmap by both
(**read in source**: `internal/tooling/tools.json`).

`internal/tooling/tools.json` does not name: subfinder, httpx, katana, nuclei,
naabu, nikto, masscan, Sliver, Havoc, Mythic, Rubeus, Certipy, Hashcat, John the
Ripper, Ligolo-ng, kerbrute, dirsearch, wafw00f, amass, dnsx, RustScan, Shodan,
ScoutSuite, Prowler, pacu, rclone, GoPhish, evilginx2, linpeas, winpeas, pspy,
LaZagne, nanodump, donut, Freeze, ThreadlessInject, obfuscator-llvm, SharPersist,
ad-miner, testssl, msfvenom, diskshadow, Obscura.

`internal/tactic/tactics.json` files the commands of each tactic of ATT&CK under
the technique each one is, where its name alone says which. Of Decepticon's
tools it files `nuclei` and `nikto` under `T1595.002` and `gobuster`, `dirb`,
`ffuf` and `dirsearch` under `T1595.003`, Reconnaissance, and names `whatweb`,
`httpx`, `subfinder`, `amass` and `katana` under Discovery
(**read in source**: `internal/tactic/tactics.json`).
`internal/activity/activities.json` holds patterns that match some tool output
(credential file access, cloud API calls, cloud metadata access, vault operations)
but does not name Decepticon-specific tools or structures
(**read in source**: `internal/activity/activities.json`).


## Not confirmed

- Default user agents for nuclei, sqlmap, gobuster, nikto, httpx, katana, naabu,
  masscan, WhatWeb, wafw00f. These are known from the tools' own repositories but
  were not read in this checkout.
- Whether the Kali rolling image brings additional tools not listed in the
  Dockerfile `apt-get install` stanza (Kali's base image includes some tools).
- Whether `msfconsole` (Metasploit Framework, beyond msfvenom) is available in the
  sandbox. The README mentions it as an example of interactive tools, but it is not
  in the apt install list.
- Exact tool versions for apt-installed packages (Kali rolling pins only by
  repository state at build time).


## Sources

| Source | Read in full |
| --- | --- |
| `containers/sandbox.Dockerfile` | Yes (428 lines) |
| `runtime/quantum-agent/assets/references/killchain.yaml` | Yes |
| `runtime/quantum-agent/role_roster.json` | Yes |
| Agent prompts (`runtime/quantum-agent/assets/prompts/standard/*.md`) | Key prompts read in full |
| `docker-compose.yml` | Yes |
| `docker-compose.havoc.yml` | Yes |
| `internal/tooling/tools.json` | Yes |
| `internal/tactic/tactics.json` | Yes |
| `internal/activity/activities.json` | Grep-based search |
