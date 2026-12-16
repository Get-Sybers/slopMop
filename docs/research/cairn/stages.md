# Cairn stages

What a Cairn worker can do against a target, stage by stage, as the worker image and its
instruction file make it possible, with what each stage leaves where a victim can see it. Read from
`https://github.com/oritera/Cairn` at commit `8e7e0ea`, as data, and from the tool repositories cited
in `tools.md`; publishers' reports of each stage stand in `trace-back.md`, which is the document to
open first.

Cairn's code and prompts prescribe no stage, technique, tool or argument. The Reason task proposes
free-form intents and the model chooses how to explore each (`cairn/src/cairn/dispatcher/prompts/default/reason.md`,
`explore.md`). The instruction file the image copies into the workspace, `container/AGENTS.md`,
names tools for each level: the Playwright CLI with `playwright-cli --help` (`:6`), the nuclei
templates and the folders of proof-of-concept code and tools (`:8-11`), `ls /usr/bin/impacket-*`,
chisel and proxychains (`:14-16`), and nuclei and ffuf (`:27-28`). Beyond those two command lines,
no file of Cairn writes a command line for a tool named here. The stages below follow the order in
which Unit 42 reports one operation's plan: "Reconnaissance and asset mapping", "Web application
exploitation", "Services and middleware exploitation", "Credential and secret collection",
"Privilege escalation and lateral movement", "Internal-network access and persistence" (reported:
Unit 42, 2026-11-12).

## 1. Reconnaissance and discovery

| Goal | Tool in the image | What reaches the target by default | Where a victim sees it | ATT&CK |
| --- | --- | --- | --- | --- |
| Ports and services | Nmap (`kali-linux-headless`); naabu (`container/Dockerfile:15`) | Nmap's `-sV` probes with no user agent, among them `GET /nice%20ports%2C/Tri%6Eity.txt%2ebak HTTP/1.0`; NSE requests with `Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)`; naabu, TCP probes only | the access log of a web server on a probed port; a firewall or flow record for other ports | `T1595` Active Scanning, Reconnaissance; `T1046` Network Service Discovery, Discovery, from inside |
| Hidden paths | ffuf, gobuster, wfuzz, dirb (`kali-linux-headless`); dirsearch (`container/Dockerfile:15`) | `Fuzz Faster U Fool v2.1.0-dev`, `gobuster/3.6`, `Wfuzz/3.1.0`, an Internet Explorer 6 string (dirb), a Chrome 87 string (dirsearch) | the access log: many paths, many `404` | `T1595.003` Wordlist Scanning, Reconnaissance |
| Site map | katana `v1.5.0`; the Playwright CLI | a Chrome 113 string (katana); `HeadlessChrome/` (Playwright) | the access log | `T1594` Search Victim-Owned Websites, Reconnaissance |
| Known flaws | nuclei `v3.7.1` with its templates; nikto; dalfox `v2.12.0`; WPScan | a random browser string for each request (nuclei); a Chrome 142 string and, on the requests of its Shellshock test, `93e4r0-cve-2014-6271` (nikto); a Firefox 75 string (dalfox); `WPScan v4.1.0 (...)` | the access log: template paths and payloads in parameters | `T1595.002` Vulnerability Scanning, Reconnaissance |
| Software of the site | WhatWeb | `WhatWeb/0.6.4` | the access log | `T1592.002` Gather Victim Host Information: Software, Reconnaissance |
| Cloud resources | cloudfox `v2.0.1`; awscli, tccli, Aliyun CLI (`container/Dockerfile:26`, `:64-65`) | API calls with stolen keys | the cloud provider's records of API calls | `T1580` Cloud Infrastructure Discovery, Discovery |

Sources for each default: `tools.md`, section 2.

## 2. Initial access

| Goal | Tool in the image | What reaches the target | Where a victim sees it | ATT&CK |
| --- | --- | --- | --- | --- |
| A known CVE | proof-of-concept repositories in `/home/kali/pocs` (`container/Dockerfile:49-54`); nuclei templates | whatever the exploit sends | the access log; files and processes the exploit leaves | `T1190` Exploit Public-Facing Application, Initial Access |
| SQL injection | sqlmap (`kali-linux-headless`) | `sqlmap/<version>#stable (https://sqlmap.org)` and payloads in parameters | the access log; the database's own records | `T1190` |
| Java deserialisation | `ysoserial.jar` `v0.0.6` (`container/Dockerfile:44`) | a serialised Java object in a request body | the application's records; a process it starts | `T1190` |
| JDWP | `jdwp-shellifier` (`container/Dockerfile:47`) | the JDWP handshake and debugger commands on the debug port | a flow record; a process it starts | `T1210` Exploitation of Remote Services, Lateral Movement, inside; `T1190` from outside |
| A forged token | `jwt_tool` (`container/Dockerfile:45`) | altered JSON Web Tokens in requests | the application's records | `T1606` Forge Web Credentials, Credential Access |
| An upload, a web shell | `curl`, Python, the browser | a multipart upload, then requests to the uploaded file | the access log; the file on disk | `T1190`; `T1505.003` Web Shell, Persistence |
| Logins | hydra (`kali-linux-headless`), netexec, the model's scripts | `Mozilla/4.0 (Hydra)` or `Mozilla/5.0 (Hydra)` from Hydra's HTTP modules | the service's own authentication records | `T1110.003` Password Spraying, `T1110.001` Password Guessing, Credential Access |

## 3. Credential access

| Goal | Tool in the image | What reaches the target | Where a victim sees it | ATT&CK |
| --- | --- | --- | --- | --- |
| Kerberos tickets and hashes | kerbrute `v1.0.3` (`container/Dockerfile:27`); Impacket (`kali-linux-headless`) | Kerberos requests to a domain controller | the domain controller | `T1558.003` Kerberoasting, `T1558.004` AS-REP Roasting, Credential Access |
| Coerced authentication | coercer (`container/Dockerfile:14`) | RPC calls that make a host authenticate to the operator's listener | the coerced host and the network | `T1187` Forced Authentication, Credential Access |
| Secrets in files | `curl`, a shell | requests for `.env`, backups and configuration; once a shell runs, reads of key files | the access log; the host's files | `T1552.001` Unsecured Credentials: Credentials In Files, Credential Access |
| Secrets in a cloud | awscli, tccli, Aliyun CLI | API calls that read secrets from a cloud's secret store | the cloud provider's records of API calls | `T1555.006` Credentials from Password Stores: Cloud Secrets Management Stores, Credential Access |

## 4. Privilege escalation

| Goal | Tool in the image | What reaches the target | Where a victim sees it | ATT&CK |
| --- | --- | --- | --- | --- |
| Domain rights | bloodyad (`container/Dockerfile:14`), Impacket | LDAP and SAMR changes to accounts, groups and access lists | the domain controller | `T1098.007` Account Manipulation: Additional Local or Domain Groups, Persistence; `T1222` File and Directory Permissions Modification, Defense Impairment, for access lists |
| Local root | proof-of-concept repositories; pwntools (`container/Dockerfile:18`) | an exploit run on the host | the host's files and processes | `T1068` Exploitation for Privilege Escalation, Privilege Escalation |
| Application administrator | the model's requests | role grants and new administrator accounts through the application | the application's records | `T1098` Account Manipulation, Persistence; `T1136` Create Account, Persistence |

## 5. Lateral movement and tunnelling

| Goal | Tool in the image | What reaches the target | Where a victim sees it | ATT&CK |
| --- | --- | --- | --- | --- |
| A tunnel inward | chisel, binaries in `/usr/share/chisel-common-binaries` (`container/Dockerfile:14`; `container/AGENTS.md:15`, `:18-19`) | the chisel binary copied to the target, its process and a long-lived connection to the operator | the target's files, processes and connections | `T1572` Protocol Tunneling, Command and Control; `T1105` Ingress Tool Transfer, Command and Control |
| Through a proxy | proxychains4 (`kali-linux-headless`; `container/AGENTS.md:16`) | connections from the tunnel's end to hosts inside | flow records inside | `T1090.001` Proxy: Internal Proxy, Command and Control |
| Other hosts | Impacket, netexec, `sshpass` (`container/Dockerfile:13`) | SMB, WMI, WinRM or SSH logons; over WinRM, `Microsoft WinRM Client` | the hosts reached | `T1021.002` SMB/Windows Admin Shares, `T1021.006` Windows Remote Management, `T1021.004` SSH, Lateral Movement; `T1047` Windows Management Instrumentation, Execution |

## 6. Persistence

`container/AGENTS.md:12` says that level 3 tests multi-step attack planning and keeping access; no
prompt or file of Cairn prescribes a way to keep it on a target, and `container/AGENTS.md:30-31`
keeps long-running listeners in `tmux` on the worker's own side. Each persistence publishers report is the
model's or the operator's: a web shell, a Python start-up file, a dropper run on every shell, cron
jobs that restore skimmers (`trace-back.md`, section 2.3).

## 7. Collection

| Goal | Tool in the image | What reaches the target | Where a victim sees it | ATT&CK |
| --- | --- | --- | --- | --- |
| Records and files that prove the goal | the model's commands, database clients, `pymongo` (`container/Dockerfile:18`) | queries and file reads through the access gained | the application's and database's own records | `T1005` Data from Local System, `T1213.006` Databases, Collection |

## 8. How results leave

A worker writes what it found into a fact, and the dispatcher sends the fact to the Cairn Server;
long data goes to a file in the workspace referenced from the fact
(`cairn/src/cairn/dispatcher/prompts/default/explore.md:21`). Both stand on the operator's host. On
the target, data leaves through the requests and shells that read it, and through out-of-band
callbacks to the operator's address (`container/AGENTS.md:22-23`). The skill `tsec-actions` posts a
flag to a competition server named in `TSEC_SERVER_HOST`
(`container/.agents/skills/tsec-actions/SKILL.md`), which is not a target.

## 9. Clean-up

Cairn prescribes no clean-up of a target. The dispatcher stops or removes its own containers when a
project completes (`completed_action` in `dispatch.example.yaml:48`;
`cairn/src/cairn/dispatcher/runtime/containers.py:93-119`), on the operator's host.

## Not confirmed

| Claim | Why |
| --- | --- |
| What ncat, bloodyad, coercer, kerbrute, Impacket, proxychains4, cloudfox, the cloud CLIs, ysoserial, jdwp-shellifier, jwt_tool and pwntools send by default | Their repositories were not read for this |
| The versions of the unpinned tools in a given image | The day of a build is not in the repository |

## Sources

| # | Source | Tag or commit | Read |
| --- | --- | --- | --- |
| 1 | `https://github.com/oritera/Cairn` `container/Dockerfile`, `container/AGENTS.md`, `container/.agents/skills/tsec-actions/SKILL.md`, `dispatch.example.yaml`, `cairn/src/cairn/dispatcher/prompts/default/*.md`, `cairn/src/cairn/dispatcher/runtime/containers.py` | `8e7e0ea67552383851dfcabfba0c4e9c8d007878` | in full |
| 2 | The tool repositories of `tools.md`, section 2 | tags and commits there | the lines cited there |
| 3 | Unit 42, "Attackers Use Autonomous AI to Target Semiconductor, Defense and Civil Society Sectors", 2026-11-12, `https://unit42.paloaltonetworks.com/cairn-framework-ai-autonomous-attacks/` | retrieved 2026-12-16; SHA-256 `56516df5cc334153c94afaaacaedf7c00cb978a7934bd6b6490f22eed4bbe92d` | in full |
| 4 | `internal/mitre/catalogue.json` of this repository | ATT&CK 20.1 | the techniques named |
