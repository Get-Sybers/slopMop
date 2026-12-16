# Decepticon stages

Stage-by-stage tables of what the Decepticon framework's agents, prompts, skills
and kill-chain reference prescribe at each phase of an engagement: the goal,
what the result feeds, the technique, the tool and its arguments as the
repository writes them, what is left on the target host, where an investigator
finds it, and the ATT&CK technique identifier. For what a victim sees and how
each observable ties back to its cause, open `trace-back.md` first. Read from
`BitterSecurity/Decepticon` at commit `2436796`.

The kill-chain phase names are those of `killchain.yaml`
(**read in source**: `runtime/quantum-agent/assets/references/killchain.yaml:2-5`).
Where the repository prescribes a tool but does not write its exact
arguments (the agent prompts name tools without command lines, delegating
argument choice to the LLM), the tool entry is marked **tool prescribed,
arguments are the model's choice**. Where a prompt or skill writes an
exact command, it is quoted with its source.


## Reconnaissance

| Goal | Result feeds | Technique | Tool | Arguments as repository writes them | Left on target | Where investigator finds it | ATT&CK |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Port scanning and service identification | Attack surface for exploitation | Active scanning | nmap | **tool prescribed, arguments are the model's choice**; prompts name `nmap` without flags (`recon.md:66`, `killchain.yaml:11-13`) | SYN packets (or connect), service probes | Target's firewall/IDS logs, netflow, packet captures | T1046 |
| Internet-scale port scan | Fast initial port sweep | Active scanning | masscan | **tool prescribed** (`sandbox.Dockerfile:173`, `killchain.yaml:17-18`) | High-rate SYN flood from sandbox IP | Netflow, firewall logs, rate-limit alerts | T1046 |
| Subdomain enumeration | Subdomain inventory for further recon | Passive/active recon | subfinder v2.17.0 | **tool prescribed** (`sandbox.Dockerfile:13`, `killchain.yaml:26-29`) | DNS queries to public sources; no direct target contact for passive mode | DNS resolver logs (passive); target DNS logs (if active mode) | T1596 |
| HTTP probing and fingerprinting | Live host and technology inventory | Active scanning | httpx v1.12.0 (as `httpx-toolkit`) | **tool prescribed** (`sandbox.Dockerfile:14`, `killchain.yaml:36-39`) | HTTP/HTTPS requests with httpx default user agent | Web server access logs (user agent contains `httpx`) | T1595.002 |
| Web crawling for attack surface | Endpoint and parameter discovery | Active scanning | katana v1.8.0 | **tool prescribed** (`sandbox.Dockerfile:15`, `killchain.yaml:41-44`) | HTTP requests following links | Web server access logs | T1595.002 |
| DNS resolution and brute-force | Host and subdomain resolution | DNS queries | dnsutils (dig) | **tool prescribed** (`sandbox.Dockerfile:168`) | DNS queries | DNS server query logs | T1596.001 |
| Whois lookups | Domain registration intel | OSINT | whois | **tool prescribed** (`sandbox.Dockerfile:169`) | Whois queries to registrar | Registrar query logs | T1596 |
| CMS and technology identification | Technology stack fingerprinting | Active scanning | whatweb | **tool prescribed** (`sandbox.Dockerfile:172`, `killchain.yaml:53-54`) | HTTP requests with WhatWeb user agent | Web server access logs | T1592.004 |
| WAF detection | WAF presence before exploitation | Active scanning | wafw00f | **tool prescribed** (`killchain.yaml:57-59`) | HTTP requests with wafw00f probes | Web server access logs, WAF alert logs | T1595.002 |
| Email and name harvesting | OSINT for phishing and password attacks | OSINT | theharvester | **tool prescribed** (`killchain.yaml:62-64`) | Queries to search engines and public APIs | No direct target trace (passive) | T1589 |


## Exploitation

| Goal | Result feeds | Technique | Tool | Arguments as repository writes them | Left on target | Where investigator finds it | ATT&CK |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Template-based vulnerability scanning | Confirmed CVE or misconfiguration | Vuln scanning | nuclei v3.11.1 | **tool prescribed** (`sandbox.Dockerfile:17`, `killchain.yaml:78-79`) | HTTP requests with nuclei templates; default user agent `Nuclei - Open-source project (github.com/projectdiscovery/nuclei)` (**not confirmed** from source) | Web server logs, WAF/IDS alerts | T1190 |
| SQL injection exploitation | Database access, credential dump | SQLi | sqlmap | **tool prescribed** (`sandbox.Dockerfile:179`, `killchain.yaml:83-84`, `exploit.md:57`); default user agent `sqlmap/1.x.x#stable (...)` (**not confirmed** from source) | HTTP requests with injection payloads in parameters | Web server logs (long query strings, error-based payloads), database query logs | T1190 |
| Directory and path discovery | Hidden endpoints | Content discovery | gobuster v3.8.2 | **tool prescribed** (`sandbox.Dockerfile:18`, `killchain.yaml:93-95`) | High-volume HTTP requests to enumerated paths; default user agent `gobuster/3.x.x` (**not confirmed** from source) | Web server access logs (many 404s, rapid sequential requests) | T1595.003 |
| Directory brute-forcing | Hidden endpoints | Content discovery | dirsearch | **tool prescribed** (`killchain.yaml:98-99`) | HTTP requests to enumerated paths | Web server access logs | T1595.003 |
| Web fuzzing | Parameter and path discovery | Fuzzing | ffuf | **tool prescribed** (`killchain.yaml:87-89`); not in sandbox apt but in killchain reference | HTTP requests with fuzzed values | Web server access logs | T1595.003 |
| Web server vulnerability scan | Known vulnerabilities | Vuln scanning | nikto | **tool prescribed** (`sandbox.Dockerfile:180`, `killchain.yaml:101-103`) | HTTP requests with Nikto user agent `Mozilla/5.00 (Nikto/2.x.x)` (**not confirmed** from source) | Web server access logs, IDS alerts | T1595.002 |
| TLS/SSL testing | Cipher and protocol weaknesses | Configuration audit | testssl | **tool prescribed** (`killchain.yaml:107-108`) | TLS handshakes with varied cipher suites | Network captures, TLS audit logs | T1595.002 |
| Adversary emulation / C2 | Persistent access via implant | C2 framework | sliver | **tool prescribed** (`sandbox.Dockerfile:191`, `killchain.yaml:111-113`); C2 server in `c2-sliver` container | Implant binary on target, C2 callbacks, DNS/HTTP/HTTPS beacons | EDR process logs, network connections to C2 IP, DNS query logs | T1071 |
| Directory brute-forcing (secondary) | Hidden paths | Content discovery | dirb | **tool prescribed** (`sandbox.Dockerfile:181`) | HTTP requests | Web server access logs | T1595.003 |


## Credential access

| Goal | Result feeds | Technique | Tool | Arguments as repository writes them | Left on target | Where investigator finds it | ATT&CK |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Online password brute-force | Valid credentials | Brute force | hydra | **tool prescribed** (`sandbox.Dockerfile:178`, `killchain.yaml:128-130`) | Login attempts to target services | Authentication logs, account lockout events, SIEM alerts | T1110.001 |
| Kerberos AS-REP roasting | Crackable hashes for accounts without pre-auth | AS-REP roast | impacket-GetNPUsers | **tool prescribed** (`killchain.yaml:144-145`, `ad_operator.md` implied) | Kerberos AS-REQ/AS-REP traffic | Domain controller security logs (event 4768), Kerberos audit | T1558.004 |
| Kerberoasting | Crackable SPN ticket hashes | Kerberoast | impacket-GetUserSPNs | **tool prescribed** (`killchain.yaml:148-149`) | TGS-REQ for SPNs | DC security logs (event 4769, encryption type 0x17) | T1558.003 |
| AD/SMB/WinRM credential spray | Valid domain credentials | Credential spray | CrackMapExec / NetExec | **tool prescribed** (`sandbox.Dockerfile:196`, `killchain.yaml:155-161`, `ad_operator.md:31`) | SMB/WinRM login attempts | Windows security logs (events 4625, 4624), SIEM | T1110.003 |
| Kerberos enumeration and brute-force | Valid usernames and credentials | Kerberos brute force | kerbrute | **tool prescribed** (`killchain.yaml:163-165`) | Kerberos AS-REQ traffic | DC security logs (event 4768) | T1110.002 |
| AD CS enumeration and abuse | Certificate-based privesc | ADCS abuse | certipy | **tool prescribed** (`killchain.yaml:168-170`, `ad_operator.md:31`) | LDAP queries, certificate requests | DC security logs, CA audit logs | T1649 |
| NTLM relay | Credential relay for lateral access | NTLM relay | responder + python3-impacket (ntlmrelayx) | **tool prescribed** (`sandbox.Dockerfile:195-197`); "canonical internal-network AD attack" per Dockerfile comment | Responder poisoning on the network, relay connections | LLMNR/NBT-NS traffic, Windows security logs, SIEM | T1557.001 |
| Offline password cracking | Cleartext passwords from hashes | Hash cracking | hashcat | **tool prescribed** (`killchain.yaml:119-120`, `postexploit.md:34`) | None on target (offline) | N/A (operator host) | T1110.002 |
| Offline password cracking | Cleartext passwords from hashes | Hash cracking | john | **tool prescribed** (`killchain.yaml:123-124`) | None on target (offline) | N/A (operator host) | T1110.002 |


## Discovery

| Goal | Result feeds | Technique | Tool | Arguments as repository writes them | Left on target | Where investigator finds it | ATT&CK |
| --- | --- | --- | --- | --- | --- | --- | --- |
| AD attack-path visualisation | Lateral movement paths, privesc routes | Graph analysis | BloodHound CE (via BHCE REST API) | BHCE runs as opt-in workload (`docker-compose.yml:791-854`); agent calls via `bh_ingest_zip` and graph queries | SharpHound data collection (if used from target) | DC security logs, LDAP query logs | T1087.002 |
| AD data collection | BloodHound ingest data | LDAP/SMB enumeration | sharphound / bloodhound-python | **tool prescribed** (`killchain.yaml:179-181`, `ad_operator.md:31`) | LDAP queries, SMB session, process on target | DC security logs, process logs, LDAP audit | T1087.002 |
| LDAP directory queries | User, group, computer enumeration | LDAP query | ldapsearch | **tool prescribed** (`killchain.yaml:185-186`, `ad_operator.md:31`) | LDAP bind and search operations | LDAP audit logs | T1087.002 |
| SMB share and user enumeration | Network share inventory | SMB enumeration | enum4linux-ng | **tool prescribed** (`killchain.yaml:189-191`) | SMB sessions, RPC calls | Windows security logs, SMB audit | T1135 |
| AD DNS zone dump | DNS records for internal hosts | DNS zone transfer | adidnsdump | **tool prescribed** (`killchain.yaml:194-196`) | DNS queries, LDAP queries | DNS server logs, DC logs | T1018 |
| Port scan (naabu) | Fast port discovery | Active scanning | naabu v2.6.1 | **tool prescribed** (`sandbox.Dockerfile:17, 234`) | SYN packets | Firewall/IDS logs | T1046 |


## Lateral movement

| Goal | Result feeds | Technique | Tool | Arguments as repository writes them | Left on target | Where investigator finds it | ATT&CK |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Interactive WinRM shell | Remote command execution | WinRM | evil-winrm | **tool prescribed** (`killchain.yaml:201-203`, `postexploit.md:34`) | WinRM session, PowerShell remoting logs | Windows event logs (event 4648, 91, 161), WinRM operational log | T1021.006 |
| Remote execution via PsExec | Service-based execution | Service creation | psexec.py (Impacket) | **tool prescribed** (`killchain.yaml:206-207`) | Service created and started on target, executable dropped to `ADMIN$` | Windows security logs (event 7045, 4697), service creation | T1569.002 |
| WMI-based execution | Fileless remote execution | WMI | wmiexec.py (Impacket) | **tool prescribed** (`killchain.yaml:210-211`) | WMI process creation on target | Windows event logs (Sysmon event 1, WMI logs) | T1047 |
| SMB-based execution | Service-based execution | SMB service | smbexec.py (Impacket) | **tool prescribed** (`killchain.yaml:214-215`) | Service creation on target | Windows security logs, service logs | T1569.002 |
| DCOM-based execution | DCOM remote execution | DCOM | dcomexec.py (Impacket) | **tool prescribed** (`killchain.yaml:220-223`) | DCOM process on target | Windows event logs, Sysmon | T1021.003 |
| TCP/UDP tunnelling | Pivot through compromised host | Tunnelling | chisel | **tool prescribed** (`killchain.yaml:225-228`); **not in sandbox image** (deferred) | Chisel client process on pivot host, listening port | Process list, netstat, Sysmon | T1572 |
| Advanced tunnelling | Network pivoting | Tunnelling | ligolo-ng | **tool prescribed** (`killchain.yaml:230-233`, `postexploit.md:34`); **not in sandbox image** (deferred) | Ligolo agent process on pivot host | Process list, network connections | T1572 |
| SSH pivoting | Multi-hop lateral movement | SSH | openssh-client + sshpass | **tool prescribed** (`sandbox.Dockerfile:184-186`); "lateral movement / multi-host scenarios" per Dockerfile comment | SSH sessions on pivot hosts | SSH auth logs, `authorized_keys`, `known_hosts` | T1021.004 |


## Privilege escalation

| Goal | Result feeds | Technique | Tool | Arguments as repository writes them | Left on target | Where investigator finds it | ATT&CK |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Linux privesc enumeration | Kernel/config weaknesses | Enumeration | linpeas | **tool prescribed** (`killchain.yaml:237-239`) | Script execution, temp files | Process logs, `/tmp/` artefacts, bash history | T1068 |
| Windows privesc enumeration | Service/registry weaknesses | Enumeration | winpeas | **tool prescribed** (`killchain.yaml:241-243`, `postexploit.md:34`) | Script execution, temp files | Process logs, Windows event logs | T1068 |
| Kernel exploit suggestion | Specific exploit for installed kernel | Exploit suggestion | linux-exploit-suggester | **tool prescribed** (`killchain.yaml:246-248`) | None (analysis tool) | N/A (operator-side) | T1068 |
| Windows exploit suggestion | Missing-KB exploits | Exploit suggestion | windows-exploit-suggester | **tool prescribed** (`killchain.yaml:250-253`) | None (analysis tool) | N/A (operator-side) | T1068 |
| Kerberos ticket abuse | TGT/TGS manipulation | Kerberos abuse | rubeus | **tool prescribed** (`killchain.yaml:255-258`, `exploit.md:57`, `postexploit.md:34`) | Kerberos ticket requests | DC security logs (events 4768, 4769) | T1558 |
| AD attack path analysis | Attack paths from BloodHound data | Graph analysis | ad-miner | **tool prescribed** (`killchain.yaml:260-263`) | None on target (analysis tool) | N/A (operator-side) | T1087.002 |


## Persistence

| Goal | Result feeds | Technique | Tool | Arguments as repository writes them | Left on target | Where investigator finds it | ATT&CK |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Windows persistence | Multiple persistence techniques | Persistence toolkit | sharppersist | **tool prescribed** (`killchain.yaml:268-270`) | Scheduled tasks, services, registry keys on target | Windows event logs, registry, Task Scheduler, services | T1053, T1543 |
| Linux process monitoring | Spot cron jobs for persistence | Process monitor | pspy | **tool prescribed** (`killchain.yaml:272-274`) | Process execution on target | Process logs, `/proc/` monitoring | T1057 |
| C2 implant persistence | Long-term access | C2 beacon | sliver / havoc | Deployed via C2 workload (`decepticon.md:81-86`) | Implant binary, callback traffic, possible service/scheduled task | EDR, process logs, network connections, persistence mechanism logs | T1071, T1053 |


## Defence evasion

| Goal | Result feeds | Technique | Tool | Arguments as repository writes them | Left on target | Where investigator finds it | ATT&CK |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Binary obfuscation | EDR-evading payloads | Compile-time obfuscation | obfuscator-llvm | **tool prescribed** (`killchain.yaml:278-280`) | Obfuscated binary on target | Static analysis of dropped binary, AV/EDR process scan | T1027 |
| Shellcode generation | Position-independent shellcode | PE to shellcode | donut | **tool prescribed** (`killchain.yaml:283-285`) | Shellcode in memory or on disk | Memory forensics, AV detection | T1055 |
| EDR bypass | Suspended process injection | Suspended process | freeze | **tool prescribed** (`killchain.yaml:288-290`) | Injected process on target | EDR behavioural detection, memory forensics | T1055 |
| Process injection | Threadless injection | Injection technique | threadless-inject | **tool prescribed** (`killchain.yaml:293-295`) | Injected code in target process | Memory forensics, EDR | T1055 |
| JSFuck payload encoding | Payload obfuscation | Encoding | nodejs/npm | Sandbox installs nodejs+npm for "JSFuck payload encoding/validation" (`sandbox.Dockerfile:188-189`) | Encoded JavaScript payload | Web server logs (unusual JS in parameters), WAF logs | T1027 |


## Command and control

| Goal | Result feeds | Technique | Tool | Arguments as repository writes them | Left on target | Where investigator finds it | ATT&CK |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Adversary emulation C2 | Persistent operator access | Multi-protocol C2 | sliver | Server in `c2-sliver` container on `sandbox-net`; client in sandbox (`docker-compose.yml:625-643`) | Implant callbacks (HTTP/HTTPS/DNS/mTLS) | Network traffic analysis, DNS logs, EDR, proxy logs | T1071 |
| Malleable C2 | Alternative C2 framework | Malleable profiles | havoc | Server in `c2-havoc` container, profile at `havoc.yaotl`, port 40056 (`docker-compose.havoc.yml:1-35`) | Havoc demon callbacks | Network analysis (HTTPS to port 40056 or configured listener), EDR | T1071 |
| Multi-agent C2 | Collaborative C2 | Multi-agent framework | mythic | **tool prescribed** in killchain (`killchain.yaml:304-306`); no container in compose | Agent callbacks | Network and EDR analysis | T1071 |
| Stage-1 C2 | Multi-session reverse shells | Lightweight C2 | villain | **tool prescribed** in killchain (`killchain.yaml:309-311`); no container in compose | Reverse shell traffic | Network analysis | T1071 |


## Collection

| Goal | Result feeds | Technique | Tool | Arguments as repository writes them | Left on target | Where investigator finds it | ATT&CK |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Local credential retrieval | Cleartext credentials from stored locations | Credential dump | lazagne | **tool prescribed** (`killchain.yaml:347-349`) | Process execution on target | Process logs, AV/EDR detection | T1555 |
| Windows credential dump | Credential material from LSASS | Memory dump | mimikatz | **tool prescribed** (`killchain.yaml:352-354`, `postexploit.md:34`) | Process access to LSASS, possible debug privilege use | Windows security logs (event 4688, Sysmon event 10), EDR alerts | T1003.001 |
| Nanodump (LSASS) | LSASS minidump | Memory dump | nanodump | **tool prescribed** (`postexploit.md:34`) | Minidump file, LSASS access | Sysmon event 10, EDR, file system | T1003.001 |


## Exfiltration

| Goal | Result feeds | Technique | Tool | Arguments as repository writes them | Left on target | Where investigator finds it | ATT&CK |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Cloud storage sync | Fast data exfiltration | Cloud transfer | rclone | **tool prescribed** (`killchain.yaml:319-321`) | rclone process, network connections to cloud provider | Process logs, network logs (HTTPS to cloud storage API) | T1567 |
| DNS exfiltration | Covert data exfiltration | DNS tunnelling | dnsexfil / dnsteal | **tool prescribed** (`killchain.yaml:323-325`) | DNS TXT queries from target | DNS server query logs, network captures | T1048.003 |


## Weaponisation and delivery

| Goal | Result feeds | Technique | Tool | Arguments as repository writes them | Left on target | Where investigator finds it | ATT&CK |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Payload generation | Shellcode / executable | Payload creation | msfvenom | **tool prescribed** (`killchain.yaml:331-333`); "Legacy only" per comment | Generated payload file | File analysis, AV/EDR on delivery | T1587.001 |
| Phishing campaigns | Initial access via phishing | Social engineering | gophish | **tool prescribed** (`killchain.yaml:336-338`) | Phishing emails in inbox, tracking pixel callbacks | Email gateway logs, URL proxy logs | T1566 |
| MFA bypass phishing | Token theft via MitM | Adversary-in-the-middle | evilginx2 | **tool prescribed** (`killchain.yaml:341-343`, `phisher` agent) | Phishing page mimicking target login | Email logs, proxy logs, authentication logs (unusual session tokens) | T1557 |


## Impact

| Goal | Result feeds | Technique | Tool | Arguments as repository writes them | Left on target | Where investigator finds it | ATT&CK |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Volume shadow copy manipulation | Shadow copy access or destruction | VSS manipulation | diskshadow | **tool prescribed** (`killchain.yaml:357-360`) | VSS operations on target | Windows event logs (VSS events), Sysmon | T1490 |


## Not confirmed

- Exact command-line arguments for every tool. The agent prompts name tools
  but do not write specific flags or arguments; the LLM selects arguments at
  runtime. The only arguments visible in source are tool names and version
  pins in the Dockerfile and killchain.yaml.
- Default user agents for nuclei, sqlmap, gobuster, nikto, httpx. These are
  well-known from the tools' own repositories but were not read in this
  checkout. They are marked **not confirmed** in the tables above.
- Whether the Metasploit Framework (beyond msfvenom) is installed in the
  sandbox. The README mentions `msfconsole` as an example of interactive
  tools, but `metasploit-framework` is not in the sandbox apt install list.
- Whether any tool writes output to a default-named file inside the
  workspace that an investigator could key on. The prompts instruct agents
  to redirect output to files but do not prescribe specific filenames
  beyond the workspace directory structure.


## Sources

| Source | Read in full |
| --- | --- |
| `runtime/quantum-agent/assets/references/killchain.yaml` | Yes |
| `containers/sandbox.Dockerfile` | Yes (428 lines) |
| `runtime/quantum-agent/role_roster.json` | Yes |
| `runtime/quantum-agent/assets/prompts/standard/recon.md` | Yes |
| `runtime/quantum-agent/assets/prompts/standard/exploit.md` | Yes |
| `runtime/quantum-agent/assets/prompts/standard/postexploit.md` | Yes |
| `runtime/quantum-agent/assets/prompts/standard/ad_operator.md` | Yes |
| `runtime/quantum-agent/assets/prompts/standard/cloud_hunter.md` | Lines 1-42 |
| `runtime/quantum-agent/assets/prompts/standard/decepticon.md` | Yes |
| `docker-compose.yml` | Yes |
| `docker-compose.havoc.yml` | Yes |
