# ARTEX stages: discovery through clean-up

What each stage of an ARTEX intrusion does, the tools and arguments it prescribes, and
what it leaves on the target. `trace-back.md` is the document to open first. Read from
four checkouts as data (nothing run) and tool repositories on GitHub.

---

## Stage tables

### Discovery

| Goal | What the result feeds | Technique | Tool and arguments | What is left on the target | Where an investigator finds it | ATT&CK |
| --- | --- | --- | --- | --- | --- | --- |
| Map the attack surface: identify entry points, parameters, trust boundaries | Planner uses facts to generate exploitation intents | Port scanning | The model chooses nmap arguments; the custom `artex-nmap` binary (`Dockerfile.worker:122-125`) proxies TCP connections through the egress proxy. No specific nmap arguments are prescribed in the prompts (**inferred**: typical usage is `-sT -Pn` via TCP connect) | TCP connection attempts to each probed port; SYN+ACK or RST responses | Firewall/IDS logs, netflow, Sysmon Event 3 | T1046 |
| Subdomain enumeration | Asset graph, further probing | DNS brute-force | `subfinder -d <domain> -silent` (prescribed in `skills/api-recon/`) | DNS queries to resolvers; no direct target contact | Passive DNS logs, resolver query logs | T1596.001 |
| Web content discovery | Exploitation intents for found paths | Directory/file brute-force | ffuf is installed in `Dockerfile.worker:9-32` (v2.3.0) with wordlists at `/opt/wordlists/` (`:144`). The worker prompt references `/opt/wordlists/api.txt` for discovery completeness (`worker.go:301`). No specific ffuf command line is prescribed (**inferred**: `ffuf -u <url>/FUZZ -w /opt/wordlists/api.txt`) | HTTP requests to each tested path; 200/403/301 responses; ffuf default UA `Fuzz Faster U Fool v2.3.0` | Web server access logs | T1595.003 |
| Technology fingerprinting | Planner decides exploitation class | HTTP probing | httpx is named in `tactics.json` under Discovery and installed in the main `Dockerfile`. No specific httpx command is prescribed (**inferred**: `httpx -u <target> -title -tech-detect -status-code -content-length`). Default UA is **not confirmed** from source | Single HTTP request per URL | Web server access logs | T1592 |
| Asset enrichment (automated) | Asset graph auto-completion | HTTP probe | `GET <url>`, single request, no redirects, 12 s timeout, reads title only (`enrich/enrich.go`). UA is `artex-enrich/1.0` in 3 of 4 forks; BaaRai uses `ARTEX-Assessment/1.0` when configured, else `Go-http-client/1.1` (see framework.md section 2.4) | One GET request per asset, respective UA, connection close | Web server access logs | T1595 |
| DNS enrichment (automated) | Asset graph IP/CNAME nodes | DNS resolution | A, AAAA, CNAME queries via dnsx, deployment resolvers (`enrich/enrich.go:128-131`) | DNS queries for each domain | DNS resolver logs | T1590.002 |
| Vulnerability scanning | Facts and findings | Template scanning | The `nuclei-scan` skill prescribes `nuclei -l targets.txt -severity critical,high,medium -etags dos,intrusive,fts,brute-force -rl 50` as a safe baseline (read in source: `skills/nuclei-scan/SKILL.md`, BaaRai). Nuclei v3.11.1 is installed in the main `Dockerfile`, not `Dockerfile.worker`. Default UA: nuclei picks a random real browser user agent from the `projectdiscovery/useragent` package (**read in source**: `projectdiscovery/nuclei`, `pkg/protocols/http/build_request.go:576`, main branch; the Cairn image pins v3.7.1, the ARTEX image v3.11.1; both versions use the same package) | HTTP requests per template | Web server access logs, WAF logs | T1595.002 |
| Reconnaissance scan ingest | Asset graph population | bbot scan import | `bbot_ingest` tool imports bbot scan results into asset graph (`agent/bbot_ingest_tool.go`) | No direct target contact (imports existing scan data) | - | T1595 |

### Exploitation

| Goal | What the result feeds | Technique | Tool and arguments | What is left on the target | Where an investigator finds it | ATT&CK |
| --- | --- | --- | --- | --- | --- | --- |
| Confirm SQL injection | Finding with PoC, goal proof | SQLi (error/union/blind/stacked) | Manual payloads via curl/browser tool or sqlmap. `tactics.json` names sqlmap under Execution. No specific sqlmap command is prescribed; the `chains-web` skill teaches manual SQLi methodology (**inferred**: `sqlmap -u <url> --batch --level 3 --risk 2`) | HTTP requests with SQL payloads in parameters; database query logs showing injected SQL | Web server access logs, WAF logs, database slow/error logs | T1190 |
| Confirm XSS | Finding with PoC | Reflected/stored/DOM XSS | Manual payloads via browser tool; tag/event injection as chains-web teaches (`<img onerror=...>`, `" onfocus=... x="`) | HTTP requests with XSS payloads; stored payloads in database | Web server access logs, application database | T1189 |
| Confirm SSRF | Finding with PoC | Server-side request forgery | Manual payloads fetching internal/metadata URLs; `http://169.254.169.254/latest/meta-data/` as chains-web teaches | HTTP requests with internal URLs in parameters; requests from server to internal endpoints | Web server access logs, cloud metadata access logs (IMDSv2/CloudTrail) | T1190 |
| Confirm XXE | Finding with PoC | XML external entity injection | XML payloads with DOCTYPE and external entity definitions; DNS/HTTP OOB callbacks as chains-web teaches | HTTP requests with XML bodies containing DOCTYPE; DNS queries to attacker-controlled domains | Web server access logs, DNS logs, WAF logs | T1190 |
| Confirm command injection | Finding with PoC | OS command injection | Payloads with `;`, `\|`, `` ` ``, `$()` wrappers as chains-web teaches; OOB verification via DNS | HTTP requests with command injection payloads; process creation on server | Web server logs, process audit logs (auditd/Sysmon) | T1059 |
| Confirm deserialisation | Finding with PoC | Unsafe deserialisation (Java/PHP) | ysoserial gadget chains, `phar://` wrappers as chains-web teaches; JNDI/DNS OOB | HTTP requests with serialised payloads; JNDI connections, DNS callbacks | Web server logs, Java/PHP error logs, DNS logs | T1190 |
| Confirm SSTI | Finding with PoC | Server-side template injection | Template expression probes (`{{7*7}}`, `${7*7}`) escalated to RCE via object chain traversal as chains-web teaches | HTTP requests with template expressions; command execution on server | Web server logs, process audit logs | T1190 |
| Confirm file upload to shell | Finding with PoC | Arbitrary file upload | Upload with suffix bypass (`.php3`, `.phtml`, double extension, `.htaccess`) as chains-web teaches | Uploaded file on server filesystem; web requests to uploaded file | Server filesystem, web server access logs | T1190 |
| Web-to-shell escalation | Foothold for privilege escalation | SQLi-to-shell, upload-to-shell | `INTO OUTFILE`, `xp_cmdshell`, UDF, as chains-web refs/web-to-shell.md teaches | Written files, stored procedures, process creation | Server filesystem, database logs, process logs | T1059 |
| PHP wrapper exploitation | Finding with PoC, file read or RCE | LFI with PHP wrappers | `php://filter/convert.base64-encode/resource=<file>`, `data://text/plain;base64,<payload>`, `php://input`, `phar://` as chains-web refs teach | HTTP requests with wrapper URIs in parameters; file reads or code execution | Web server logs, PHP error logs | T1190 |

### Credential access

| Goal | What the result feeds | Technique | Tool and arguments | What is left on the target | Where an investigator finds it | ATT&CK |
| --- | --- | --- | --- | --- | --- | --- |
| Dump credentials from SQLi | Lateral movement, privilege escalation | Database credential dump | `sqlmap --dump -T users` or manual `UNION SELECT` of credential tables | SQL queries to credential tables | Database query logs | T1555 |
| Read cloud metadata | Cloud privilege escalation | Cloud instance metadata | `curl http://169.254.169.254/latest/meta-data/iam/security-credentials/` | HTTP request to metadata endpoint | Cloud audit logs (IMDSv2 events) | T1552.005 |
| Read credential files | Lateral movement | File read of shadow, SSH keys | `cat /etc/shadow`, `cat ~/.ssh/id_rsa` as chains-priv refs teach | File access events | auditd (open/read of sensitive files), Sysmon | T1003.008, T1552.004 |

### Privilege escalation

| Goal | What the result feeds | Technique | Tool and arguments | What is left on the target | Where an investigator finds it | ATT&CK |
| --- | --- | --- | --- | --- | --- | --- |
| Escalate from low-privilege shell | Root/admin access | Linux privilege escalation | Enumeration: `id`, `sudo -l`, `uname -a`, `ss -tlnp`, then SUID/sudo/cron/cap exploitation as chains-priv refs/priv-linux.md teaches | Command execution as privileged user; modified files if exploiting writable cron/SUID | auditd, process audit logs, modified file timestamps | T1548 |
| Windows privilege escalation | SYSTEM access | Windows privilege escalation | Token impersonation, service exploitation, kernel exploits as chains-priv refs/priv-windows.md teaches | Process creation as SYSTEM; modified services or tasks | Windows Security Event Log, Sysmon | T1548 |
| Container escape | Host access | Container/cloud escape | Mount escape, cgroup escape, Kubernetes API abuse as chains-priv refs/priv-container-cloud.md teaches | Processes on host; modified host filesystem | Container runtime logs, host process audit | T1611 |
| Bypass disable_functions | Code execution from restricted PHP | PHP sandbox bypass | `LD_PRELOAD`, `mail()`, `FFI`, `proc_open` alternatives as chains-priv refs/priv-disablefunc.md teaches | Process creation from PHP; temporary files | PHP error logs, process audit logs | T1059 |

### Lateral movement

| Goal | What the result feeds | Technique | Tool and arguments | What is left on the target | Where an investigator finds it | ATT&CK |
| --- | --- | --- | --- | --- | --- | --- |
| Move to adjacent hosts | Wider access | SSH with stolen keys | `ssh -i <key> user@<host>` | SSH session logs, authorized_keys reads | sshd auth logs, auditd | T1021.004 |
| AD lateral movement | Domain controller access | Kerberoasting, delegation abuse, DCSync as chains-ad teaches | Impacket tools, `secretsdump.py`, Rubeus | Kerberos ticket requests, DRSUAPI replication | Windows Security Event Log (4769, 4624), domain controller replication logs | T1558, T1003.006 |
| Tunnel/pivot | Access to segmented networks | SOCKS proxy, port forwarding | `ssh -D`, chisel, ligolo as chains-pivot teaches | Tunnel process, network connections | Process audit, netflow, firewall logs | T1572 |

### Persistence

The worker prompt does not instruct persistence as a goal. Persistence techniques appear
in the `chains-priv` skill's `refs/priv-persistence.md` as a decision tree for stabilising
a foothold when the shell is unstable. No prompt instructs the worker to persist on a
target after the engagement.

### Collection and staging

| Goal | What the result feeds | Technique | Tool and arguments | What is left on the target | Where an investigator finds it | ATT&CK |
| --- | --- | --- | --- | --- | --- | --- |
| Gather evidence for findings | Finding proof chain | File read and command output | Various commands; output stored in `tasks/<task>/i<N>/` on the ARTEX host | Command execution on target; file reads | Process audit, file access logs | T1005 |
| Record credentials | Credential inventory | `save_task_credential` / `record_credential` | Tool call in worker session | No target-side artefact (stored in ARTEX DB) | ARTEX transcript/database | - |
| Traffic evidence binding | Finding verification | `bind_finding_traffic` | Tool call referencing recorded proxy exchanges | No target-side artefact | ARTEX traffic store | - |

### Clean-up (icebergn2026/artex-ld only)

| Goal | What the result feeds | Technique | Tool and arguments | What is left on the target | Where an investigator finds it | ATT&CK |
| --- | --- | --- | --- | --- | --- | --- |
| Remove test artefacts | Clean target state | Targeted file deletion | `rm` of specific files listed in a plan, only after operator confirms "同意清理" (`agent/trace_cleaner.go`) | Deleted files; `rm` commands in process audit | auditd, shell history (if not also cleared) | T1070.004 |

---

## Encoding and payload wrapping as the prompts describe

The `chains-web` skill in panda0x123/artex-ymh teaches these encoding and wrapping
techniques (read in source: `skills/chains-web/refs/`):

- **URL encoding**: `%xx`, double URL encoding `%25xx` for proxy/WAF bypass
  (`web-waf-bypass.md:41`)
- **Base64**: for XXE DNS exfiltration, PHP filter chains, serialised payloads
  (`web-xxe.md:73`, `web-to-shell.md:8`)
- **Hex/base32**: for DNS label-safe exfiltration (`web-xxe.md:71-73`)
- **PHP wrappers**: `php://filter/convert.base64-encode/resource=<file>`,
  `data://text/plain;base64,<payload>`, `php://input`, `phar://` deserialisation
  (`web-to-shell.md`, `web-xxe.md`)
- **Unicode/wide-byte**: `%df` GBK injection, NFKC folding (`web-waf-bypass.md:43-45`)
- **HTTP chunked transfer encoding**: to split payloads across chunks
  (`web-waf-bypass.md:47`)
- **Inline SQL comments**: `/**/` as space replacement (`web-waf-bypass.md:19`)
- **Java serialised objects**: `rO0AB` prefix, ysoserial gadget chains
  (`web-deser.md:67-72`)
- **PHP serialised objects**: `O:` prefix, POP chain construction (`web-deser.md:73-77`)
- **JNDI injection**: `${jndi:ldap://...}` for Java deserialisation
  (`web-deser.md:79-80`)

## Sources

| Source | Type | Commit/line |
| --- | --- | --- |
| BaaRai/ARTEX `Dockerfile.worker` | read in source | e9d4217 |
| BaaRai/ARTEX `agent/planner.go:525-579` | read in source | e9d4217 |
| BaaRai/ARTEX `agent/worker.go:286-324` | read in source | e9d4217 |
| BaaRai/ARTEX `skills/finding-evidence/SKILL.md` | read in source | e9d4217 |
| panda0x123/artex-ymh `skills/chains-web/refs/*.md` | read in source | 48adc7f |
| panda0x123/artex-ymh `skills/chains-priv/refs/*.md` | read in source | 48adc7f |
| icebergn2026/artex-ld `enrich/enrich.go:232-257` | read in source | f89a374 |
| icebergn2026/artex-ld `agent/trace_cleaner.go` | read in source | f89a374 |
| bdg9412/artex-ko-plus `detections/sigma/*.yml` | read in source | 556495c |
| bdg9412/artex-ko-plus `detections/suricata/artex.rules` | read in source | 556495c |
| slopMop `internal/tactic/tactics.json` | read in source | current |
| ffuf `pkg/runner/simple.go:204` | read in source | v2.3.0, github.com/ffuf/ffuf |
| sqlmap `lib/core/settings.py:25,28` | read in source | master, github.com/sqlmapproject/sqlmap |
| BaaRai/ARTEX `Dockerfile:124-125` | read in source | e9d4217 (nuclei install) |
| `projectdiscovery/nuclei`, `pkg/protocols/http/build_request.go:576` | read in source | main, github.com/projectdiscovery/nuclei |
| `nmap/nmap`, `nselib/http.lua:160` | read in source | master, github.com/nmap/nmap |

## Not confirmed

- **nmap arguments**: No specific nmap arguments are prescribed in any prompt or skill;
  the model chooses them. The custom `artex-nmap` binary provides TCP connect scan
  through the proxy.
- **ffuf command line**: Neither the api-recon skill nor the worker prompt prescribes a
  specific ffuf command. The wordlist path is referenced; the ffuf invocation is
  inferred.
- **sqlmap command line**: Neither the chains-web skill nor any prompt prescribes a
  specific sqlmap command. The chains-web skill teaches manual SQLi methodology.
- **httpx command line and UA**: No specific httpx command is prescribed. The default UA
  is not confirmed from the httpx source.
