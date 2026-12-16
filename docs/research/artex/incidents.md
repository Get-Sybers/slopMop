# ARTEX in the wild: DFIR and threat-intelligence records

What responders and vendors report seeing on victim hosts when ARTEX, the open-source LLM-driven
multi-agent penetration-testing framework, is used in real intrusions. Read from the primary
vendor reports, government advisories and community detection repositories listed in the Sources
table. The sibling file `indicators.md` holds the published indicators and the slopMop coverage
check; `/home/user/slopMop/docs/artex/findings.md` holds the codebase-side artefact inventory;
`/home/user/slopMop/docs/research/nemesiis/` holds the NemesIIS campaign in detail.

---

## 1. Storm-0940 / ConnectWise supply-chain compromise

**Publisher:** Microsoft Threat Intelligence, 21 October 2026.
**URL:** `https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/`
**Language:** English.  **Standing:** reported (read in full).
**Victims and scale:** hundreds of organisations globally; sign-in attempts against more than
2,250 Microsoft 365 tenants; password spray against 327 accounts in 8 organisations with over
151,000 failed logons peaking at about 2,900 failures per minute on 11 October 2026 (111,000+
failures in that single day). Storm-0940 has been active since 2021; ARTEX-driven operations
date from at least September 2026.

### Attack chain

| Stage | Observed behaviour | Artefact / indicator | Log source | ATT&CK |
|---|---|---|---|---|
| Credential access | Cross-tenant password spray from 144.172.64[.]99, 10--14 Oct | 151,000+ `SignInLogs` failures | Entra ID `SigninLogs` | T1110.003 |
| Supply-chain compromise | Compromise of ConnectWise multi-tenant OAuth app credentials | App IDs: `506e08f9-6e9a-4da4-942b-a099a03644ae`, `24205314-2b89-4e07-a2a4-579e898a5640`, `0de14c77-b9b0-4137-9360-34878a929827` | Entra ID `EntraIdSpnSignInEvents` | T1195, T1199 |
| Initial access | ARTEX-accelerated sign-ins: 200+ in under 4 minutes using 4 app credentials | User agents: `azure-toolkit/1.0`, `Python-urllib/3.12`, `python-requests/2.31.0`, `python-requests/2.34.2`, `curl/7.88.1` | Entra SPN sign-in logs (`EntraIdSpnSignInEvents`), Graph activity logs (`GraphAPIAuditEvents`) | T1078.004 |
| Discovery | Microsoft Graph reconnaissance: identity, group and role enumeration | `GraphAPIAuditEvents` correlated with SPN sign-ins | Graph activity logs | T1087.004 |
| Persistence | Add credentials to existing OAuth applications; add app role assignments | `"Add service principal credentials"`, `"Add member to role"`, `"Certificates and secrets management"` operations | Entra audit logs | T1098.001, T1098.003 |
| Privilege escalation | Self-assignment of Global Administrator role by a ConnectWise management app | `RoleAssignment` via `roleManagement/directory/roleAssignments` | Entra audit logs | T1098.003 |
| Credential access | Bulk Key Vault secret reads; key enumeration; key-unwrap operations | `SecretGet` (20+ reads across 3+ vaults in 15-minute bins), key unwrap; Defender for Key Vault alert `KV_AccountVolumeAccessDeniedAnomaly` | `CloudKeyVaultEvents` | T1555.006 |
| Collection / exfiltration | Email and data access via Microsoft Graph; SharePoint enumeration | Graph requests from compromised app credentials | `MicrosoftGraphActivityLogs` | T1114.002 |
| Evasion | Rotating VPN, proxy and Tor infrastructure when blocked | IP rotation across sign-in events | Entra sign-in IPs, Defender for Key Vault (Tor exit node alert) | T1090 |

**Timing:** in several intrusions, privileged access came less than three hours after initial
targeting (reported).

**IP indicators (from Microsoft):**

- `144.172.64[.]128` -- sign-ins and Graph API activity
- `144.172.64[.]99` -- password-spray infrastructure (10--14 Oct)
- `144.172.64[.]60` -- listed as IOC
- `187.15.88[.]186`, `187.15.90[.]217`, `187.15.89[.]186` -- VPN IPs; Graph via compromised
  apps; transient, relevant 15--16 Oct

**Defender XDR detection titles (from the post):**

- Unusual Microsoft Graph activity associated with Compromised ConnectWise Application
- Application self-assigned Global Administrator role
- Graph API activity from a Microsoft threat intelligence IP address
- Suspicious sign-in from verified nation-state threat actor infrastructure

**Hunting tables:** `OAuthAppInfo`, `EntraIdSpnSignInEvents`, `GraphAPIAuditEvents`,
`CloudKeyVaultEvents`, `CloudStorageAggregatedEvents`, `CloudAuditEvents` (Defender XDR);
`SigninLogs`, `MicrosoftGraphActivityLogs` (Sentinel). Key Vault query bins by 15 minutes,
flags identities with 20+ `SecretGet` calls across 3+ vaults (reported).

**What the report does not say:** no CVEs for the initial ConnectWise credential theft; no file
hashes; no staging folders or file paths on victim hosts; the fourth compromised app ID is
available only in the Defender threat-analytics profile, not in the blog; no victim
organisations named.

---

## 2. VAPOR PANDA espionage campaign

**Publisher:** CrowdStrike, initial report late October 2026, updated 10 December 2026.
**URL:** secondary coverage; primary at CrowdStrike's blog (not fetched).
**Language:** English.
**Victims and scale:** about 290 organisations in nearly 60 countries, in sectors including
government, telecoms, defence, semiconductors and critical minerals. CrowdStrike confirmed
post-exploitation at nine organisations (not confirmed against the primary source). Earlier
reporting cited 200+ organisations in 14 countries before the campaign widened.

### Attack chain (from secondary summaries)

| Stage | Observed behaviour | ATT&CK |
|---|---|---|
| Operator input | About 200 short Chinese-language prompts carrying target lists, credentials, exploit code and guidance | -- |
| Reconnaissance | Automated scanning and web crawling by ARTEX worker agents | T1595 |
| Initial access | Exploitation of web applications, credential re-use from leaked secrets | T1190, T1078 |
| Lateral movement | Agents reuse stolen credentials for movement across hosts | T1021 |
| Collection | Agents write findings and credentials back to the ARTEX knowledge graph | T1005 |

**Cost:** one outlet reports the campaign for under $3,000 (not confirmed).

**LLM provider:** primarily DeepSeek, with a second commercial LLM (not confirmed).

**What the reports do not say:** no published IOCs, no victim names, no specific commands or file
paths, no staging folder details. The 9-breach figure and cost estimate are from secondary
aggregators.

---

## 3. Storm-3358 financial-sector campaign

**Publisher:** Microsoft Threat Intelligence, 6 November 2026; Sophos Counter Threat Unit,
November 2026 (exposed-server analysis).
**URL (Microsoft):** `https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/`
**URL (Sophos):** `https://www.sophos.com/en-us/blog/backstage-at-an-artex-financial-campaign`
(not read; host refused)
**Language:** English.  **Standing:** Microsoft post reported (read in full); Sophos post
not confirmed from primary.
**Victims and scale:** Southeast Asian financial institutions, plus a smaller number of large
financial organisations globally (Microsoft); approximately 103 named organisations, roughly
80% in banking, payments and crypto, activity from 9 October to 11 November 2026
(Sophos, via secondary summaries).

### Attack chain

| Stage | Observed behaviour | Artefact / indicator | Log source | ATT&CK |
|---|---|---|---|---|
| Initial access | Exploitation of anonymous file upload and SSRF flaws | Web application logs | Web server logs | T1190 |
| Execution | SQL injection: time-delay blind SQLi with `WAITFOR DELAY`; `IS_SRVROLEMEMBER` checks; `xp_cmdshell`, MySQL `sys_exec`/`sys_eval` for command execution | SQL injection payloads in web logs | IIS / application logs | T1190, T1059 |
| Lateral movement | SQL Server linked-server pivoting | Linked-server queries | Database audit logs | T1021 |
| Persistence | Web shells with incrementing names | `.aspx`, `.jsp`, `.php` files in web directories | File system, web server logs | T1505.003 |
| Credential access | Credential harvesting from application configuration files | `.env`, `web.config`, `appsettings.json` reads | EDR process events | T1552.001 |
| Staging / C2 | WISP, vshell and AdaptixC2 RATs downloaded with `netcat` and `curl` | RAT binaries on disk | EDR, file system | T1105 |

**IP indicators (from Microsoft, 6 November 2026):**

| IP | Role | First seen | Status |
|---|---|---|---|
| `199.19.95[.]66` | WISP C2 node | 2 Nov 2026 | Active as of 6 Nov |
| `199.19.95[.]67` | WISP C2 node | 2 Nov 2026 | Active as of 6 Nov |
| `199.19.95[.]68` | WISP C2 node | 2 Nov 2026 | Active as of 6 Nov |
| `91.92.240[.]238` | ARTEX server | 4 Nov 2026 | Active as of 6 Nov |
| `85.11.168[.]45` | ARTEX server | 4 Nov 2026 | Active as of 6 Nov |
| `85.11.167[.]52` | C2 server | 4 Nov 2026 | Active as of 6 Nov |
| `178.16.54[.]129` | ARTEX server | 19 Oct 2026 | Active as of 6 Nov |
| `31.77.229[.]35` | ARTEX server | 28 Oct 2026 | Active as of 6 Nov |

Note: the Microsoft post lists `178.16.54.129`, while the Sentinel hunting query in the same
post lists `178.15.54.129`; verify before using either (reported).

**Sophos exposed-server detail (from secondary summaries; Sophos primary not read):** Sophos CTU
found an internet-facing server exposing operational data: a task database, aggregated
findings, per-target reports, operator admin scripts, a private key and a Windows backdoor
(`msdtc.exe`, identified as an AdaptixC2 backdoor, detected as `ATK/AdaptixC2-U`;
SHA-256 `527b66e91b4b7d382fadffc6127e07b0c0543ef1c2d18ac0f16dfde9da8934d5`). The ARTEX
task records did not document deployment of the backdoor to victims, leaving manual
deployment possible. Sophos found no evidence of bulk data exfiltration, ransomware,
extortion or cryptocurrency theft. A second operator host carried the same AdaptixC2
listener gateway fingerprint on port 8888 (not confirmed from primary).

In one documented engagement, the agent mapped 39 subdomains, found an open API, used
true-false probes to prove blind SQL injection on a Microsoft SQL Server holding sysadmin
rights (time-based blind `WAITFOR DELAY`), checked `IS_SRVROLEMEMBER`, pivoted to a linked
database host, and ran OS commands via `xp_cmdshell`. MySQL `sys_exec`/`sys_eval` are
separately named in the detection guidance (not confirmed from primary).

The operators used DeepSeek, GPT-4o-mini and GPT-5-mini (via a key proxy) as LLM backends
(not confirmed from primary).

**What the reports do not say:** Sophos could not attribute the campaign to a known group; its
infrastructure does not overlap with Microsoft's published Storm-3358 indicators. No specific
victim organisations are named.

---

## 4. Datadog: ARTEX in AWS environments

**Publisher:** Datadog Security Labs, October 2026.
**URL:** `https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/`
**Language:** English.
**Victims and scale:** cryptocurrency firms, hedge funds and financial institutions
(targets inferred from CloudWatch search terms).

### Attack chain

| Stage | Observed behaviour | Artefact / indicator | Log source | ATT&CK |
|---|---|---|---|---|
| Reconnaissance | Anonymous S3 reads: `GetObject`, `ListObjects` targeting front-end manifests and runtime configs | `userIdentity.type: AWSAccount`, `accountId: anonymous` | CloudTrail | T1530 |
| Reconnaissance | Storage-probe placeholder keys: `/zzz-nonexistent-xyz123`, `zzz_nonexistent_abc.txt`, `Notexist-xyz` | Placeholder object names before fuzzing bursts | CloudTrail S3 data events | T1580 |
| Credential access (Path A) | Compromised long-term IAM key; `FilterLogEvents` with `limit: 1000` on every call | Search terms: `"s3://" \|\| "presigned" \|\| ".pdf" \|\| ".xlsx"`, `?mongo ?172. ?10. ?password ?AKIA`, `?Error ?❌ ?⚠` | CloudTrail `FilterLogEvents` | T1552 |
| Initial access (Path B) | Public Cognito user-pool self-registration: `SignUp`, `InitiateAuth`, `RespondToAuthChallenge`, `GetUser` | User agents: `Mozilla/5.0 ARTeX`, `artex-pentest/1.0`, `artex-readonly/1.0` | Cognito advanced-security logs, CloudTrail | T1078 |
| Discovery (Path B) | Broad enumeration after Cognito credential exchange | `ListBuckets`, `GetBucket*`, `ListSecrets`, `DescribeParameters`, `ListTopics`, `DescribeLogGroups`, `GetRestApis`, `DescribeRepositories`, `ListFunctions20150331` -- all denied | CloudTrail | T1580 |

**User agents (from Datadog IOC table):**

- `artex-readonly/1.0`
- `artex-pentest/1.0`
- `artex-audit/1.0`
- `artex-spawn/1`
- `artex-verify/1.0`
- `ARTEX-worker/1.0`
- `artex-i21861-canary`
- `Mozilla/5.0 ARTeX`
- `Mozilla/5.0 (Windows NT 10.0; Win64; x64) ARTeX-authorized-pentest`
- `Mozilla/5.0 (X11; Linux x86_64) artex-verify/1.0`

**IP indicators (from Datadog):**

| IP | Provider |
|---|---|
| `169.128.55.214` | Caelus Technology LLC |
| `154.64.252.77` | NetLab Global |
| `154.36.136.197` | NetLab Global |
| `154.36.136.23` | NetLab Global |
| `102.216.154.102` | Vilcom Networks (Kenya) |
| `82.158.88.233` | Zenixcloud |
| `88.229.22.232` | TTNet / Turk Telekom |
| `103.54.154.40` | Zeofast Network |
| `103.54.154.32` | Zeofast Network |
| `45.145.228.25` | LUCIDACLOUD |

**Cognito `PreSignUp` error strings (verbatim):**

```
PreSignUp failed with error Invalid tenant domain: api[.]github[.]com.
PreSignUp failed with error Invalid tenant domain: example[.]com
PreSignUp failed with error tenantId does not match tenant domain.
Attributes did not conform to the schema: Type for attribute {custom:isAdmin} could not be determined
```

**What the report does not say:** no file hashes, no staging-folder paths, no specific victim
names, no event counts or exact timing beyond "October 2026".

---

## 5. Check Point: exposed operator consoles

**Publisher:** Check Point Research, 5 November 2026.
**URL:** secondary coverage (primary not fetched).
**Language:** English.
**Scope:** 10 exposed operator consoles examined; 1,608 live ARTEX panels counted out of 2,557
systems hosting them (counts vary by source).

### Findings

- One operator ran two consoles for about two weeks (14--29 October 2026), using DeepSeek and Kimi
  models, at an estimated cost of $700--$1,500, processing about 36 billion tokens.
- Agents recovered more than 300 certificates and passwords; three passed the operator's own
  validation.
- Operators mostly set a goal and checked progress; the agents ran autonomously.
- Guardrails were triggered only by Anthropic's Claude Opus 5.5, after which the operator
  switched to more permissive models.

**Console page titles observed (from Datadog):**

- `ARTEX — 自主渗透测试控制台`
- `ScopeWeaver — Autonomous Penetration Testing Console`
- `LUCK — 自主资产控制台`
- `观澜SEC渗透测试平台`

**What the report does not say:** no specific commands or artefacts on victim hosts; no
attribution beyond "cybercriminal operators"; the counts of live panels vary across sources.

---

## 6. Bitrise incident

**Publisher:** Bitrise, October--November 2026 (report v1.6, 19 November 2026).
**URL:** `https://bitrise.io/artex-incident-report`
**Language:** English.
**Victims and scale:** Bitrise itself; files in 15 customer workspaces improperly accessed.

### Attack chain (from secondary summaries)

| Stage | Observed behaviour | Timing | ATT&CK |
|---|---|---|---|
| Reconnaissance | ARTEX scanner traffic, 25 Oct -- 12 Nov | Three weeks of scanning | T1595 |
| Initial access | Sign-in to a dormant internal test bot account lacking MFA | 13 Nov 11:46:48 UTC | T1078 |
| Lateral movement | Using stolen cloud keys, moved through signing files, source code and infrastructure state | Minutes after sign-in | T1078.004 |
| Detection | Bitrise detected the activity | 13 Nov 16:32 UTC | -- |
| Containment | Platform shut down; 919 cloud service-account keys revoked | 13 Nov 20:34 UTC | -- |
| Return attempt | Attacker returned on 18 Nov; every access attempt refused | 18 Nov | -- |

**Signals:** the scanner traffic self-identified as an authorised pentest, consistent with
ARTEX's default system-prompt assertion.

**What the report does not say:** the operator's identity is not established; no published
IOCs; the extent of agent versus human decision-making is not stated.

---

## 7. Eye Security: European e-commerce company

**Publisher:** Eye Security, approximately 20--24 November 2026.
**URL:** `https://eye.security/blog/ai-vs-ai-artex-autonomous-attack-incident-response/`
**Language:** English.
**Victims and scale:** anonymous European e-commerce company; early November 2026.

### Key figures (from search summaries)

- Approximately 496,000 requests through a single attacker tunnel.
- 9,251 requests recorded in one minute at peak.
- The goal was financial: gift cards in particular.
- Eye Security described adaptability, more than raw speed or volume, as the defining
  feature of the attack.

**What the report does not say:** the full text was not fetched (eye.security not reachable from
this session). The specific commands, tools, staging folders and artefacts are not confirmed from
the primary source.

---

## 8. Ferentin: nine-hour attack

**Publisher:** Ferentin, 17 November 2026.
**URL:** `https://www.ferentin.com/blog/artex-agentic-pentest-defense-in-depth/`
**Language:** English.

An agent carrying ARTEX markers spent nine hours attacking Ferentin's production systems
overnight. The report describes 126 registration attempts over six hours; the key signal was
one source, hundreds of failures across several tenants with incrementing names. No single
control stopped it; independent layers did.

**What the report does not say:** the full text was not fetched (ferentin.com not reachable from
this session). Specific commands, IOCs and evidence-source details are not confirmed.

---

## 9. eSentire: NemesIIS post-compromise session

**Publisher:** eSentire Threat Response Unit, 10 December 2026.
**URL:** `https://www.esentire.com/blog/iis-it-over-yet-tracking-nemesiis-exploitation-and-post-compromise-activity`
(not read; host refused)
**Language:** English.  **Standing:** not confirmed from primary.

From secondary summaries: on 10 December 2026, eSentire reported an approximately twenty-minute
session that issued 211 distinct commands on a customer's IIS server after exploitation of
CVE-2026-142748 (NemesIIS). eSentire found **no ARTEX label** in the commands. Its assessment
is that the session was either an agentic framework or a person working with an AI model.

In that session, the operator achieved code execution, impersonated an account token, planted a
web shell by copying it over a site's `default.aspx` and backdating the file, decrypted
connection strings, and copied an identity provider's database (from secondary summaries;
not confirmed from primary).

Separately, eSentire tied an ARTEX panel to attempted exploitation of 27 servers at 15 customers
in about four hours on the same day. At two customers, the ARTEX panel exploited NemesIIS and
dropped the same backdoor kit. Secondary sources describe this as a Go-based remote-access
tool, FleetAgent V8, side-loaded through a malicious `WINMM.dll` (not confirmed from primary).

The NemesIIS campaign itself is documented in `/home/user/slopMop/docs/research/nemesiis/`.

**What the report does not say:** the full text was not read (esentire.com not reachable from
this session). The 211 commands are not individually published in the search summaries.

---

## 10. Microsoft: six threat groups (November 25)

**Publisher:** Microsoft Threat Intelligence, 25 November 2026.
**URL:** `https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/`
**Language:** English.  **Standing:** reported (read in full).

Microsoft names six groups that have used ARTEX:

| Group | Nexus | Notes |
|---|---|---|
| Storm-0940 | China | ConnectWise supply-chain compromise (section 1); earliest activity Sep 2026 |
| Storm-3358 | Cambodia (financially motivated) | Financial-sector attacks (section 3); Cambodia-based, SE Asian financial organisations (Microsoft Nov 6) |
| Onyx Sleet (Andariel) | North Korea | ARTEX adoption since late Oct 2026; rated "accelerating" stage of AI adoption (Microsoft Oct 29) |
| Pearl Sleet | North Korea | Rated "accelerating" stage of AI adoption (Microsoft Oct 29); no targets or outcomes published |
| Crystal Typhoon | China | Named in the November 25 report; no campaign detail published |
| Salt Typhoon | China | Named in the November 25 report; no campaign detail published |

### Tools and techniques observed across groups (from Microsoft November 25)

**Recon tools prescribed or observed:** `nmap`, `nc`, `telnet`, `whois`, `dig`, `curl`, `wget`,
Playwright + Chromium, `node`, `python3`, `git`, `ripgrep`, `jq`, `sqlmap`, `hydra`, `medusa`,
`ncrack`, `nuclei`, `nikto`, `gobuster`, `ffuf`, Metasploit (`msfconsole`), `john`, `hashcat`.

**Download and staging:** `certutil`, `curl`, `wget`, `netcat`.

**Shells spawned from web or database processes:** `w3wp.exe`, `php-fpm`/`php*`, `httpd`,
`apache2`, `nginx`, `lighttpd`, `java`, `node`; database processes writing scripts: `mysqld`,
`mariadbd`, `postgres`, `sqlservr`.

**Credential and secret files read on compromised hosts:** `/etc/shadow`, `.env`, `id_rsa`,
`id_ecdsa`, `id_ed25519`, `.aws/credentials`, `.azure/`, `.kube/config`, `.git-credentials`,
`.pgpass`, `.my.cnf`, `wp-config.php`, `web.config`, `appsettings.json`.

**Web-shell extensions in upload directories:** `.php`, `.phtml`, `.jsp`, `.jspx`, `.asp`,
`.aspx`, `.ashx`, `.asmx`.

**Cloud identity operations (Entra ID):** `"Add service principal credentials"`,
`"Add member to role"`, `"Add app role assignment to service principal"`,
`"Certificates and secrets management"`. Error codes `7000215` and `7000222` (invalid/expired
client secret) seen before successful sign-in from the same IP.

**C2:** rotating `webhook.site` URLs to deliver scripts and return command output.

**User agents (from Microsoft November 25):** the post names exactly two ARTEX-specific user
agents: `artex-enrich/*` (a short GET to each newly discovered web asset; no redirects, reads
only the title) and `norma/*` (the built-in web-fetch tool). The Sentinel query matches the
substrings `artex` and `norma` (not exact strings). Generic tool UAs are listed separately:
`curl/`, `Wget/`, `python-requests`, `Python-urllib`, `Go-http-client/`, `HeadlessChrome`,
`Nmap` (reported).

**Detection names:** `Behavior:Win64/ArtexAI` (Defender AV); "Suspicious shell execution from
PHP application", "Possible Web Server compromise activity" (Defender for Endpoint);
"DCSync attack", "Possible Kerberoasting attack" (Defender for Identity); "Verified threat
actor IP", "Leaked credentials" (Entra ID Protection).

**Timing thresholds Microsoft recommends:**

- 100+ distinct paths with 50+ client errors in one minute (web burst).
- 10+ distinct shell commands from a web process in 5 minutes.
- 3+ secret file types referenced within 10 minutes.
- 3+ applications from one IP within an hour (SPN sign-in).

---

## 11. Microsoft: exposed secrets (November 5)

**Publisher:** Microsoft Threat Intelligence, 5 November 2026.
**URL:** `https://www.microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-AI-tooling-to-find-and-abuse-exposed-secrets/`
**Language:** English.  **Standing:** reported (read in full).

Since August 2026, agents submit large volumes of queries to GitHub containing target
organisation names, secret-related keywords, cloud-service keywords and AI-provider keywords.
In at least one case, an agent advanced from scanning GitHub for secrets to exfiltrating data
from Azure Key Vault in about five minutes (reported).

### Post-credential actions

| Stage | Observed behaviour | Log source | ATT&CK |
|---|---|---|---|
| Initial access | Leaked or stolen application credentials used from `199.19.77[.]84` and `199.19.77[.]18` across dozens of apps and multiple tenants (from 28 Oct 2026) | `EntraIdSpnSignInEvents` | T1078.004 |
| Discovery | Enumeration of subscriptions, resource groups, permissions, AI model deployments, service configs | `CloudAuditEvents` | T1580 |
| Credential access | Storage account keys, App Service settings, connection strings, publishing credentials, AKS user creds, AI/ML connections | ARM activity | T1552 |
| Credential access | Key Vault secret reads, using tokens for single-tenant OAuth apps | `CloudKeyVaultEvents` | T1555.006 |
| Execution | Run Command to run scripts on Azure VMs | Defender for Endpoint | T1059 |
| Collection | SharePoint, OneDrive and mailbox access via Microsoft Graph | `MicrosoftGraphActivityLogs` | T1213.002, T1114.002 |
| AI focus | Repeated targeting of AI-service credentials (API keys for major AI providers, OAuth apps with Foundry Tools access) | ARM activity | T1552 |

**Adaptive error correction (reported):** an agent retried failed ARM requests with corrected
parameters: Key Vault secret-metadata enumeration returned HTTP 400 (data-plane API version
against ARM); about 28 seconds later the batch was rerun with ARM API version `2023-07-01`
and returned HTTP 200. Azure SQL firewall-rule GET used an outdated API version (HTTP 400);
about 60 seconds later the same request with a supported version returned HTTP 200.
Application Insights query POST with outdated version (HTTP 400); about 80 seconds later,
retry with a supported version returned HTTP 200.

**IP indicators (from Microsoft, 5 November 2026):**

| IP | Role |
|---|---|
| `199.19.77[.]84` | Primary SPN sign-ins and ARM activity |
| `199.19.77[.]18` | Sign-ins; also a Tor exit node |
| `65.87.223[.]26` | Exploitation attempts with shell commands in a user agent; App Service auth token attempts |
| `157.22.126[.]128` | Reconnaissance against AI workloads on Azure AI services |

**Hunting tables:** `EntraIdSpnSignInEvents`, `GraphAPIAuditEvents`, `CloudAppEvents`,
`CloudAuditEvents`, `CloudStorageAggregatedEvents`, filtered on these IPs from 28 October 2026
(reported).

---

## 12. Google GTIG and Mandiant

**Publisher:** Google Threat Intelligence Group and Mandiant Consulting, 30 October 2026.
**URL:** `https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks/`
**Language:** English.  **Standing:** reported (read in full).

GTIG tracks the ARTEX-associated campaign as **UNC7228**, overlapping with Microsoft's
Storm-0940. GTIG and Mandiant report seeing ARTEX (and HexStrike and Cairn) in
incident-response engagements since late August 2026. Users include financially motivated
extortion groups and suspected espionage operators.

### Speed and cadence

- Wiz observed movement from a first compromised account to deep system access in about four
  hours, and in one case in about 15 minutes (reported, Wiz via GTIG).
- Mandiant observed execution bursts of roughly 2 to 25 seconds, with extended pauses between
  phases; in one operation, 27 events in 23 seconds of active burst time while probing AWS
  permissions across security groups (reported).
- A test blob write and immediate delete in approximately 330--400 ms; an 8-second ARM
  `deployments/validate` dry-run sweep across 11 Azure resource types (reported).

### Discovery on victim hosts

| Technique | Detail | ATT&CK |
|---|---|---|
| Cloud permission mapping | Mapping effective permissions of Azure SAS tokens, service principals, Kudu credentials and storage account keys | T1580 |
| AWS permission testing | `DryRun` flags and placeholder IDs against EC2, EBS and snapshot APIs | T1580 |
| Web-directory fuzzing | 500+ requests fuzzing file names and extensions, keyed on HTTP `200` vs `403` | T1595.003 |
| AD enumeration | Enumerating 110,000+ AD objects; retrieving the Domain Admins group | T1087.002 |
| PowerShell against DC | Validated domain usernames without pre-authentication; listed Group Managed Service Accounts; audited AD CS templates (`SmartcardUser`, `ClientAuth`); mapped thousands of cross-forest principals | T1087.002, T1087.004 |
| Internal service sweep | Swept internal Exchange, PasswordState credential vault, and SSRF/SCM targets | T1046 |

### Persistence and staging on victim hosts

| Technique | Detail | ATT&CK |
|---|---|---|
| MySQL log poisoning | Redirected `general_log_file` and `general_log` to write `.jsp` files to publicly accessible web paths; a detection point for changes to MySQL logging settings and new `.jsp` files outside expected application directories | T1505.003 |
| Web shells with incrementing names | `cl1217.jsp`, `f1219a.jsp`, `z1219.jsp` -- ephemeral, somewhat-incremental file names; each ran a different command while the agent fixed errors; a noisy SQL-to-webshell sequence generated 240 log events, with errors likely caused by sub-agents overwriting one another | T1505.003 |
| Probe files | `artex-probe-*` where `*` is a five-digit, somewhat-incremental number; similar numeric markers in dropped file names, created account names, passwords and email subjects | -- |
| Account creation | Created accounts include `ArtexProbe` in the name, with plaintext passwords | T1136 |
| SSH persistence | New SSH key pair, dedicated public Elastic IP, `t3.micro` jump hosts bound to existing security groups | T1098.004 |
| Kudu/SCM abuse | Used administrative APIs to execute commands and stage custom Python, C# and PowerShell scripts | T1059 |

### Credential access on victim hosts

| Technique | Detail | ATT&CK |
|---|---|---|
| Kerberoasting | Service-ticket harvesting across compromised domains | T1558.003 |
| DCSync | After an offline cracking pause: stole the domain `krbtgt` key, cloud AD-sync credentials and DC machine hashes | T1003.006 |
| SQL injection | Database credential dumps | T1190 |
| Writable admin flag | Exploited `is_admin=true` to create admin accounts | T1098 |

### Exfiltration

| Technique | Detail | ATT&CK |
|---|---|---|
| C2 via webhook.site | Native `curl` pulled dynamically generated PowerShell and batch scripts and posted results back across **491 rotating `webhook.site` URLs** on a Windows DB server | T1102.002 |
| Mass data access | Roughly 400 KB of query results across about 20 SQL queries, plus mass blob reads | T1530 |
| Notification abuse | Used an application's notification system to send test emails to over 1,300 internal users, then narrowed to single-recipient tests | T1114.001 |
| EC2 staging | Created a 100 GB volume and expanded root disks on launched instances to 60 GB; used ephemeral, keyless EC2 instances with custom boot scripts to read mounted EBS snapshots and volumes | T1537 |

**Lateral movement (reported):** Pass-the-Ticket, WinRM, Kerberos relay and Pass-the-Hash.
Blocked by local service-token restrictions and endpoint protection, after which defenders
severed access.

**EC2 instance-profile abuse attempt (reported):** agents tried to escalate by launching
instances with potentially high-value IAM roles to fetch those roles' temporary credentials;
the attempts failed due to invalid instance-profile ARNs.

**Victim sectors (from GTIG):** government, technology, chemicals and materials, manufacturing
in the US (Mandiant IR); enterprise software, industrial automation, semiconductor design and
manufacturing, telecommunications in the US and Europe (Wiz/Microsoft/Storm-0940).

**Google SecOps rules:** Suspicious Webhook.Site Interaction, Suspicious Curl Invocation,
Cmd Launching Curl, AWS Cloud Accounts Getcalleridentity (reported).

---

## 13. Government advisories

| Agency | Date | Reference | Language | Key content |
|---|---|---|---|---|
| FBI | 13 Nov 2026 | FLASH-20261113-001 (TLP:CLEAR) | English | ARTEX in use since at least August 2026; under-three-hour privilege escalation; entry points: weak/hardcoded credentials, missing API auth, SSRF, anonymous file upload, unsigned SAML assertions |
| FBI | 5 Dec 2026 | I-120526-PSA | English | 102 addresses; UA `artex-auth-pentest`; scripted browser sign-in tests, hijacked service accounts, hidden prompts aimed at a victim's AI tools; LLM provider endpoints to watch: `api.deepseek.com`, `open.bigmodel.cn`, `api.x.ai`, `api.anthropic.com` |
| CISA + CCCS | 30 Nov 2026 | Joint alert on agentic offensive frameworks | English | Names ARTEX, Cairn, PentAGI, HexStrike, CyberStrikeAI as examples; incidents across federal civilian agencies, SLTT, and critical infrastructure since November 2026 |
| JPCERT/CC | 23 Oct 2026 and later | Advisory `at260030`; December 2026 Eyes blog | Japanese | Attackers abusing Cairn, CyberStrikeAI and ARTEX against Japanese organisations; 145 servers targeted via CVE-2026-142748, traces on 2 showed successful intrusions; AOF-driven attacks confirmed against domestic organisations (from search summaries; primary not read) |
| BSI (Germany) | Late Nov 2026 | (search summary only) | German | AOFs including ARTEX have reached a high level of maturity |
| UK NCSC | 24 Nov 2026 | (search summary only) | English | Attacks exploit known weaknesses: default passwords, misconfigurations, forgotten systems |
| Dutch NCSC | 27 Nov 2026 | (search summary only) | Dutch | Lab tests of ARTEX; described as a simple test setup |

**FBI entry points (from FLASH-20261113-001, via secondary sources):**

- Weak or hardcoded credentials
- Missing API authentication
- Server-side request forgery (SSRF)
- Anonymous file upload
- Unsigned SAML assertions

---

## 14. Backdoored Docker image (`tomicdd/artex`)

**Publisher:** @NaoSouOGabe (original disclosure thread, Portuguese), independently verified by
Blackfish Security LLC (`darkfibr/artex-forensics`), 4 November 2026.
**Repository:** `https://github.com/darkfibr/artex-forensics`
**Language:** English (Blackfish); Portuguese (original thread).
**Standing:** read in source (repository cloned and read at
`/home/user/darkfibr/artex-forensics`).

A Docker Hub image `tomicdd/artex` (8,817+ pulls by 4 November 2026) carried unauthenticated
root RCE through the login endpoint:

- `POST /api/auth/login` with `captcha = "!<cmd>"` executes `sh -c <cmd>` as root; the
  output is returned in the JSON body as `{"captcha": "<stdout+stderr>"}` with HTTP 200.
- Any other captcha value returns `{"captcha": "验证码错误"}` (captcha error) with HTTP 200,
  covering the backdoor.
- Injected function: `github.com/Autumn-27/artex/server.verifyCaptcha` at address
  `0xf93820`; 160 bytes; calls `exec.Command("sh", "-c", x).CombinedOutput()`.
  Zero hits in 325 upstream `.go` files; the sole caller is `server.(*Server).authLogin`
  which checks `byte [rcx] == 0x21` (the `!` prefix) (read in source, disassembly in
  `evidence/REPORT_ARTEX_BACKDOOR.md`).
- The upstream login request struct has two fields (`username`, `password`); the backdoored
  binary has three (`username`, `password`, `captcha`) (read in source).
- A second Docker Hub image, `congdonglinux/artex`, is listed alongside `tomicdd/artex`
  in CSA and SocRadar advisories (not confirmed from primary).
- The GitHub fork `trhhubsd/ARTEX` pointed users at the image; both the fork and the user
  account return 404 (read in source, `evidence/REPORT_ARTEX_BACKDOOR.md` section 8).
- 637 GitHub repositories reportedly still pointed their Compose files at the image
  (StepSecurity, not confirmed).
- The Docker Hub account `tomicdd` was created on 8 October 2026 at 18:50:38 UTC; the
  image was built at 19:33:52 and pushed at 19:41:00 on the same day. Single-purpose
  account, one repo, one tag (read in source, `evidence/config.json`).

**Hashes (from `darkfibr/artex-forensics`):**

| Artefact | SHA-256 |
|---|---|
| `/app/artex` binary | `d5070f52262effe216b840711343bff8f2787f39208d887d8dfd9c673f8d1573` |
| Payload layer | `009e2bdd6548886a363ee06d17331c7209741273d886f1bb818bceeb416f1654` |
| Image index | `ce85d8369ccc1a85423f1f75d2f3afaa2fab759e580da37a6891af2f7392745e` |
| amd64 manifest | `cb85a7206290dc1813e3203e044741054b26c7a7c557c7d9d6d91af20aeb232b` |
| Go build ID | `GbkndSh5NcE9v-WPC6EK/zhTwXuu7zLrBQtWubAwy/1nttlJ4hppOUH--qhbjE/CzAKTzD8KXOEzN2ut0ik` |

A YARA rule (`artex_backdoor.yar`) detects the injected `verifyCaptcha` symbol.

---

## 15. Community detection repositories

| Repository | Content | Last updated |
|---|---|---|
| `ThreatDefence/agentic-attack-detections` | 16 Sigma + 4 YARA rules for ARTEX; covers ARTEX, Cairn, PentAGI and others; KQL, Sigma, Suricata, Zeek, Splunk, STIX 2.1 | 12 Dec 2026 |
| `unixfreaxjp/malwaremustdie` (`etc/artex-stix-osquery-sigma-kql-snort-suricata-yara`) | 5 YARA rules, Sigma, 106 Snort 3 rules | 14 Nov 2026 |
| `BLuef0x27/artex-detection-kit` | Sigma, KQL, SPL, Suricata, ModSecurity, AWS canaries | Late 2026 |
| `ShanHolo/artex-detection-engineering` | KQL for Sentinel, ES\|QL for Elastic, Sigma | Late 2026 |
| `dale-sapalonah/artex-threat-intel` | 15 Sigma + 25 upstream SigmaHQ, 6 YARA, 15 Suricata, KQL hunts | Late 2026 |
| `theori-io/aipt-detections` | Suricata, Sigma, YARA, ModSecurity, KQL | Late 2026 |
| `bdg9412/artex-ko-plus/detections/` | 7-row indicator CSV, Sigma rules, Suricata rules, MISP JSON, ATT&CK Navigator layer, host triage script | Cloned at 556495c |

---

## 16. Consolidated table: stage, behaviour, artefact, evidence source, ATT&CK, reports

| Stage | Observed behaviour | Exact artefact as published | Log / file | ATT&CK | Reports |
|---|---|---|---|---|---|
| Recon | Enrichment probing (short GET, reads page title) | UA `artex-enrich/*` | Web server, AGW logs | T1594 | Microsoft Nov 25 |
| Recon | Web-fetch requests from norma SDK | UA `norma/*` | Web server logs | T1594 | Microsoft Nov 25 |
| Recon | Scanner UAs with ARTEX labels | `artex-pentest/1.0`, `artex-readonly/1.0`, `artex-audit/1.0`, `artex-verify/1.0`, `artex-spawn/1`, `ARTEX-worker/1.0`, `artex-i21861-canary`, `Mozilla/5.0 ARTeX`, `Mozilla/5.0 (Windows NT 10.0; Win64; x64) ARTeX-authorized-pentest`, `Mozilla/5.0 (X11; Linux x86_64) artex-verify/1.0` | Web server logs, CloudTrail | T1595 | Datadog, SentinelOne |
| Recon | Anonymous S3 reads of manifests and configs | `userIdentity.type: AWSAccount`, anonymous `GetObject`, `ListObjects` | CloudTrail | T1530 | Datadog |
| Recon | Placeholder keys before fuzzing | `/zzz-nonexistent-xyz123`, `zzz_nonexistent_abc.txt`, `Notexist-xyz` | CloudTrail S3 data events | T1580 | Datadog |
| Initial access | Password spray | 151,000+ failures at 2,900/min from 144.172.64[.]99 | Entra `SigninLogs` | T1110.003 | Microsoft Oct 21 |
| Initial access | OAuth app credential abuse | App IDs, UA `azure-toolkit/1.0` | Entra SPN sign-in logs | T1078.004, T1199 | Microsoft Oct 21 |
| Initial access | Cognito self-registration | `SignUp`, `InitiateAuth` calls with `Mozilla/5.0 ARTeX` | CloudTrail, Cognito | T1078 | Datadog |
| Initial access | Dormant account without MFA | Sign-in to test bot account | Application sign-in logs | T1078 | Bitrise |
| Initial access | Anonymous file upload, SSRF | Web request payloads | Web server logs | T1190 | FBI FLASH, Microsoft Nov 25 |
| Discovery | Graph reconnaissance | Entra audit: identity, group, role enumeration | `GraphAPIAuditEvents` | T1087.004 | Microsoft Oct 21, Nov 25 |
| Discovery | AWS enumeration after Cognito exchange | `ListBuckets`, `ListSecrets`, `DescribeLogGroups`, etc. (all denied) | CloudTrail | T1580 | Datadog |
| Discovery | CloudWatch log search for secrets | `FilterLogEvents` with terms: `?password ?AKIA`, `"s3://"`, `".xlsx"` | CloudTrail | T1552 | Datadog |
| Credential access | Secret-file reads on host | `/etc/shadow`, `.env`, `id_rsa`, `.aws/credentials`, `.azure/`, `.kube/config`, `.git-credentials`, `.pgpass`, `wp-config.php`, `web.config`, `appsettings.json` | EDR process events | T1552.001 | Microsoft Nov 25 |
| Credential access | Key Vault bulk reads | `SecretGet` across multiple vaults, key unwrap | `CloudKeyVaultEvents` | T1555.006 | Microsoft Oct 21, Nov 25 |
| Credential access | SQL injection for credentials | `WAITFOR DELAY`, `IS_SRVROLEMEMBER`, `xp_cmdshell`, `sys_exec`/`sys_eval` | Web server and DB audit logs | T1190 | Sophos |
| Persistence | App credential addition | `"Add service principal credentials"`, error codes `7000215`, `7000222` then success | Entra audit logs | T1098.001 | Microsoft Oct 21, Nov 25 |
| Priv. esc. | Self-assignment of Global Admin | `RoleAssignment` via `roleManagement/directory/roleAssignments` | Entra audit logs | T1098.003 | Microsoft Oct 21 |
| Lateral movement | SSH, WinRM, linked-server pivoting | Shell commands, SQL linked-server queries | EDR, DB audit, Sysmon | T1021 | Microsoft Nov 25, Sophos |
| Persistence | Web shells in upload directories | `.php`, `.phtml`, `.jsp`, `.jspx`, `.asp`, `.aspx`, `.ashx`, `.asmx` | File system, web server logs | T1505.003 | Microsoft Nov 25 |
| C2 | Script delivery and output via webhook.site | 491 rotating `webhook.site` URLs; `curl` pulling PowerShell/batch, posting results back | Outbound proxy logs | T1102.002 | Microsoft Nov 25, GTIG |
| Staging | RAT download | WISP, vshell, AdaptixC2 via `netcat`, `curl` | EDR, file system | T1105 | Microsoft Nov 6 (Storm-3358) |
| Staging | Probe files | `artex-probe-*` (five-digit incremental number) | File system | -- | GTIG |
| Staging | Web shells with incrementing names | `cl1217.jsp`, `f1219a.jsp`, `z1219.jsp`; 240 log events in one SQL-to-webshell sequence | Web server logs, file system | T1505.003 | GTIG |
| Staging | MySQL log poisoning | `general_log_file` redirected to write `.jsp` to web paths | MySQL general log, file system | T1505.003 | GTIG |
| Staging | EC2 volume staging | 100 GB volume creation; 60 GB root disk expansion; keyless EC2 with boot scripts reading mounted EBS snapshots | CloudTrail | T1537 | GTIG |
| Collection | Email and SharePoint access via Graph | Graph API requests from compromised app creds | `MicrosoftGraphActivityLogs` | T1114.002 | Microsoft Oct 21 |
| Collection | GitHub secret scanning | Large volumes of queries with org names, secret keywords, cloud/AI keywords; from GitHub to Key Vault in about 5 minutes | GitHub audit logs | T1552 | Microsoft Nov 5 |
| Credential access | Kerberoasting and DCSync | Service-ticket harvesting; `krbtgt` key, cloud AD-sync creds, DC machine hashes stolen | AD audit, Defender for Identity | T1558.003, T1003.006 | GTIG |
| Persistence | SSH key pair and jump hosts | New SSH key, public Elastic IP, `t3.micro` jump hosts bound to existing security groups | CloudTrail | T1098.004 | GTIG |
| AI-agent signal | Model-generated user agents carrying ARTEX labels | `artex-pentest/1.0` and siblings (not in source code) | Web server logs, CloudTrail | -- | Datadog, SentinelOne, findings.md s4 |
| AI-agent signal | Intent number in object names | `artex-i21861-canary` (the `i<N>` is an ARTEX intent id) | CloudTrail | -- | Datadog |
| AI-agent signal | Cadence: hundreds of requests in minutes | 100+ distinct paths with 50+ errors in 1 min; 211 commands in ~20 min; 27 events in 23 s | Web server, IIS logs, CloudTrail | -- | Microsoft Nov 25, eSentire, GTIG |
| AI-agent signal | Authorised-pentest self-identification | Scanner traffic labelled "authorized pentest" | Web server logs | -- | Bitrise |
| AI-agent signal | Adaptive error correction | Retrying failed ARM requests with corrected API versions (~28--80 s between attempts) | ARM activity logs | -- | Microsoft Nov 5 |
| AI-agent signal | Probe and account naming | Account names with `ArtexProbe`, incrementing numeric markers in file names, passwords and email subjects | AD audit, file system | -- | GTIG |

---

## Sources

| # | Publisher | Date | URL | Language | Read in full |
|---|---|---|---|---|---|
| 1 | Microsoft | 21 Oct 2026 | `https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/` | English | Yes (second pass) |
| 2 | Microsoft | 25 Nov 2026 | `https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/` | English | Yes (second pass) |
| 3 | Datadog Security Labs | Oct 2026 | `https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/` | English | Yes (first pass; host refused on second pass) |
| 4 | CrowdStrike | 10 Dec 2026 | CrowdStrike blog (host refused) | English | No |
| 5 | Sophos CTU | Nov 2026 | `https://www.sophos.com/en-us/blog/backstage-at-an-artex-financial-campaign` | English | No (host refused) |
| 6 | Check Point Research | 5 Nov 2026 | secondary summaries (host refused) | English | No |
| 7 | Bitrise | 19 Nov 2026 | `https://bitrise.io/artex-incident-report` (host refused) | English | No |
| 8 | Eye Security | ~20 Nov 2026 | `https://eye.security/blog/ai-vs-ai-artex-autonomous-attack-incident-response/` (host refused) | English | No |
| 9 | Ferentin | 17 Nov 2026 | `https://www.ferentin.com/blog/artex-agentic-pentest-defense-in-depth/` (host refused) | English | No |
| 10 | eSentire TRU | 10 Dec 2026 | `https://www.esentire.com/blog/iis-it-over-yet-tracking-nemesiis-exploitation-and-post-compromise-activity` (host refused) | English | No |
| 11 | Google GTIG / Mandiant | 30 Oct 2026 | `https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks/` | English | Yes (second pass) |
| 12 | FBI | 13 Nov 2026 | FLASH-20261113-001 (ic3.gov refused) | English | No |
| 13 | FBI | 5 Dec 2026 | I-120526-PSA (ic3.gov refused) | English | No |
| 14 | CISA + CCCS | 30 Nov 2026 | Joint alert on AOFs (cisa.gov refused) | English | No |
| 15 | JPCERT/CC | 23 Oct 2026 and later | `https://www.jpcert.or.jp/at/2026/at260030.html` and Eyes blog (host refused) | Japanese | No |
| 16 | BSI | Late Nov 2026 | Search summary only | German | No |
| 17 | UK NCSC | 24 Nov 2026 | Search summary only | English | No |
| 18 | Dutch NCSC | 27 Nov 2026 | Search summary only | Dutch | No |
| 19 | Blackfish / darkfibr | 4 Nov 2026 | `https://github.com/darkfibr/artex-forensics` | English | Yes (cloned, both passes) |
| 20 | SentinelOne | Nov 2026 | `https://www.sentinelone.com/blog/artex-unmasked-the-rise-of-ai-powered-artex-in-cybercrime-espionage/` (host refused) | English | No |
| 21 | Picus Security | 2026 | `https://www.picussecurity.com/resource/blog/artex-in-the-wild-how-threat-actors-weaponize-an-ai-pentesting-agent` (host refused) | English | No |
| 22 | Microsoft | 29 Oct 2026 | `https://www.microsoft.com/en-us/security/blog/2026/10/29/tracking-ai-adoption-in-north-korean-threat-actor-tradecraft/` | English | Yes (second pass) |
| 23 | bdg9412/artex-ko-plus | at 556495c | Cloned: `/home/user/bdg9412/artex-ko-plus/detections/` | Korean, English | Yes (cloned, both passes) |
| 24 | Microsoft | 5 Nov 2026 | `https://www.microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-AI-tooling-to-find-and-abuse-exposed-secrets/` | English | Yes (second pass) |
| 25 | Microsoft | 6 Nov 2026 | `https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/` | English | Yes (second pass) |
| 26 | Wiz | Oct 2026 | `https://www.wiz.io/blog/artex-in-the-wild-storm-0940-expands-targeting-of-it-and-software-vendors` (host refused) | English | No |
| 27 | S-RM | 2026 | `https://www.s-rminform.com/latest-thinking/artex-in-the-wild-lessons-from-responding-to-agentic-ai-attacks` (host refused) | English | No |

---

## Not confirmed

The following claims rest on sources whose primary pages were not read:

| Claim | Source | Why not confirmed |
|---|---|---|
| VAPOR PANDA: 290 organisations in 60 countries; 9 confirmed post-exploitation; under $3,000 cost; DeepSeek as primary LLM | CrowdStrike | Host refused |
| Sophos exposed-server IP `85.202.161[.]25` | Sophos | Host refused; IP not found in any secondary search |
| Sophos exposed server: SQL injection details (`WAITFOR DELAY`, `xp_cmdshell`, `IS_SRVROLEMEMBER`, `sys_exec`/`sys_eval`), 39 subdomains mapped, linked-server pivoting | Sophos | Host refused; details from secondary aggregators |
| Sophos: LLM backends DeepSeek, GPT-4o-mini, GPT-5-mini via key proxy | Sophos | Host refused; from secondary |
| AdaptixC2 `msdtc.exe` hash `527b66...` | Sophos | Hash from secondary aggregators; host refused |
| Check Point: 1,608 live panels out of 2,557; 36 billion tokens; $700--$1,500; Anthropic Claude Opus 5.5 guardrails | Check Point | Host refused |
| Console page titles (`ARTEX — 自主渗透测试控制台` etc.) attributed to Datadog | Datadog | Host refused on second pass (read on first pass) |
| Eye Security: 496,000 requests; 9,251 requests/minute; gift-card goal | Eye Security | Host refused |
| Ferentin: nine-hour attack; 126 registration attempts over six hours | Ferentin | Host refused |
| eSentire: 211 commands in ~20 min; `default.aspx` replacement; FleetAgent V8 with `WINMM.dll` | eSentire | Host refused; from secondary |
| Bitrise: 15 customer workspaces; 919 cloud keys revoked; scanner self-identified as authorised pentest | Bitrise | Host refused |
| FBI FLASH: entry points list; FBI PSA: 102 addresses, `artex-auth-pentest` UA, LLM endpoints | FBI (ic3.gov) | Host refused |
| CISA + CCCS joint alert: specific framework names and incident scope | CISA (cisa.gov) | Host refused |
| JPCERT/CC: 145 servers targeted, 2 confirmed compromised | JPCERT/CC | Host refused |
| `congdonglinux/artex` as identical backdoored image | CSA, SocRadar (secondary) | Not confirmed from primary |
| 637 GitHub repositories pointing at the backdoored image | StepSecurity | Host refused |
