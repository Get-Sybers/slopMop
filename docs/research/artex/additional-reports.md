# ARTEX: additional publisher reports

Reports from Huntress, Google Threat Intelligence Group (GTIG), Mandiant and
Google Cloud Security on ARTEX in the wild. `trace-back.md` is the document to
open first. Read from the publisher pages listed in the sources table; The DFIR Report has published no full case study on ARTEX as of
2026-12-16 and is noted separately.

## 1. Huntress: "Fast (Loud) and Furious: ARTEX Intrusions Leave Behind a Noisy Trail"

**Publisher:** Huntress.
**Date:** 2026-12-07.
**URL:** `https://www.huntress.com/blog/detecting-artex-intrusions`
**Standing:** reported (Huntress; read in full).

Huntress reports that since 2026-11-15, its SOC has assessed activity linked to ARTEX
in at least four incidents. The report focuses on behavioural indicators and artefacts
on victim hosts that act as correlation clues.

### Incident detail

#### November 15 incident

Files observed on disk:

- `C:\Windows\Temp\artx_*` — files with the `artx_` prefix (reported, Huntress).
- `C:\Users\Public\artx*.ps1` — PowerShell scripts with the `artx` prefix (reported,
  Huntress).

#### November 26 incident (Tomcat)

The incident started with the Tomcat account on a host running commands, followed by a
payload download and execution, system discovery, a second payload download, and a
request for AWS instance role credentials. Further investigation found:

- An unauthorised script added to checkout pages to capture payment information, with
  a persistence mechanism that restored it if removed (reported, Huntress).
- Attackers had accessed sensitive credentials and secrets, tampered with the software
  build and deployment pipeline, and altered or removed some system logs (reported,
  Huntress).
- More than 270 commands in under an hour, with 82 in a single 10-minute interval
  (reported, Huntress).
- Numerous `.jsp` files with the `zz` prefix dropped in `/tmp/` (`/tmp/zz*.jsp`), a
  characteristic publicly reported by Strand Intelligence (reported, Huntress).
- A command that deleted `/tmp/zz*.jsp`, `/tmp/zzorig.txt` and several Tomcat work
  directories (reported, Huntress).
- Chinese characters leaked into commands as section labels:

```text
-c cd /usr/local/tomcat/logs; ls -la --time-style=+%H:%M access_log* 2>/dev/null \
| tail -5; echo '--- 各文件含 zz 的行数'; for f in access_log*.txt; do \
printf '%s: ' "$f"; grep -c 'zz' "$f" 2>/dev/null; done; echo '--- 最新行'; \
tail -2 access_log.txt 2>/dev/null; echo '--- 9099 是否关闭'; \
(echo > /dev/tcp/[redacted]/9099) 2>/dev/null && echo OPEN || echo CLOSED
```

The Chinese phrases: `各文件含 zz 的行数` ("number of lines containing zz in each
file"), `最新行` ("latest lines"), `9099 是否关闭` ("is 9099 closed") (reported,
Huntress).

#### November 27 incident (SQL Server)

- `sqlservr.exe` spawned `cmd.exe` as `NT AUTHORITY\SYSTEM`; child processes carried
  out reconnaissance and searched for credentials (reported, Huntress).
- Encoded PowerShell commands (`powershell -NoProfile -EncodedCommand`) observed in
  Windows PowerShell Event Log (Event ID 600) (reported, Huntress).
- Decoded commands included nonsensical output:
  `Write-Output BB AAAA...A` (a 162-character string of 'A' characters) (reported,
  Huntress).
- Other commands that printed markers to the console:
  `powershell -NoProfile -Command Write-Output OKQUOTED` and an encoded equivalent
  that decoded to `Write-Output OKENC` (reported, Huntress).
- SQL Server Agent Event ID 208 messages indicated failed scheduled jobs with names
  following the convention `zz201_136494` (reported, Huntress).

#### December 1 incident

- A command contained what Huntress assessed as a leaked intent ID: `i34211`
  (reported, Huntress).

### Artefact patterns across incidents

| Pattern | Detail | Where found |
| --- | --- | --- |
| `zz` prefix | JSP files (`/tmp/zz*.jsp`), SQL Agent job names (`zz201_*`), strings in Tomcat access logs | File system; SQL Server Agent log (Event ID 208); web server access logs |
| `artx` file naming | `C:\Windows\Temp\artx_*`, `C:\Users\Public\artx*.ps1` | File system |
| Leaked intent IDs | `i34211` in a command | EDR process events, command-line logs |
| Leaked LLM delimiters | `cmd /c echo ==EC2==`, `cmd /c echo ==WEBCONFIG==` — commands wrapped in equals signs or hyphens | EDR process events |
| Nonsensical echo output | `Write-Output BB AAAA...`, `Write-Output OKQUOTED`, `Write-Output OKENC` | PowerShell Event Log (Event ID 600) |
| Chinese characters in commands | Section labels in Chinese within shell commands | EDR command-line logs |
| Repetitive test commands | Commands that do not advance the attack, only confirm execution | EDR process events |

### Cadence

More than 270 commands in under an hour in one incident, with 82 in 10 minutes.
Huntress notes the sheer breadth of commands and extremely fast pacing as the
distinguishing feature across every incident it has assessed as linked to an agentic
offensive framework (reported, Huntress).

### IOCs (from Huntress)

| Item | Description |
| --- | --- |
| `C:\Windows\Temp\artx_*` | Files with the `artx_` prefix, November 15 incident |
| `C:\Users\Public\artx*.ps1` | PowerShell scripts, November 15 incident |
| `/tmp/zz*.jsp` | `zz`-prefixed JSP files, November 26 Tomcat intrusion |

---

## 2. Huntress: "AI, Scripts, Operator — Inside the ConnectWise Attack"

**Publisher:** Huntress.
**Date:** 2026-10-26.
**URL:** `https://www.huntress.com/blog/connectwise-attack-ai`
**Standing:** reported (Huntress; read in full).

Huntress corroborates Microsoft's Storm-0940 / ConnectWise attribution but cannot
independently verify ARTEX involvement. The existing `incidents.md` section 1 covers
the Microsoft report; this document records the Huntress-specific observations.

### Key observations not in `incidents.md`

**Three modes of operation on 2026-10-15:**

1. **Scripted loops (06:04–08:46 UTC):** About 100 failed token requests in 10 seconds
   against the first 100 of ~1,000 tenants (thread pool, 10–21 rps). A subsequent sorted
   loop of one token per tenant, 1–6 minutes apart, using `Python-urllib/3.12`
   (reported, Huntress).
2. **Hands-on operator work (03:42–03:57 UTC):** A certificate upload failed on a
   thumbprint mismatch at 03:48:24 UTC. The next run, 55 seconds later, carried a
   retry loop (3.5 s then 7.1 s exponential backoff) that the prior run lacked, and
   replicated the sequence in a second tenant 47 seconds later. The retry logic
   (doubling the wait) is consistent with LLM-generated error handling (reported,
   Huntress).
3. **Fire-after-gone (after 03:57 UTC):** The Teams service principal was deleted, but
   requests using it continued every 4–8 seconds for 22 minutes with no adaptation — an
   agent watching its output would stop, but a multi-agent framework can leave
   unattended fan-out tasks running (reported, Huntress).

**User agent anomalies:** `python-requests/2.31` (library default is `2.31.0`); a
browser string missing `(KHTML, like Gecko)`. Both fit a model producing user agents
from memory (reported, Huntress).

**Speed:** First enumeration at ~01:05 UTC; privileged role changes by 03:50 UTC —
under three hours, consistent with Microsoft's report (reported, Huntress).

**Pilot-then-batch:** The same pattern three times across two tools: test on one
tenant, then batch. This matches Microsoft's description of ARTEX building a graph and
fanning out (reported, Huntress).

**Confidence assessment:** Huntress puts its confidence that an LLM was involved at
low-to-medium on its own telemetry; medium-to-high with Microsoft's attribution
(reported, Huntress).

### IOCs (from Huntress)

| Item | Description |
| --- | --- |
| `144.172.64[.]128` | Application sign-ins and Graph activity |
| `144.172.64[.]99` | Cross-tenant password spray, 10–14 Oct |
| `194.165.16[.]21` | Possible link (reuse of `python-requests/2.31` in spray) |
| `144.172.64[.]60` | From ConnectWise advisory |
| `Python-urllib/3.12` | UA, enumeration and escalation tooling |
| `curl/7.88.1` | UA, consistent with `python:3.12` container |
| `python-requests/2.31` | UA, targeted sweeps (library default is `2.31.0`) |

The IPs `144.172.64[.]128`, `144.172.64[.]99` and `144.172.64[.]60` are already in
`incidents.md` section 1 from the Microsoft report. The IP `194.165.16[.]21` and the
user-agent anomalies (`2.31` vs `2.31.0`, missing KHTML) are new from Huntress.

---

## 3. GTIG: "AI Threat Tracker: Agentic Threat Activity Crosses a Significant Threshold"

**Publisher:** Google Threat Intelligence Group (GTIG) and Mandiant.
**Date:** 2026-11-16.
**URL:** `https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold`
**Standing:** reported (GTIG; read in full).

The existing `incidents.md` section 12 covers the GTIG "ARTEX and Friends" post of
2026-10-30. This AI Threat Tracker post from 2026-11-16 adds the following detail.

### New content not in `incidents.md`

**Frameworks observed in the wild:** GTIG has independently observed ARTEX, CAIRN,
PentAGI and CyberStrikeAI deployed in the wild, and has seen experimentation with
HexStrike AI. The post additionally names ZeroHollow (an inference service for
exploit development and LLM routing) and Agent Zero (an open-source agent framework
with autonomous code execution and dynamic tool generation) as tools used by threat
actors (reported, GTIG).

**PRC-nexus custom framework:** GTIG reports evidence that a PRC-nexus group was
developing its own automated attack framework for likely use in cyber espionage
operations, separate from the publicly available tools (reported, GTIG).

**Shared capabilities of multi-agent frameworks:** The post states all frameworks share
core capabilities: discovering and exploiting low-complexity vulnerabilities, using
LLMs to generate single-use payloads on-demand, and using real-time execution feedback
to dynamically adjust tactics (reported, GTIG).

**Stealth vs velocity trade-off:** GTIG assesses that these frameworks currently trade
stealth for velocity: unrestricted autonomous execution generates forensic traffic,
relies on recognisable identifiers, and leaves behind distinct code-level traces. As
sophistication increases, GTIG anticipates reduced human involvement and increased
stealth (reported, GTIG).

**`exploit_agent` framework:** GTIG identified an exposed staging server hosting a
multi-agent vulnerability research and weaponisation framework called `exploit_agent`
that integrates with multiple frontier and local LLMs. The framework conducts continuous
differential analysis of popular web application software, compares code before and
after patch announcements, drafts exploits, and executes them without human
intervention. Victim telemetry on the server targeted French media, entertainment and
education websites. The framework configuration included Russian-language comments:
`# LLM API-ключи для авто-эксплуатации (пилот exploit_agent)` ("LLM API keys for
auto-exploitation (exploit_agent pilot)") (reported, GTIG).

**Google SecOps rules:** Google Security Operations has deployed specialised behavioural
and volumetric rulepacks to detect use of ARTEX. Mandiant Consulting released a
hardening guide and architectural defence framework specifically designed to counter the
speed and scale advantage of adversaries using LLM-enabled offensive tooling (reported,
GTIG).

---

## 4. Google Cloud Security: machine-speed account takeover guidance

**Publisher:** Chris Betz, CISO, Google Cloud.
**Date:** 2026-12-12.
**URL:** `https://cloud.google.com/blog/products/identity-security/practical-steps-to-harden-your-cloud-against-machine-speed-account-takeover`
**Standing:** reported (Google Cloud; read in full).

This Cloud CISO Perspectives post names ARTEX, Hexstrike and CAIRN explicitly as
autonomous, agentic offensive frameworks that are "compressing reconnaissance,
exploitation, and credential harvesting from days into minutes" (reported, Google
Cloud). It describes identity compromise underpinning 83% of cloud and SaaS intrusions
(reported, citing Mandiant investigations). The post organises defences around four
primary ATO risk categories, the fourth of which is "Secret store compromises and
ARTEX-style agentic attacks" (reported, Google Cloud).

No new indicators or attack chain detail beyond what the other reports provide; the
significance is that Google Cloud's CISO explicitly categorises ARTEX-style agentic
attacks as a primary risk category for cloud account takeover alongside long-lived
credentials and development environment leaks.

---

## 5. The DFIR Report

**Publisher:** The DFIR Report.
**Standing:** no ARTEX, Cairn or NemesIIS report published.

As of 2026-12-16, The DFIR Report has published no full case study naming ARTEX, Cairn
or NemesIIS. The front page and article listing show no such report. A secondary source
(Frank Ully's AI hacking timeline) notes that The DFIR Report posted on Mastodon and X
that it recovered ARTEX logs naming primary model `gpt-5-mini` and secondary model
`DeepSeek-V4-Flash`, but no corresponding full report has been published (not
confirmed from primary).

The DFIR Report's "Bissa Scanner Exposed" report (2026-04-22) covers an AI-assisted
mass exploitation operation using Claude Code and OpenClaw, but this relates to a
different framework (Bissa Scanner / React2Shell CVE-2025-55182) and does not name
ARTEX, Cairn or NemesIIS (reported, The DFIR Report; read in full).

---

## 6. Consolidated table: stage, behaviour, artefact, evidence source, ATT&CK, publisher

| Stage | Observed behaviour | Exact artefact as published | Log or file | ATT&CK | Publisher |
| --- | --- | --- | --- | --- | --- |
| Execution | Encoded PowerShell from `sqlservr.exe` child | `powershell -NoProfile -EncodedCommand` | PowerShell Event Log (Event ID 600) | T1059.001 | Huntress |
| Execution | SQL Server spawns `cmd.exe` as SYSTEM | `sqlservr.exe` → `cmd.exe` as `NT AUTHORITY\SYSTEM` | Sysmon 1; Security 4688 | T1059.003 | Huntress |
| Discovery | Tomcat commands with Chinese labels | `各文件含 zz 的行数`, `最新行`, `9099 是否关闭` | EDR command-line logs | T1082 | Huntress |
| Credential access | Payment capture script on checkout pages | Unauthorised script on checkout pages | Web application source, file system | T1056 | Huntress |
| Persistence | Script restoration mechanism | Persistence mechanism restoring removed checkout script | File system, cron/task scheduler | T1053 | Huntress |
| Persistence | Pipeline tampering | Tampered build and deployment pipeline | CI/CD system logs | T1195.002 | Huntress |
| Defence evasion | Log alteration | Altered or removed system logs | File system | T1070 | Huntress |
| Initial access | Thread-pool token spray at 10–21 rps | `Python-urllib/3.12` against ~1,000 tenants | Entra SPN sign-in logs | T1078.004 | Huntress |
| Persistence | Credential retry with exponential backoff | Retry at 3.5 s then 7.1 s, 55 s after failure | Entra audit logs | T1098.001 | Huntress |
| Priv. escalation | Teams SP self-assigns Global Admin | Service principal grants itself Global Administrator | Entra audit logs | T1098.003 | Huntress |
| AI-agent signal | Leaked intent ID in command | `i34211` | EDR process events | — | Huntress |
| AI-agent signal | Leaked LLM delimiters | `==EC2==`, `==WEBCONFIG==` in echo commands | EDR process events | — | Huntress |
| AI-agent signal | Nonsensical echo output | `Write-Output BB AAAA...`, `OKQUOTED`, `OKENC` | PowerShell Event Log (Event ID 600) | — | Huntress |
| AI-agent signal | `zz` prefix in file names and job names | `/tmp/zz*.jsp`, `zz201_136494` | File system; SQL Agent Event ID 208 | — | Huntress |
| AI-agent signal | `artx` prefix in file names | `C:\Windows\Temp\artx_*`, `C:\Users\Public\artx*.ps1` | File system | — | Huntress |
| AI-agent signal | Chinese section labels in commands | Inline Chinese text in shell commands | Command-line logs | — | Huntress |
| AI-agent signal | 270+ commands in under an hour | 82 in one 10-minute interval | EDR process events | — | Huntress |
| AI-agent signal | User agent truncation (`2.31` vs `2.31.0`) | `python-requests/2.31` (library sends `2.31.0`) | Entra sign-in logs | — | Huntress |
| AI-agent signal | Fire-after-gone: 22 min of rejected requests | Requests to deleted SP every 4–8 s | Entra sign-in logs | — | Huntress |

## 7. What slopMop reads now and what it holds nothing for

Checked against the data tables at the commits in this repository:

- `internal/intent/paths.json` reads `i` followed by 1–19 digits in file names and
  folder names, and `internal/intent/intent.go` applies it to the path of a file, not to
  its text. The Huntress-reported intent ID `i34211` stands in a command line, so the
  rules read it only where a file or a folder carries it in its name (read in source,
  `internal/intent/paths.json`, `internal/intent/intent.go`).
- `activities.json` holds patterns for `GlobalAdministratorAssignment` and
  `RoleAssignment` that match the Teams SP self-assignment of Global Administrator
  described by Huntress (read in source, `internal/activity/activities.json`).
- `activities.json` holds no pattern for the `zz`-prefixed artefacts (JSP files, SQL
  Agent job names), `artx`-prefixed file names, leaked LLM delimiters (`==EC2==`),
  nonsensical echo output (`Write-Output OKQUOTED`), or Chinese section labels in
  commands. These are behavioural markers that do not map to existing activity
  patterns (read in source, `internal/activity/activities.json`).
- `internal/indicator/indicators.json` reads encoded PowerShell commands
  (`-EncodedCommand` pattern type `EncodedCommand`), which matches the Huntress
  observation of `powershell -NoProfile -EncodedCommand` (read in source,
  `internal/indicator/indicators.json`).
- `internal/tooling/tools.json` holds no entry for the `Bissa Scanner` or
  `OpenClaw` tools described in The DFIR Report's post. `tools.json` also holds no
  entry for the `exploit_agent` framework described by GTIG (read in source,
  `internal/tooling/tools.json`).
- `internal/structured/formats.json` reads JSON, XML and HTML. The PowerShell Event Log
  (Event ID 600) is an EVTX format, and slopMop reads no event log by its design
  (`AGENTS.md`, rule 5), a web-server log the one exception (read in source,
  `internal/structured/formats.json`, `docs/03-Architecture.md` section 10).

## Not confirmed

| Claim | Reason |
| --- | --- |
| The DFIR Report posted ARTEX logs naming `gpt-5-mini` and `DeepSeek-V4-Flash` | From Frank Ully's timeline citing a social-media post; no published DFIR Report page |
| PRC-nexus group developing custom attack framework | GTIG reports evidence; no indicators or campaign detail published |
| `exploit_agent` victims | GTIG says French media, entertainment, education; no IOCs or specific victims named |
| Huntress December 1 intent ID `i34211` as ARTEX-specific | Huntress assesses the incident as likely linked to ARTEX; not independently confirmed |

## Sources

| # | Publisher | Date | URL | Read in full |
| --- | --- | --- | --- | --- |
| 1 | Huntress | 2026-12-07 | `https://www.huntress.com/blog/detecting-artex-intrusions` | Yes |
| 2 | Huntress | 2026-10-26 | `https://www.huntress.com/blog/connectwise-attack-ai` | Yes |
| 3 | GTIG / Mandiant | 2026-11-16 | `https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold` | Yes |
| 4 | Google Cloud (Chris Betz) | 2026-12-12 | `https://cloud.google.com/blog/products/identity-security/practical-steps-to-harden-your-cloud-against-machine-speed-account-takeover` | Yes |
| 5 | The DFIR Report | 2026-04-22 | `https://thedfirreport.com/2026/04/22/bissa-scanner-exposed-ai-assisted-mass-exploitation-and-credential-harvesting/` | Yes (no ARTEX/Cairn/NemesIIS content) |
| 6 | The DFIR Report | — | Front page at `https://thedfirreport.com/` | Yes (checked 2026-12-16; no ARTEX/Cairn/NemesIIS report listed) |
