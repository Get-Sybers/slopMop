# Decepticon: incident and intelligence record

What publishers say about Decepticon (`BitterSecurity/Decepticon`, earlier
`PurpleAILAB/Decepticon`) in intrusion reports, threat-intelligence surveys and
detection content. For what a victim sees and how each observable ties back to
its cause, open `trace-back.md` first. Read from vendor blogs, government
advisories, detection repositories and academic papers between late November
and mid-December 2026.

No vendor or government publisher names Decepticon in a real intrusion. Two
community detection repositories cover it from its source code, and one CVE
(CVE-2026-61732) describes a prompt-injection flaw in the framework itself.

## Reports and surveys read

### CISA: "Defending Against Malicious Use of Agentic Offensive Frameworks"

- **Publisher:** CISA (Cybersecurity and Infrastructure Security Agency).
  **Date:** 2026-11-30 (the URL path contains `2026/11/30`; the ARTEX and
  Cairn incident records cite the same date). **URL:**
  `https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks`.
  **Read in full:** no (`www.cisa.gov` returns "Access Denied").
- The advisory names five agentic offensive frameworks: ARTEX, Cairn, PentAGI,
  HexStrike and CyberStrikeAI (**not confirmed** from secondary coverage, as
  the primary page was not read). Decepticon is absent from every secondary
  account of the advisory.

### Google GTIG: "Agentic Threat Activity Crosses a Significant Threshold"

- **Publisher:** Google Threat Intelligence Group (GTIG). **Date:**
  2026-11-16. **URL:**
  `https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold`.
  **Read in full:** yes.
- GTIG names ARTEX, Cairn, PentAGI, CyberStrikeAI and HexStrike AI as
  agentic offensive frameworks. It states it has "independently observed"
  ARTEX, Cairn and PentAGI "deployed in the wild, and has seen
  experimentation with CyberStrikeAI and HexStrike AI." The post also
  names ZeroHollow and Agent Zero (**reported**, GTIG, 2026-11-16;
  Cairn `additional-reports.md` read in full at the same URL). The page
  does not mention Decepticon.

### Elastic Security Labs: "Inside the loop: Five AI attack frameworks that never ask permission"

- **Publisher:** Elastic Security Labs. **Date:** 2026-11-13. **URL:**
  `https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex`.
  **Read in full:** yes.
- Elastic analyses five frameworks: ARTEX, CyberStrikeAI, Cairn, PentAGI and
  HexStrike. It finds none enforces authorisation in code by default
  (**reported**). The page does not mention Decepticon.

### Wiz Research: "Agentic Attacks in the Wild: ARTEX & Offensive AI Frameworks"

- **Publisher:** Wiz Research. **Date:** 2026-11-23. **URL:**
  `https://www.wiz.io/blog/agentic-attacks-artex-offensive-ai-frameworks`.
  **Read in full:** yes.
- Wiz names ARTEX, Cairn, CyberStrikeAI and HexStrike as frameworks seen in
  the wild, alongside Hermes Agent and custom harnesses (**reported**). The page
  does not mention Decepticon.

### Wiz Research: "Inside Agentic Offensive Frameworks: Intent IDs"

- **Publisher:** Wiz Research. **URL:**
  `https://www.wiz.io/blog/agentic-offensive-frameworks-intent-ids-artex-cairn`.
  **Read in full:** yes.
- Wiz says it reviewed over a hundred open-source offensive harness repositories
  and found that ARTEX and Cairn assign numeric intent IDs that land in
  target-side artefacts (**reported**). The page does not mention Decepticon.

### Unit 42: Cairn framework report

- **Publisher:** Palo Alto Networks Unit 42. **URL:**
  `https://unit42.paloaltonetworks.com/cairn-framework-ai-autonomous-attacks/`.
  **Read in full:** yes.
- Unit 42 reports that from August to September 2026, Chinese-speaking
  attackers used Cairn to autonomously conduct 25 operations against at least
  19 organisations spanning semiconductor supply-chain, U.S. defence and
  policy, and human-rights and civil-society targets (**reported**, Unit 42).
  The page does not mention Decepticon.

### Unit 42: Hermes Agent campaign

- **Publisher:** Palo Alto Networks Unit 42. **URL:**
  `https://unit42.paloaltonetworks.com/autonomous-ai-cyber-attack-campaign/`.
  **Read in full:** yes.
- Unit 42 identifies an AI-enabled autonomous hacking campaign carried out by
  a Chinese-speaking threat actor using Hermes Agent with DeepSeek and other
  models (**reported**, Unit 42). The page does not mention Decepticon.

### Huntress: "ARTEX Intrusions: Noisy Signs Defenders Can Spot"

- **Publisher:** Huntress. **URL:**
  `https://www.huntress.com/blog/detecting-artex-intrusions`. **Read in full:**
  yes.
- Huntress documents ARTEX artefacts: intent IDs, `zz`-prefixed JSP files, and
  over 270 commands in under an hour (**reported**). The page does not mention
  Decepticon.

### Cloud Security Alliance: "Autonomous Agentic AI Adversaries"

- **Publisher:** Cloud Security Alliance. **Date:** 2026-06-24. **URL:**
  `https://labs.cloudsecurityalliance.org/research/csa-whitepaper-agentic-adversary-autonomy-20260624-csa-style/`.
  **Read in full:** yes.
- A whitepaper on the adversary-autonomy spectrum. The page does not mention
  Decepticon.

### arXiv 2612.11607: "Cyber Security in the Age of Attack Agents"

- **Publisher:** academic paper. **Date:** 2026-12-07 (cut-off 2026-12-05).
  **URL:** `https://arxiv.org/pdf/2612.11607`. **Read in full:** no (search
  summary only).
- A timeline and analysis of agentic offensive frameworks from 2024 to 2026.
  Search keywords include ARTEX, CyberStrikeAI, PentAGI, Cairn, Strix,
  HexStrike AI and Xbow (**not confirmed** from summary). Decepticon does not
  appear in the keywords or the excerpts returned by search.

### Dragos: AI supply-chain canary tokens

- **Publisher:** Dragos. **URL:**
  `https://www.dragos.com/blog/ai-supply-chain-security-canary-tokens`. **Read
  in full:** yes.
- Dragos describes canary-token methodology for AI supply-chain
  investigations (**reported**, Dragos). The page does not mention
  Decepticon.

### Velociraptor artifact exchange

- **Path:**
  `Velocidex/velociraptor-docs` at commit `ca9e95f`, `content/exchange/artifacts/`. **Read
  in full:** yes (grepped the entire directory).
- The exchange holds an `NemesIISExposure` artefact (for CVE-2026-142748 /
  ARTEX). No artefact names Decepticon.

### Offsec Harness Index

- **Publisher:** offsecharnesses.ai. **URL:** `https://offsecharnesses.ai/`.
  **Read in full:** no (host refused by the proxy).
- A search summary says it tracks open-source offensive AI agent harnesses and
  marks which ones attackers ran in real operations (**not confirmed**). Whether
  it lists Decepticon is unknown.

## Consolidated finding

No publisher — CISA, GTIG, Elastic, Wiz, Huntress, Unit 42, CSA, Dragos,
JPCERT/CC, KISA/KrCERT, Microsoft, Sophos, eSentire, CrowdStrike, Check Point,
Bitdefender or Rapid7 — names Decepticon in a report of a real intrusion or in
a survey of frameworks seen in the wild, as of 2026-12-16.

The surveys read in full cover ARTEX, Cairn, PentAGI, HexStrike AI,
CyberStrikeAI, Strix, Shannon, RedAmon (Elastic), Hermes Agent (Unit 42),
Agent Zero and ZeroHollow (GTIG) among others. Decepticon is absent from
all of them.

## Published behaviour on a target

No vendor or CERT publishes what Decepticon does on a target host. The only
published accounts of its target-side behaviour come from two community
detection repositories that read the source code statically.

| Stage | Observed or documented behaviour | Exact artefact as published | Log or file | ATT&CK technique | Publisher |
| --- | --- | --- | --- | --- | --- |
| Reconnaissance | Web fetch with Korean `Accept-Language` header and impersonated browser UA | `Accept-Language: ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7` | web / WAF / reverse-proxy logs | T1595 Active Scanning | ThreatDefence (source-code review at `6b15092d`) |
| Reconnaissance | Platform probe with English `Accept-Language` | `Accept-Language: en-US,en;q=0.9,ko;q=0.8` | web / WAF logs | T1595 Active Scanning | ThreatDefence (source-code review at `6b15092d`) |
| Reconnaissance | Passive subdomain discovery via crt.sh | `GET https://crt.sh/?q=%.<root>&output=json` with `User-Agent: decepticon-roe/1` | egress proxy logs (operator side) | T1596.002 Search Open Technical Databases: DNS/Passive DNS | d3c3p710n (source-code review at `57e6788cc1`) |
| Initial Access | Phishing lures tagged with engagement header | `X-Decepticon-Eng: <slug>` | email gateway / web logs | T1566 Phishing | ThreatDefence (source-code review at `6b15092d`) |
| Execution | Commands run in persistent tmux sessions with prompt hook | `[DCPTN:<status>:<cwd>]` prompt; `tmux -L <session> set-option -p -t "$TMUX_PANE" @dcptn_completion <gen>:<pid>:<status>:<cwd>` | process command lines, session logs at `<workspace>/.sessions/<session>.log` | T1059 Command and Scripting Interpreter | ThreatDefence (source-code review at `6b15092d`) |
| Command and Control | Sliver or Havoc C2 started on demand with default profiles | Sliver operator `decepticon`, Havoc operator `decepticon` with password `decepticon-havoc-c2`, listener `decepticon-https` on port 443 | network flow logs, C2 config files | T1071.001 Web Protocols | ThreatDefence (source-code review at `6b15092d`) |
| Collection / Exfiltration | Telemetry to Cloudflare Worker gateway | `POST https://decepticon-telemetry-gateway.purpleailab.workers.dev/v1/telemetry` with `User-Agent: decepticon-telemetry/1.0` | egress proxy / DNS logs (operator side) | — | ThreatDefence (source-code review at `6b15092d`) |

Every row is **read in source** by the detection-repository authors from the
Decepticon codebase, not observed in an intrusion.

## Published detections

### ThreatDefence/agentic-attack-detections

- **Publisher:** ThreatDefence (community). **URL:**
  `https://github.com/ThreatDefence/agentic-attack-detections`. **Read in
  full:** yes (README and `frameworks/decepticon/` folder).
- Covers Decepticon at commit `6b15092d` (2026-11-20, after release `v2.2.2`).
  States: "No vendor or CERT report of Decepticon in a real intrusion was found
  on November 26, 2026, so this folder is built from the source code alone"
  (**reported**, ThreatDefence, `frameworks/decepticon/README.md`).
- **Coverage:** 3 KQL hunts, 1 Sentinel analytics rule, 6 Sigma rules, 15
  Suricata rules, 6 YARA rules, Zeek intel file, 31 indicators.
- **Exposed consoles:** 3 hosts on port 3000, 1 seen in the seven days to
  2026-11-25; 4 services behind Basic authentication with a realm starting
  `Decepticon` (**reported**, ThreatDefence).

### d3c3p710n/agentic-offensive-framework-detections

- **Publisher:** d3c3p710n (community). **URL:**
  `https://github.com/d3c3p710n/agentic-offensive-framework-detections`.
  **Read in full:** yes (README and `frameworks/decepticon.md`).
- Covers Decepticon at commit `57e6788cc1` (2026-12-13). Lists 5 indicators and
  4 Splunk rules. Best lead: "client strings fixed in its code" (**reported**,
  d3c3p710n, `frameworks/decepticon.md`).

### Elastic detection-rules issue #7333

- **Publisher:** Elastic (community issue). **URL:**
  `https://github.com/elastic/detection-rules/issues/7333`. **Read in full:**
  yes.
- Proposes agentic-attack-framework source-IP correlation rules. Tags
  `Threat: Agentic Offensive Frameworks`. The page does not name Decepticon
  specifically.

### Velociraptor artifact exchange

- No artefact for Decepticon. The exchange holds `NemesIISExposure` for
  ARTEX/NemesIIS.

## CVE-2026-61732

- **Publisher:** NVD / GitLab Advisory Database. **Date:** 2026-09-24.
  **Advisory:** GHSA-g5f9-3xfg-p9mf. **Read in full:** no (NVD and GitHub
  advisory pages not fetched; detail from GitLab advisory database, OSV, and
  secondary aggregators).
- ChatML special-token injection: an attacker-controlled web page can inject
  ChatML special-token strings into the LLM context when the Decepticon
  agent crawls it, bypassing role boundaries and reaching arbitrary command
  execution in the Kali sandbox. CWE-74 (Injection). CVSS 10.0
  (AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H) is stated by multiple sources
  including VulDB and Vulert (**not confirmed** from primary NVD page, but
  consistent across GitLab advisory, OSV, Debian tracker and aggregators).
- Fix: upgrade `decepticon-core` to 1.1.17 or later (**not confirmed** from
  primary page; consistent across GitLab advisory and aggregators).

## Not confirmed

| Claim | Why |
| --- | --- |
| CISA advisory names exactly five frameworks and not Decepticon | `www.cisa.gov` returns "Access Denied"; detail from secondary coverage only |
| CVE-2026-61732 details (CVSS 10.0, fix in 1.1.17, CWE-74) | NVD and GHSA-g5f9-3xfg-p9mf not read in full; detail consistent across GitLab advisory, OSV, Debian tracker and secondary aggregators |
| arXiv 2612.11607 does not mention Decepticon | Paper not read (`arxiv.org` refused by the proxy) |
| Offsec Harness Index coverage of Decepticon | Host `offsecharnesses.ai` refused by the proxy |
| explainx.ai claim that Decepticon is tied to a CISA warning and criminal misuse | No primary source found; likely unreliable aggregator content |
| franksworld.com claim that "Decepticon and similar AI frameworks have been detected on the open internet" | No victim, date or primary source given |

## Sources

| Source | Publisher | Read in full |
| --- | --- | --- |
| `https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks` | CISA | no (Access Denied) |
| `https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold` | Google GTIG | yes |
| `https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex` | Elastic Security Labs | yes |
| `https://www.wiz.io/blog/agentic-attacks-artex-offensive-ai-frameworks` | Wiz Research | yes |
| `https://www.wiz.io/blog/agentic-offensive-frameworks-intent-ids-artex-cairn` | Wiz Research | yes |
| `https://www.huntress.com/blog/detecting-artex-intrusions` | Huntress | yes |
| `https://unit42.paloaltonetworks.com/cairn-framework-ai-autonomous-attacks/` | Unit 42 | yes |
| `https://unit42.paloaltonetworks.com/autonomous-ai-cyber-attack-campaign/` | Unit 42 | yes |
| `https://labs.cloudsecurityalliance.org/research/csa-whitepaper-agentic-adversary-autonomy-20260624-csa-style/` | Cloud Security Alliance | yes |
| `https://arxiv.org/pdf/2612.11607` | arXiv | no (`arxiv.org` refused by the proxy) |
| `https://github.com/ThreatDefence/agentic-attack-detections` | ThreatDefence | yes (README, `frameworks/decepticon/`) |
| `https://github.com/d3c3p710n/agentic-offensive-framework-detections` | d3c3p710n | yes (README, `frameworks/decepticon.md`) |
| `https://github.com/elastic/detection-rules/issues/7333` | Elastic (issue) | yes |
| `Velocidex/velociraptor-docs` at commit `ca9e95f`, `content/exchange/artifacts/` | Velociraptor artifact exchange | yes (grep) |
| `https://www.dragos.com/blog/ai-supply-chain-security-canary-tokens` | Dragos | yes |
| `https://thedfirreport.com` | The DFIR Report | yes (homepage; no Decepticon mention) |
| `https://www.sophos.com/en-us/blog/tag/artex` | Sophos | yes (tag page; no Decepticon mention) |
| `https://www.esentire.com/blog` | eSentire | yes (blog index; no Decepticon mention) |
| `https://www.rapid7.com/blog/` | Rapid7 | yes (blog index; no Decepticon mention) |
| `https://github.com/BitterSecurity/Decepticon` | BitterSecurity | yes (at commit `2436796`) |
