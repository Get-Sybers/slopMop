# Cairn: additional publisher reports

Reports from Google Threat Intelligence Group (GTIG), Mandiant, Google Cloud Security,
and Huntress on Cairn (`https://github.com/oritera/Cairn`) in the wild. Read from the
publisher pages listed in the sources table. `trace-back.md` is the document to open
first. The DFIR Report and Mandiant (at `www.mandiant.com`) have published no report
naming Cairn as of 2026-12-16.


## 1. GTIG: "AI Threat Tracker: Agentic Threat Activity Crosses a Significant Threshold"

**Publisher:** Google Threat Intelligence Group (GTIG) and Mandiant.
**Date:** 2026-11-16.
**URL:** `https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold`
**Standing:** reported (GTIG; read in full).

The existing `incidents.md` section 8 covers the GTIG "ARTEX and Friends" post of
2026-10-30, which names Cairn as observed in incident response engagements but
publishes no Cairn-specific victim details, indicators or attack chains. The AI
Threat Tracker post from 2026-11-16 adds two pieces of Cairn-specific information:

1. **OODA-loop description:** GTIG describes Cairn as "an open source, multi-agent
   pentesting framework that implements an OODA (Observe, Orient, Decide, Act) loop
   where specialized agents collaborate via a shared 'blackboard' to autonomously
   navigate from an initial parameter (e.g., a target IP address) toward an operational
   objective" (reported, GTIG).

2. **US aerospace sector:** "GTIG observed CAIRN used in intrusion activity against
   targets including in the aerospace sector in the US" (reported, GTIG). No victim
   names, indicators, commands, timestamps or attack chain detail are published.

3. **Independent observation:** GTIG states it has "independently observed" CAIRN
   deployed in the wild, alongside ARTEX and PentAGI, and has seen experimentation
   with CyberStrikeAI and HexStrike AI (reported, GTIG).

No indicators, file hashes, commands, staging folders, or log-source detail for Cairn
are published in this post.

---

## 2. Google Cloud Security: machine-speed account takeover guidance

**Publisher:** Chris Betz, CISO, Google Cloud.
**Date:** 2026-12-12.
**URL:** `https://cloud.google.com/blog/products/identity-security/practical-steps-to-harden-your-cloud-against-machine-speed-account-takeover`
**Standing:** reported (Google Cloud; read in full).

Names CAIRN alongside ARTEX and Hexstrike as autonomous, agentic offensive frameworks
that are "compressing reconnaissance, exploitation, and credential harvesting from days
into minutes" (reported, Google Cloud). No Cairn-specific detail beyond the name.

---

## 3. Huntress: ARTEX intrusions post

**Publisher:** Huntress.
**Date:** 2026-12-07.
**URL:** `https://www.huntress.com/blog/detecting-artex-intrusions`
**Standing:** reported (Huntress; read in full).

Huntress names Cairn alongside ARTEX, PentAGI, HexStrike and CyberStrike AI as
agentic offensive frameworks that CISA has flagged (reported, Huntress, citing CISA).
Huntress notes that intent IDs are sequence numbers that agentic offensive frameworks
"like ARTEX and Cairn" assign to individual attack sub-goals (reported, Huntress).
No Cairn-specific incidents, indicators or commands are published by Huntress.

The full Huntress report on ARTEX behavioural indicators is recorded in
`docs/research/artex/additional-reports.md` section 1.

---

## 4. The DFIR Report

**Publisher:** The DFIR Report.
**Standing:** no Cairn report published.

As of 2026-12-16, The DFIR Report has published no case study naming Cairn. The front
page, article listing, and a targeted search confirm this. The DFIR Report's "Bissa
Scanner Exposed" (2026-04-22) covers an AI-assisted exploitation operation using Claude
Code and OpenClaw; that is a different framework and does not name Cairn (reported,
The DFIR Report; read in full).

---

## 5. Mandiant (www.mandiant.com)

**Publisher:** Mandiant.
**Standing:** no standalone Cairn report on `www.mandiant.com`.

Mandiant's Cairn-related content is published under the GTIG umbrella on
`cloud.google.com/blog/topics/threat-intelligence/`, covered in sections 1 and 2
above and in `incidents.md` section 8. A search of `www.mandiant.com` returned no
page on ARTEX, Cairn or NemesIIS. The Mandiant Cyber Defense Summit 2026 session
catalogue lists a session "Orchestrating Resilience in the Age of Agentic Threats"
but publishes no Cairn-specific detail (not confirmed from primary; from search
summary).

---

## 6. What slopMop reads now and what it holds nothing for

No new artefacts, indicators or commands for Cairn are introduced by these publishers
beyond what is already assessed in `framework.md` and `incidents.md`. The GTIG OODA-loop
characterisation and the US aerospace targeting statement are strategic-level claims with
no host-side artefact detail.

The coverage gaps identified in `framework.md` section 5 and `incidents.md` remain
unchanged by these additional sources:

- `activities.json` holds no pattern for Cairn's vocabulary (`origin`, `goal`, `fact`,
  `intent`, `hint`, `bootstrap`, `reason`, `explore`, `conclude`, `complete`,
  `graph_yaml`, `accepted`) (read in source, `internal/activity/activities.json`).
- `tools.json` does not name dalfox, katana, cloudfox, bloodyad, pwncat,
  jdwp-shellifier, ysoserial, jwt_tool, dirsearch or gitleaks (read in source,
  `internal/tooling/tools.json`).
- `indicators.json` holds no pattern for Cairn container names (`cairn-dispatch-*`),
  graph snapshot paths (`/tmp/cairn-prompts/`), or the Codex provider name `"cairn"`
  (read in source, `internal/indicator/indicators.json`).


## Not confirmed

| Claim | Reason |
|---|---|
| GTIG observed CAIRN used against US aerospace targets | GTIG states this; no IOCs, timestamps, victim names or attack chain detail published |
| PRC-nexus group developing custom framework | GTIG reports evidence; not specifically tied to Cairn |
| Mandiant Cyber Defense Summit session on agentic threats | From search summary; session catalogue not read in full |


## Sources

| # | Publisher | Date | URL | Read in full |
|---|---|---|---|---|
| 1 | GTIG / Mandiant | 2026-11-16 | `https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold` | Yes |
| 2 | Google Cloud (Chris Betz) | 2026-12-12 | `https://cloud.google.com/blog/products/identity-security/practical-steps-to-harden-your-cloud-against-machine-speed-account-takeover` | Yes |
| 3 | Huntress | 2026-12-07 | `https://www.huntress.com/blog/detecting-artex-intrusions` | Yes |
| 4 | The DFIR Report | — | Front page at `https://thedfirreport.com/` | Yes (checked 2026-12-16; no Cairn report listed) |
| 5 | The DFIR Report | 2026-04-22 | `https://thedfirreport.com/2026/04/22/bissa-scanner-exposed-ai-assisted-mass-exploitation-and-credential-harvesting/` | Yes (no Cairn content) |
