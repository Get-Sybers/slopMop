# Cairn: additional publisher reports

What Google Threat Intelligence Group, Google Cloud and Huntress say of Cairn
(`https://github.com/oritera/Cairn`) beyond the reports of `incidents.md`, and the places that print
nothing on it. Read in full from each publisher's page, retrieved on 2026-12-16 and listed under
Sources. None prints a value from a Cairn victim. `trace-back.md` is the document to open first.

## 1. GTIG: "GTIG AI Threat Tracker: Agentic Threat Activity Crosses a Significant Threshold"

**Publisher:** Google Threat Intelligence Group.
**Date:** 2026-11-16.
**URL:** `https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold`
**Standing:** reported (GTIG; read in full, without Figure 1).

`incidents.md` section 8 holds GTIG's post of 2026-10-30. This post says of Cairn:

1. **What it is:** "CAIRN: an open source, multi-agent pentesting framework that implements an
   OODA (Observe, Orient, Decide, Act) loop where specialized agents collaborate via a shared
   "blackboard" to autonomously navigate from an initial parameter (e.g., a target IP address)
   toward an operational objective."
2. **Where:** "GTIG observed CAIRN used in intrusion activity against targets including in the
   aerospace sector in the US." No victim, indicator, command, time or chain is printed.
3. **In the wild:** "GTIG has independently observed open source tools CAIRN and PentAGI deployed in
   the wild, and has seen experimentation with CyberStrikeAI and HexStrike AI."

## 2. Google Cloud: machine-speed account takeover

**Publisher:** Google Cloud (Chris Betz, CISO).
**Date:** 2026-12-12.
**URL:** `https://cloud.google.com/blog/products/identity-security/practical-steps-to-harden-your-cloud-against-machine-speed-account-takeover`
**Standing:** reported (Google Cloud; read in full).

"Autonomous, agentic offensive frameworks such as ARTEX, Hexstrike, and CAIRN are compressing
reconnaissance, exploitation, and credential harvesting from days into minutes." It adds that GTIG
and Mandiant "have tracked threat actors adopting" them. Nothing more of Cairn.

## 3. Huntress: ARTEX intrusions

**Publisher:** Huntress.
**Date:** 2026-12-07.
**URL:** `https://www.huntress.com/blog/detecting-artex-intrusions`
**Standing:** reported (Huntress; read in full).

Huntress names Cairn among frameworks "that threat actors have abused", after CISA. It states that
intent IDs "are sequence numbers that agentic offensive frameworks (like ARTEX and Cairn) assign to
individual attack sub-goals", and that "the model can accidentally reuse it in artifacts it creates,
such as filenames, account names, or cloud-resource labels". The example it gives, `i34211`, is from
an incident it assesses as likely ARTEX. It prints no Cairn incident, indicator or command.
`docs/research/artex/additional-reports.md` section 1 holds the rest of the report.

## 4. The DFIR Report

**Standing:** no Cairn report. The front page retrieved on 2026-12-16 does not name Cairn. "Bissa
Scanner Exposed" (2026-04-22) covers an operation that used Claude Code and OpenClaw as
"an operator-side harness" and does not name Cairn (read in full).

## 5. Mandiant

Mandiant's writing on agentic frameworks appears under GTIG on
`cloud.google.com/blog/topics/threat-intelligence/` (section 1 and `incidents.md` section 8). No
page of `www.mandiant.com` on Cairn was found; a session of the Mandiant Cyber Defense Summit 2026,
"Orchestrating Resilience in the Age of Agentic Threats", is known only from a search summary and is
not confirmed.

## 6. What slopMop reads now and what it holds nothing for

These pages add no artefact, indicator or command for Cairn beyond `framework.md` and
`incidents.md`. GTIG's description and its US aerospace targeting carry no value from a victim.
Huntress's account of intent identifiers in file names and account names matches Wiz's, which
`trace-back.md` section 2.1.1 holds.

- Cairn's vocabulary (`origin`, `goal`, `fact`, `intent`, `hint`, `bootstrap`, `reason`, `explore`,
  `conclude`, `complete`, `graph_yaml`, `accepted`), its container names and its snapshot folder
  stand only on the operator's host, which slopMop does not read by its design (`AGENTS.md`, rule 6).
- `internal/tooling/tools.json` does not name dalfox, katana, cloudfox, bloodyad, pwncat,
  jdwp-shellifier, ysoserial, jwt_tool, dirsearch or gitleaks.

## Not confirmed

| Claim | Why |
|---|---|
| A Mandiant Cyber Defense Summit 2026 session on agentic threats | From a search summary; the catalogue was not read |
| Any victim, indicator or chain behind GTIG's US aerospace statement | GTIG prints none |

## Sources

| # | Publisher | Date | Address | Record | Read |
|---|---|---|---|---|---|
| 1 | GTIG | 2026-11-16 | `https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold` | retrieved 2026-12-16; SHA-256 `326126261d2b216656ee7ad7ecbcca27e6389bf8db2ea97ee84179c2bd081000` | in full, without Figure 1 |
| 2 | Google Cloud (Chris Betz) | 2026-12-12 | `https://cloud.google.com/blog/products/identity-security/practical-steps-to-harden-your-cloud-against-machine-speed-account-takeover` | retrieved 2026-12-16; SHA-256 `43a274b160c83976e53c4b14226a55be5dc5fb3eeb5227939a024ad6de1b8980` | in full |
| 3 | Huntress | 2026-12-07 | `https://www.huntress.com/blog/detecting-artex-intrusions` | retrieved 2026-12-16; SHA-256 `06086e6efd89fb54b68fa8e2d0dd163da6dc1da1f41cca887d3cba225297b28e` | in full |
| 4 | The DFIR Report | — | `https://thedfirreport.com/` | retrieved 2026-12-16; SHA-256 `10575090365826a22c18ed7b412c8d5bbece504b425697ff1f2bc4f7048887ac` | the front page |
| 5 | The DFIR Report | 2026-04-22 | `https://thedfirreport.com/2026/04/22/bissa-scanner-exposed-ai-assisted-mass-exploitation-and-credential-harvesting/` | retrieved 2026-12-16; SHA-256 `7bcc5be14c4272fe7612a19fd64c5aec40a71669be376a922b4d1ebd80dd3096` | in full |
| 6 | `internal/tooling/tools.json` of this repository | | | the commit of this document | the entries named |
