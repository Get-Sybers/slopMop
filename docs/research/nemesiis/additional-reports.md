# NemesIIS: additional publisher reports

Reports from Huntress, Google Threat Intelligence Group (GTIG), Mandiant, and Google
Cloud Security on NemesIIS. The existing `campaign.md` already records the Huntress
NemesIIS exploitation post in full (section 3.8 for Microsoft, 1 for timeline, etc.)
and the Sophos, eSentire, Infrawatch, CSA, Bitdefender, Vectra, Picus, Rapid7, Arctic
Wolf and Elastic reports. This document adds only content from these four publishers
that `campaign.md` does not already hold.


## 1. Huntress: "ARTEX Intrusions: Noisy Signs Defenders Can Spot"

**Publisher:** Huntress.
**Date:** 2026-12-07.
**URL:** `https://www.huntress.com/blog/detecting-artex-intrusions`
**Standing:** reported (Huntress; read in full).

This post is primarily about ARTEX behavioural indicators (recorded in full in
`/home/user/slopMop/docs/research/artex/additional-reports.md` section 1). It
does not describe NemesIIS exploitation specifically, but several of its incidents
occurred during the NemesIIS campaign window (November–December 2026) and the
behavioural markers it documents (leaked intent IDs, `zz` prefixes, `artx` file
names, Chinese command labels) apply to ARTEX-driven post-exploitation on any
host, including those compromised through NemesIIS.

No new NemesIIS-specific artefacts beyond what `campaign.md` records.

---

## 2. Huntress: "AI, Scripts, Operator — Inside the ConnectWise Attack"

**Publisher:** Huntress.
**Date:** 2026-10-26.
**URL:** `https://www.huntress.com/blog/connectwise-attack-ai`
**Standing:** reported (Huntress; read in full).

This post covers the Storm-0940 / ConnectWise supply-chain compromise, which predates
NemesIIS (October 2026). It does not describe NemesIIS exploitation. Recorded in
`/home/user/slopMop/docs/research/artex/additional-reports.md` section 2.

---

## 3. GTIG / Mandiant

Neither the GTIG "ARTEX and Friends" post (2026-10-30, already in `campaign.md`
sources) nor the GTIG AI Threat Tracker post (2026-11-16) mentions NemesIIS or
CVE-2026-142748. These posts predate the NemesIIS disclosure (2026-12-08). No
Mandiant or GTIG post on NemesIIS was found as of 2026-12-16.

---

## 4. Google Cloud Security

The Google Cloud CISO Perspectives post on machine-speed account takeover
(2026-12-12) names ARTEX, Hexstrike and CAIRN but does not mention NemesIIS or
CVE-2026-142748 (reported, Google Cloud; read in full). The Threat Horizons report
and other Cloud CISO posts checked do not name NemesIIS.

---

## 5. The DFIR Report

As of 2026-12-16, The DFIR Report has published no case study on NemesIIS. The
front page and article listing confirm this. No NemesIIS, CVE-2026-142748 or IIS
exploitation report appears in the listing (reported, The DFIR Report front page;
read in full).

---

## 6. Summary

None of the four publishers assigned (The DFIR Report, Mandiant, Google Cloud
Security, Huntress) have published NemesIIS-specific reports beyond what `campaign.md`
already records from Huntress's NemesIIS exploitation post
(`https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet`). GTIG and Mandiant
have not published on NemesIIS. The DFIR Report has not published on NemesIIS. The
ARTEX behavioural indicators from Huntress's December 7 post (the `zz` prefix, leaked
intent IDs, `artx` file names, Chinese labels, nonsensical echo commands) are relevant
to identifying ARTEX-driven post-exploitation on NemesIIS-compromised hosts, and are
recorded in full in the ARTEX `additional-reports.md`.


## Not confirmed

No claim in this file rests on a source that was not read.


## Sources

| # | Publisher | Date | URL | Read in full |
|---|---|---|---|---|
| 1 | Huntress | 2026-12-07 | `https://www.huntress.com/blog/detecting-artex-intrusions` | Yes (no NemesIIS-specific content) |
| 2 | Huntress | 2026-10-26 | `https://www.huntress.com/blog/connectwise-attack-ai` | Yes (pre-NemesIIS; ConnectWise only) |
| 3 | GTIG / Mandiant | 2026-11-16 | `https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold` | Yes (no NemesIIS content) |
| 4 | Google Cloud (Chris Betz) | 2026-12-12 | `https://cloud.google.com/blog/products/identity-security/practical-steps-to-harden-your-cloud-against-machine-speed-account-takeover` | Yes (no NemesIIS content) |
| 5 | The DFIR Report | — | Front page at `https://thedfirreport.com/` | Yes (checked 2026-12-16; no NemesIIS report listed) |
