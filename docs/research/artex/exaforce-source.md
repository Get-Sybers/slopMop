# Exaforce teardown: source record

The record of one published page that the ARTEX research rests on. `trace-back.md`
is the document to open first. The page is Exaforce's and
carries the notice "© 2026 Exaforce Inc. All Rights Reserved", so its text is not kept in this
repository: this file says where it is and how to tell that a copy is the one that was read.
`exaforce.md` in this folder holds what the page reports.

| | |
| --- | --- |
| Publisher | Exaforce |
| Title | Inside ARTEX: a technical teardown of an AI pentest tool |
| Address | <https://www.exaforce.com/blogs/inside-artex-technical-teardown> |
| Detection guide | the same address with the anchor `#detection-guide` |
| Retrieved | 2026-12-16 |
| SHA-256 of the page as retrieved | `8ac1aef1cd660b92cb4ea80ba7c586feda8e781937a5504300713243bea5f972` |
| Size of the page as retrieved | 303,219 bytes |
| What the page read | `BaaRai/ARTEX` at commit `8e6acb0`, branch `main`, cloned on 19 November 2026 |

The hash is of the HTML the address returned, with a user agent of `Mozilla/5.0`. A page that is
served again with other markup around the same article has another hash.

## Sections of the page

| Section | Holds |
| --- | --- |
| Intro | the release of ARTEX, its forks, and the fork and commit the page reads |
| How does ARTEX work? | the planner loop, the workers, intents and the write-back, with a flow figure |
| ARTEX high-level architecture | the services of the Compose file and the parts of the console |
| Detection guide: Tools used | the images of the `Dockerfile` and each tool it installs at a pinned version with its checksum |
| Detection guide: Skills of the craftsman | the skills, with `api-recon`, `api-security` and `bbot-recon` at length |
| Detection guide: Techniques mapped to MITRE ATT&CK | reconnaissance, initial access, credential access, execution, defence evasion, collection, command and control |
| Detection guide: Detecting known indicators | the indicators of compromise, and how to analyse a host that ran ARTEX |
| Conclusion | the summary |
| Frequently asked questions | what ARTEX is, whether a signature finds it, what it leaves on its own host, which techniques it covers |
| References | the FBI notice FLASH-20261113-001, a press report, Exaforce's own case, and the ATT&CK techniques |
