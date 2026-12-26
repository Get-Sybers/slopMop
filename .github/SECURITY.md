# Security policy

## Supported versions

| Version | Supported |
| :--- | :--- |
| The latest release and `main` | Best effort |
| Any earlier release | No. A fix lands on `main` and ships in the next release |

## Reporting a vulnerability

Open a [private security advisory](https://github.com/Get-Sybers/slopMop/security/advisories/new),
not a public issue. You get a first answer within 14 days. A repair can take longer: this is a
personal project, not a maintained product. Once the repair is released, the
vulnerability is disclosed in a security advisory.

## Handling evidence

Evidence is attacker-controlled text. slopMop never executes it, never writes to it, and escapes
it before it reaches a terminal. Work on a copy all the same, and compare its hashes before and
after a run.
