# Security policy

## Supported versions

| Version | Supported |
| :--- | :--- |
| The latest release and `main` | Best effort |
| Any earlier release | No. A fix lands on `main` and ships in the next release |

## Reporting a vulnerability

Open a [private security advisory](https://github.com/Get-Sybers/slopMop/security/advisories/new),
not a public issue. slopMop is a personal project, and an answer can take a while.

## Handling evidence

Evidence is attacker-controlled text. slopMop never executes it, never writes to it, and escapes
it before it reaches a terminal. Work on a copy all the same, and compare its hashes before and
after a run.
