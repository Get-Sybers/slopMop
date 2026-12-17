# slopMop

<p align="center">
  <img src="docs/slopmop.png" alt="slopMop banner" width="85%">
</p>

<p align="center">
  <a href="docs/01-Command-Grammar.md">Command grammar</a> ·
  <a href="docs/02-Output-Schema.md">Output schema</a> ·
  <a href="docs/03-Architecture.md">Architecture</a> ·
  <a href="docs/04-Conformance.md">Conformance</a> ·
  <a href="docs/05-Build.md">Build</a> ·
  <a href="docs/artex/records.md">ARTEX records</a> ·
  <a href="AGENTS.md">Rules for contributors and agents</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

slopMop is a static-analysis tool that traces the chains AI-enabled attack campaigns leave
behind. Its purpose is to help the people who investigate these campaigns. It stitches the slop
together and flags the reportable evidence, along with where each piece came from: PII such as
usernames and email addresses, exposed and targeted credentials, staged and targeted data, and
changes made to the environment (persistence).

slopMop enriches these findings with the indicators of compromise (IOCs) that digital forensics
and incident response (DFIR) analysts have come to know and love, but only to tag and enrich
them. An IOC is never used as a lead. Instead, slopMop reverse-engineers the behaviour of the
campaign and gives the power back to the investigator to make the call.

In case there is any ambiguity: slopMop does not rely on AI to drive its analysis or its
findings, and it does not need an internet connection to run.

It reads the scripts an AI agent framework wrote during an intrusion, the outputs they produced
and the web-server logs of the hosts it reached. It reports what was done, in what order and to
what: a timeline, the MITRE ATT&CK and MITRE ATLAS tactics and techniques, the exposed
credentials and hosts, the impact and the remediation. Every statement names the file and the
line that shows it. It is one command, `slopmop -inputdir <folder> report`, run over a folder, a
disk image or a UAC collection, and it never executes anything it reads.

## Why slopMop

IYKYK, if you're here, you know the volume of data to analyse is enormous. You probably also know
the range and scope these campaigns touch. If you don't, don't worry you can find collated and
derived research [here](https://github.com/Get-Sybers/slopMop/tree/main/docs/research).

## Offered outputs

| Question | Where the report answers it |
| --- | --- |
| What did the agent do, and in what order? | `timeline`: one block for each intent of the agent's plan, or for each period of files that show the same tactics, at the times the files and the requests of a log give |
| What kind of intrusion is it? | `tactics`: each tactic the evidence shows, most severe first, with its MITRE ATT&CK and MITRE ATLAS identifiers and the files that show it |
| What did each step do, and with what? | `findings`: each activity with the lines that show it, each known tool, and each code a request had a server compile |
| Who and what was it aimed at? | `targeted`: the IP addresses, hostnames and email addresses the scripts name outright, and whether the agent knew each beforehand or found it during the run |
| What did it take? | `exposure`: the passwords, tokens, keys and accounts the files hold, whose each is, what it is used against, and whether an output collected it or a script brought it |
| What does it mean, and what should be done about it? | `impact`, `remediation` and `mitigation`: each with the files, the lines and the accounts it rests on |

Every run prints the report and saves it as one HTML page, as Markdown and as plain text. What
the report rests on is saved beside it as CSV and JSON: the files, the timeline, the intents, the
findings, what was targeted and what was exposed. The [output schema](docs/02-Output-Schema.md)
sets out each file and each column.

## Currently traced

| Evidence | How it is read |
| --- | --- |
| Scripts | bash, PowerShell, Python and batch. A command that launches another is followed four levels deep: `cmd /c`, `powershell -Command`, `sh -c`, `ssh`, `docker exec`. |
| Outputs | plain text, JSON and JSON Lines, XML and HTML. Where an output is a record of processes, of Sysmon, Defender, Falco, auditd or `strace`, the commands it records are read as the commands of a script are. |
| Encoded payloads | the argument of `-EncodedCommand` and Base64 handed to `FromBase64String`, `b64decode`, `base64 -d` or `atob`, decoded two layers deep. Nothing is run. |
| Web-server logs | the W3C extended format of IIS, the error log of HTTP.sys and the common and combined formats of Apache httpd and nginx, by their requests. Each request is dated by its own entry and tied to the file among the evidence it asks for. |
| Binaries | never run and never disassembled: read for the addresses that sign a known tool, such as mimikatz, Impacket or NetExec, and for the path a compiled page keeps. |
| Disk images | E01, raw, VMDK, VHDX, VHD, QCOW2, VDI, DMG and sparse images, and the archive of a UAC collection, with NTFS, ext2 to ext4, XFS, vfat, APFS and HFS+ in their partitions, LVM2 volume groups and APFS containers. They are read through [gomount](https://github.com/Get-Sybers/gomount), read-only and without mounting anything. |

## AI harnesses and campaigns covered

| Covered | What slopmop reads of it |
| --- | --- |
| ARTEX | the scripts its workers wrote and the outputs they produced, by intent |
| Cairn | what a worker left on a host it reached, and the access log of that host's web server |
| NemesIIS (CVE-2026-142748) | the IIS log, the error log of HTTP.sys and what a compilation left under `Temporary ASP.NET Files` |

A framework such as Cairn runs on the attacker's own machines, which an investigator never
holds. Of such a run the folder holds what a worker left on a host it reached, a web shell, a
start-up file of Python, a line of a crontab, and the access log of that host's web server.
slopmop reads that log by its requests, dates what they show by the time the log gives each, and
ties a request to the file among the evidence it asks for, with the variables it sets that the
file reads.

A campaign that exploits CVE-2026-142748 (NemesIIS) has an IIS server compile code that a request
carries in its path. Of such a campaign the folder holds the IIS log and what the compilation
left under `Temporary ASP.NET Files`. slopmop reads the code of each request and the commands it
starts, lists each code once with the requests that carry it, and ties it to the generated
source, the preservation file and the assembly that hold the same code, and to the file a
command wrote and the request that read it back. It reads the error log of HTTP.sys, `HTTPERR`,
too: a request HTTP.sys refused before the server read it is listed as an attempt whose code
started nothing.

## Quick start

Take the Windows binary from a [release](https://github.com/Get-Sybers/slopMop/releases), or
[build it](docs/05-Build.md).

A folder inside a disk image or a UAC collection:

```sh
slopmop -m <image> -inputdir <folder> report -start <time> -outdir <folder>
```

A folder on the machine you are at:

```sh
slopmop -inputdir <folder> report -start <time> -outdir <folder>
```

| Option | What you give it |
| --- | --- |
| `-m` | the disk image, or the archive of a UAC collection. It is opened read-only and nothing is mounted, so you need no privilege. |
| `-inputdir` | the folder to read, with everything below it. With `-m` it is a folder in the image, such as `/Users/*/Downloads`. |
| `-start` | a day, `2026-10-22`, or a day and a time, `2026-10-22T09:30`, in UTC unless it names a zone. Only the files and the log entries of that time or later are read. |
| `-outdir` | the folder the report is saved to. It is never inside the folder that is read. |

```text
$ slopmop -inputdir case42/ai_workdir report -start 2025-03-02T09:10 -outdir reports/case42
slopmop report   case42/ai_workdir
[x] HIGH - 4 impacts: 2 high, 2 low
[x] high   [!] medium   [i] low

Summary
  files       10  3 scripts, 6 outputs
  left out    6   before 2025-03-02T09:10:00Z
  indicators  10  1 Base64Blob, 2 Domain, 1 EncodedCommand, 1 GUID, 2 IPv4, 3 SHA1
  activities  1
  tactics     4
  tools       0
  targeted    4   Hostnames 2, IP addresses 2
  exposed     3   Tenants 1, IP addresses 2

Tactics   (tactic, identifiers, files)
  [x] CredentialAccess  TA0006, AML.TA0013  20250302_092200_step05_export.ps1
  [x] LateralMovement   TA0008, AML.TA0015  20250302_091500_step04_certs.ps1
  ...

-> saved to reports/case42: report.txt, report.md, report.html, files.csv, trace.json, intents.csv, findings.csv, findings.json, targeted.json, exposure.csv, report.json
```

A password, a hash, a token and a key are written as they stand in the evidence, so keep the
output folder as you keep the evidence.

`--help` works at every point of a command line and says what can follow it. The
[command grammar](docs/01-Command-Grammar.md) sets out every option, among them `-stop`,
`-intelfile` and the sections to name after `report`.

## Layout

| Path | Holds |
| --- | --- |
| `cmd/slopmop/` | the command: wiring and exit codes |
| `internal/` | the packages, each described in the [architecture](docs/03-Architecture.md) |
| `scripts/` | the structural lint, the pinned-linter build, the upgrade, the MITRE catalogue builder and the builders of the image fixtures and of the fixture `nemesiis` |
| `docs/` | command grammar, output schema, architecture, conformance, build |

## Licence

Licence: MIT. The text is in [LICENSE](LICENSE).

`internal/mitre/catalogue.json` is derived from MITRE ATT&CK and MITRE ATLAS. Their licences are
beside it, in `LICENSE-ATTACK.txt` and `LICENSE-ATLAS.txt`.

The binary links [gomount](https://github.com/Get-Sybers/gomount), which is under the MIT licence,
and what gomount reads an image with, among it go-ntfs and go-ewf of Velocidex, which are under the
Apache License 2.0. gomount holds code of other projects, whose licences are in its
`THIRD_PARTY_NOTICES.md`. `go.mod` lists each module.
