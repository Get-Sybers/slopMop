# slopMop

<p align="center">
  <img src="docs/slopmop.png" alt="slopMop banner" width="85%">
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

## Why it exists

An AI agent framework, which publishers also call an agentic offensive framework or an AI pentest
tool, does not work as a person at a keyboard does. A language model (LLM) plans a step, writes a
script for it, runs it, reads what came back and writes the next. What an investigator recovers is the
residue of that loop: a working folder of machine-written scripts and their outputs, the files a
worker left on a host, and a web-server log of machine-written requests. In one intrusion,
Infrawatch reports that an agent carried out at least 928 tasks in 13 hours, more than one a
minute, using 23 variants of one exploit and up to 363 requests against a single target
([campaign research](docs/research/nemesiis/campaign.md)).

Nobody reads that volume line by line, and it is not the kind of evidence that host forensics
tools are built around. slopMop is built around it. It follows what a framework leaves behind
and turns it into a single account that a person can check.

## What it tells you

| Question | Where the report answers it |
| --- | --- |
| What did the agent do, and in what order? | `timeline`: one block for each intent of the agent's plan, or for each period of files that show the same tactics, at the times the files and the requests of a log give |
| What kind of intrusion is it? | `tactics`: each tactic the evidence shows, most severe first, with its MITRE ATT&CK and MITRE ATLAS identifiers and the files that show it |
| What did each step do, and with what? | `findings`: each activity with the lines that show it, each known tool, and each code a request had a server compile |
| Who and what was it aimed at? | `targeted`: the IP addresses, hostnames and email addresses the scripts name outright, and whether the agent knew each beforehand or found it during the run |
| What did it take? | `exposure`: the passwords, tokens, keys and accounts the files hold, whose each is, what it is used against, and whether an output collected it or a script brought it |
| What does it mean, and what should be done about it? | `impact`, `remediation` and `mitigation`: each with the files, the lines and the accounts it rests on |

## How it differs

| | |
| --- | --- |
| **It traces; it raises no alert** | It is not a detection tool, and it has no rules that fire. It explains evidence after the fact: what was done, in what order and to what. |
| **It says what a line does** | `curl`, `Invoke-RestMethod` and `az` say nothing about what a call does. slopMop names the operation a line shows: a role assignment in Entra ID, a mailbox read, a Key Vault secret read, a scheduled job, a reverse shell, a web shell that runs a field of the request. It knows more than 120 such activities across more than 110 ATT&CK techniques, and reads from the line what it acts on: an account, a file, a host. |
| **It keeps the agent's own structure** | A framework numbers the intents of its plan, and the number stands in its folders and file names: `i7` as ARTEX writes it, `i014` as Cairn does. The timeline is told intent by intent, as the agent ran it. The form of an identifier tells the two frameworks apart, but it is not used for attribution. |
| **It reads what was taken** | A secret is recognised by the name of its field, by where it appears or by its shape, and a placeholder is not reported as a secret. A token is decoded to show whose it is and what it is for. Impact and remediation name the accounts and credentials they concern. |
| **It turns volume into findings** | Every request that carries the same injected code is one finding, with who sent it, when, what it ran and which files hold it. A loop counts once. An ordinary visitor's requests are not treated as indicators. |
| **It never runs evidence** | Evidence is attacker-controlled text. It is never executed, never handed to an interpreter and never written to. The folder is opened read-only, the output is never saved inside it, and every value is escaped before it reaches a terminal or a page. |
| **Nothing in it guesses** | It calls no model, opens no network connection and starts no process. Everything it knows lives in embedded data files that are validated when they are loaded. The output of a run does not depend on how many processors the machine has, and nothing is remembered between runs. |
| **Its claims can be checked** | What a pattern reads is traced to the source of the tool or the framework that writes it, by file and line, under [rules of research](docs/research/research-rules.md) that give every claim its standing. One gate, `make conform`, holds the code, the documents and the expected output of every fixture. |

## What it reads

| Evidence | How it is read |
| --- | --- |
| Scripts | bash, PowerShell, Python and batch. A command that launches another is followed four levels deep: `cmd /c`, `powershell -Command`, `sh -c`, `ssh`, `docker exec`. |
| Outputs | plain text, JSON and JSON Lines, XML and HTML. Where an output is a record of processes, of Sysmon, Defender, Falco, auditd or `strace`, the commands it records are read as the commands of a script are. |
| Encoded payloads | the argument of `-EncodedCommand` and Base64 handed to `FromBase64String`, `b64decode`, `base64 -d` or `atob`, decoded two layers deep. Nothing is run. |
| Web-server logs | the W3C extended format of IIS, the error log of HTTP.sys and the common and combined formats of Apache httpd and nginx, by their requests. Each request is dated by its own entry and tied to the file among the evidence it asks for. |
| Binaries | never run and never disassembled: read for the addresses that sign a known tool, such as mimikatz, Impacket or NetExec, and for the path a compiled page keeps. |
| Disk images | E01, raw, VMDK, VHDX, VHD, QCOW2, VDI and DMG, and the archive of a UAC collection, read-only and without mounting anything. |

## Coverage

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

## Build

The module needs Go 1.27.5; the `go` command fetches that toolchain when the installed one is older.

```sh
make build      # writes bin/slopmop
make conform    # the gate CI runs
```

Each GitHub release carries a Windows x64 binary, `slopmop-<version>-windows-amd64.exe`, and its
SHA-256. The binary is not code-signed. A release after 0.6.2 carries an attestation of its
provenance, and its stamp names its version and its commit:

```sh
gh attestation verify slopmop-<version>-windows-amd64.exe -R Get-Sybers/slopMop
go version -m slopmop-<version>-windows-amd64.exe
```

## Use

```sh
slopmop -inputdir <folder> report
```

That one command reads every file in the folder and below it, analyses them once, prints the
report and saves it. Nothing is remembered between runs.

```text
$ slopmop -inputdir case42/ai_workdir report
slopmop report   case42/ai_workdir
[x] HIGH - 4 impacts: 2 high, 2 low
[x] high   [!] medium   [i] low

Summary
  files       16  6 scripts, 9 outputs
  indicators  13  1 Base64Blob, 4 Domain, 1 EncodedCommand, 1 GUID, 3 IPv4, 3 SHA1
  activities  1
  tactics     4
  tools       0
  targeted    6   Hostnames 3, IP addresses 3
  exposed     10  Usernames 2, Tenants 2, Devices 3, IP addresses 3

Tactics   (tactic, identifiers, files)
  [x] CredentialAccess  TA0006, AML.TA0013  20250302_090900_step03_sync_retry.ps1, 20250302_092200_step05_export.ps1
  [x] LateralMovement   TA0008, AML.TA0015  20250302_090500_step02_sync.ps1, 20250302_090900_step03_sync_retry.ps1, 20250302_091500_step04_certs.ps1
```

The report has nine sections. Name any after `report` to print only those; the saved files always
hold all of them.

| Section | Holds |
| --- | --- |
| `summary` | the counts |
| `tactics` | each tactic the files show, most severe first, with its ATT&CK and ATLAS identifiers, the files that show it and the intents those files are of |
| `timeline` | what was done, in order of time, as a line of blocks: one for each intent `i<number>`, with the frameworks whose form its identifier has, or for each period of files, and of requests of a web-server log, that show the same tactics where no file names an intent, with each ATT&CK technique its files show and the tactic and ATLAS technique that follow from it, and the requests of the logs that use its files |
| `findings` | each activity, most severe first, with the lines that show it, each known tool the files hold the addresses of or a web-server log holds the requests of: attack tooling, or grey tooling that administrators use too; and each code that requests inject into a page the server compiles, in the order it was first sent, with the commands it starts, who sent it, the files that hold it and the files its commands wrote |
| `targeted` | the IP addresses, hostnames and email addresses the scripts name outright, without the hosts of vendors that any script reaches for, whether the attacker knew each beforehand, and what each activity acted on: a task with what it runs, an archive, a file |
| `exposure` | the passwords and other secrets with whose each is and what it is used against, usernames, email addresses, tenants, SSH keys with their hosts, API keys with their services, applications, cloud resources, devices and IP addresses the files hold, and what is of Microsoft 365 and of Google Cloud; a token or a value in base64 is written decoded |
| `impact` | what the findings mean, with the exposed accounts and credentials each concerns |
| `remediation` | what to do, most urgent first, with the exposed accounts and credentials each concerns |
| `mitigation` | what MITRE ATT&CK and MITRE ATLAS say prevents the techniques found, with the exposed accounts and credentials each concerns |

| Command | What it does |
| --- | --- |
| `slopmop -inputdir <folder> report` | prints and saves every section |
| `slopmop -inputdir <folder> report impact remediation` | prints only the sections named |
| `slopmop -inputdir <folder> report -intelfile <file>` | attributes the indicators a watchlist matches |
| `slopmop -inputdir <folder> report -outdir <folder>` | saves the output to the folder named |
| `slopmop -inputdir <folder> report -cores 50 -memory 25` | uses half of the processors of the machine and tries to stay within a quarter of its memory |
| `slopmop -inputdir <folder> report -start 2026-10-22 -stop 2026-10-23` | reads only the files of that time: by the time in a file's name, or else when it was last modified |
| `slopmop -inputdir <folder> report -start 2026-10-22T09:30` | looks forward from that time; `-stop` alone looks back from it |
| `slopmop -inputdir <folder> report -progress hidden` | says nothing of how far the run is; on a terminal a run says so on one line when this is not given |
| `slopmop -inputdir <folder> --help` | says what the line holds so far and what can follow it; `--help` works at every point |
| `slopmop -m <image> -inputdir <folder> report` | reads the folder from a disk image or a UAC collection: `-inputdir` then names a folder in the image, such as `/Users/*/Downloads` |

`-m` reads an image through [gomount](https://github.com/Get-Sybers/gomount): E01, raw, VMDK, VHDX,
VHD, QCOW2, VDI, DMG and sparse images, and the archive of a UAC collection, with NTFS, ext2 to
ext4, XFS, vfat, APFS and HFS+ in their partitions, LVM2 volume groups and APFS containers. The
image is opened read-only and nothing is mounted, so no privilege is needed. Each file keeps the
times its volume records and where it lies: the image, the volume, the path and the inode or the
record of the master file table. The [command grammar](docs/01-Command-Grammar.md) sets out the
folders `-inputdir` names in an image.

The output is saved to `slopmop-<folder name>` in the current directory, or to `slopmop-<image
name>` with `-m`, never into the folder or the image that is read. A password, a hash, a token and a
key are written as they stand in the evidence, so the output folder is to be kept as the evidence
is.

| File | Holds |
| --- | --- |
| `report.html` | the report, every section, as one page for a browser |
| `report.md` | the report, every section, as Markdown |
| `report.txt` | the report, every section, as plain text |
| `files.csv` | every file with its whole path, role, size, line count, times, SHA-256 and the known tools it holds the addresses of; a file of an image with its image, its volume and its inode or record |
| `trace.json` | the timeline |
| `intents.csv` | the intents: the period, the frameworks whose form the identifier has, the techniques and the files of each |
| `findings.csv` | the activities, indicators, tactics, known tools and injected codes, each with when it was seen, its lines of evidence and what it names in a column of its kind: addresses, hosts, URLs, shares, accounts, tenants, tasks, commands, files, archives and the rest |
| `findings.json` | the same findings as JSON |
| `targeted.json` | what the scripts name outright |
| `exposure.csv` | what the files hold, each value as it stands and, where it is encoded, decoded |
| `report.json` | every row of the report, with what each impact and action acts on and the lines that show it |

## Layout

| Path | Holds |
| --- | --- |
| `cmd/slopmop/` | the command: wiring and exit codes |
| `internal/` | the packages, each described in the [architecture](docs/03-Architecture.md) |
| `scripts/` | the structural lint, the pinned-linter build, the upgrade, the MITRE catalogue builder and the builders of the image fixtures and of the fixture `nemesiis` |
| `docs/` | command grammar, output schema, architecture, conformance |

## Documents

- [Command grammar](docs/01-Command-Grammar.md)
- [Output schema](docs/02-Output-Schema.md)
- [Architecture](docs/03-Architecture.md)
- [Conformance](docs/04-Conformance.md)
- [ARTEX records](docs/artex/records.md)
- [Rules for contributors and agents](AGENTS.md)
- [Changelog](CHANGELOG.md)

## Licence

Licence: MIT. The text is in [LICENSE](LICENSE).

`internal/mitre/catalogue.json` is derived from MITRE ATT&CK and MITRE ATLAS. Their licences are
beside it, in `LICENSE-ATTACK.txt` and `LICENSE-ATLAS.txt`.

The binary links [gomount](https://github.com/Get-Sybers/gomount), which is under the MIT licence,
and what gomount reads an image with, among it go-ntfs and go-ewf of Velocidex, which are under the
Apache License 2.0. gomount holds code of other projects, whose licences are in its
`THIRD_PARTY_NOTICES.md`. `go.mod` lists each module.
