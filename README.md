# slopMop

<p align="center">
  <img src="docs/slopmop.png" alt="slopMop banner" width="85%">
</p>

`slopmop` is a static-analysis tool for incident response. It reads a folder of scripts an
attacker's AI agent, such as ARTEX, wrote and the outputs those scripts produced. It never
executes anything from it, never hands a script to an interpreter and never writes into it.
The folder is one of the machine of the run, or one inside a disk image or a UAC collection of a
host the attacker reached.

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

## Coverage

| Covered | What slopmop reads of it |
| --- | --- |
| ARTEX | the scripts its workers wrote and the outputs they produced, by intent |
| Cairn | what a worker left on a host it reached, and the access log of that host's web server |
| NemesIIS (CVE-2026-142748) | the IIS log, the error log of HTTP.sys and what a compilation left under `Temporary ASP.NET Files` |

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
